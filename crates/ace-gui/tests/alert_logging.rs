use crate::common::*;

/// PLAN.md 8.5 / 0007 *Fargate*: quiet live SSE streams emit transport-level keepalive comment
/// bytes (`:\n\n`) on their keepalive interval independently of the session heartbeat, and set
/// `x-accel-buffering: no`, so an ALB idle timeout doesn't drop quiet connections.
#[tokio::test]
async fn live_alert_stream_sends_sse_keepalive_comments_on_quiet_connections() {
    let stack = stack_from(|service| {
        Gui::with_limits(
            service,
            Transport::Plain,
            LiveLimits {
                // Keep session heartbeat far away so only the SSE keepalive layer fires.
                heartbeat: std::time::Duration::from_secs(60),
                ..LiveLimits::default()
            },
        )
        .with_sse_keepalive(std::time::Duration::from_millis(100))
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let version = stack.page_version(root, &session).await;
    let work = stack.page_work(root, &session).await;
    let live = format!("/alerts/{root}/live?v={version}&w={work}&o=");

    let mut stream = stack.open_stream(&live, &session).await;
    assert_eq!(stream.status(), StatusCode::OK);
    assert_eq!(
        stream
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    assert_eq!(
        stream
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );

    // Count two transport-level SSE keepalive comment frames (`: \n\n`) on a quiet alert stream.
    // hang guard: two 100 ms keepalives arrive well within 15 s; the timeout only prevents a hang
    let (body, ended) = read_stream(&mut stream, std::time::Duration::from_secs(15), |text| {
        text.matches(": \n\n").count() >= 2
    })
    .await;
    assert!(!ended, "quiet stream must remain open: {body:?}");
    assert!(
        body.matches(": \n\n").count() >= 2,
        "expected at least 2 SSE keepalive comments, got: {body:?}"
    );
    assert!(
        !body.contains(": heartbeat\n"),
        "keepalives must come from the SSE transport layer, not the 60 s heartbeat: {body:?}"
    );
    assert!(
        !body.contains("datastar-patch-elements"),
        "no tree patches expected on a quiet alert: {body:?}"
    );
}

/// Issue #78: fragment/polling handlers (`monitoring::live`, `cli::output`, `list::refresh`,
/// `alert::live`, `analyze::row`), non-page GETs (`help::set_home`, `help::image`, `svs::home`,
/// `events::export`), and redirect-only POSTs (`monitoring::run_task` on 303, `alert_comments::add`)
/// authenticate through `SignedInActor` without calling `layout_for`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragment_and_redirect_handlers_skip_layout_queries() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack_of_db(Catalog::new(vec![]), |service, _| {
        // Keep any svs_attention read cached for the test so a stray layout_for call is visible.
        Gui::new(service, Transport::Plain)
            .with_svs_attention_fresh(std::time::Duration::from_secs(3600))
    })
    .await;
    let alice = user(&stack, "alice").await;
    for (major, minor) in [
        ("admin", "read"),
        ("monitoring", "read"),
        ("monitoring", "write"),
        ("cli", "execute"),
        ("alert", "read"),
        ("alert", "write"),
        ("alert", "create"),
        ("event", "read"),
        ("svs", "run_read"),
    ] {
        grant_to(&stack, &alice, major, minor).await;
    }
    let boss = user(&stack, "boss").await;
    for minor in ["admin", "run_register"] {
        grant_to(&stack, &boss, "svs", minor).await;
    }
    let session = session_of(&stack, "alice").await;

    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(stack.test_db.db(), "nrd_refresh", "*/30 * * * *", &future)
        .await
        .expect("ensures nrd_refresh");
    let command = stack
        .service
        .start_command(&alice, "ace --help", Some(60))
        .await
        .expect("starts a command");
    let (root, _) = splunk_alert(&stack).await;

    let cli_output = format!("/admin/cli/{}/output", command.run.id);
    let alert_live = format!("/alerts/{root}/live?v=&w=&o=");
    let alert_comment = format!("/alerts/{root}/comments");

    // Part 1: none of the fragment, non-page GET, or redirect-only POST handlers prime
    // `svs_attention` (which `layout_for` populates when the viewer holds `svs:run_read`).
    for (path, expected) in [
        ("/admin/monitoring/live", StatusCode::OK),
        (cli_output.as_str(), StatusCode::OK),
        ("/alerts/list", StatusCode::OK),
        ("/analyze/row?index=1", StatusCode::OK),
        ("/help/svs", StatusCode::SEE_OTHER),
        ("/svs", StatusCode::SEE_OTHER),
        ("/events/export?id=1", StatusCode::SEE_OTHER),
    ] {
        let response = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), expected, "GET {path}");
    }
    let live_stream = stack.open_stream(&alert_live, &session).await;
    assert_eq!(live_stream.status(), StatusCode::OK);
    drop(live_stream);

    let triggered = stack
        .post("/admin/monitoring/tasks/nrd_refresh/run", &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(triggered.status(), StatusCode::SEE_OTHER);

    // Now create an SVS run needing attention. If any call above had run `layout_for`,
    // `svs_attention` would still be cached at 0 and `/help` would omit the `(1)` badge.
    gui_run(&stack, &boss).await;
    let help = stack
        .get("/help")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(help.status(), StatusCode::OK);
    let help_html = help.text().await.expect("a page");
    assert!(
        help_html.contains(
            r#"<a href="/svs">SVS<span class="count" id="svs-nav-count" title="runs that need attention">(1)</span></a>"#
        ),
        "a layout-free handler must not have cached svs_attention=0: {help_html}"
    );

    // Part 2: rename `service.user_preferences` so any `layout_for` call logs a theme warning,
    // proving each endpoint individually skips `layout_for`.
    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames user_preferences");

    // Control: a full page does run `layout_for` and logs the theme warning.
    captured.clear();
    let control = stack
        .get("/help")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    assert!(
        captured.text().contains("reading the theme failed"),
        "expected full page to run layout_for: {}",
        captured.text()
    );

    for (path, expected) in [
        ("/admin/monitoring/live", StatusCode::OK),
        (cli_output.as_str(), StatusCode::OK),
        ("/alerts/list", StatusCode::OK),
        ("/analyze/row?index=1", StatusCode::OK),
        ("/help/svs", StatusCode::SEE_OTHER),
        ("/svs", StatusCode::SEE_OTHER),
        ("/events/export?id=1", StatusCode::SEE_OTHER),
    ] {
        captured.clear();
        let response = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), expected, "GET {path}");
        assert!(
            !captured.text().contains("reading the theme failed"),
            "GET {path} called layout_for: {}",
            captured.text()
        );
    }

    captured.clear();
    let live_stream = stack.open_stream(&alert_live, &session).await;
    assert_eq!(live_stream.status(), StatusCode::OK);
    drop(live_stream);
    assert!(
        !captured.text().contains("reading the theme failed"),
        "GET {alert_live} called layout_for: {}",
        captured.text()
    );

    for (path, form) in [
        ("/admin/monitoring/tasks/nrd_refresh/run", &[][..]),
        (alert_comment.as_str(), &[("comment", "noted")][..]),
    ] {
        captured.clear();
        let response = stack
            .post(path, form)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "POST {path}");
        assert!(
            !captured.text().contains("reading the theme failed"),
            "POST {path} called layout_for: {}",
            captured.text()
        );
    }
}

/// Issue #78: when `Places::admit` or `Live::admit` sheds load with 503, the request must not have
/// run `layout_for`'s theme or permission queries beforehand.
#[tokio::test]
async fn fragment_load_shedding_returns_503_before_layout_or_permission_queries() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack_from(|service| {
        Gui::with_limits(
            service,
            Transport::Plain,
            LiveLimits {
                streams: 0,
                per_user: 0,
                ..LiveLimits::default()
            },
        )
        .with_refresh_limits(0, 0)
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;

    // Rename both tables that `layout_for` queries; only `service.sessions` / `service.users`
    // are needed for `authenticate_request`.
    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames user_preferences");
    sqlx::query("ALTER TABLE service.permissions RENAME TO permissions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames permissions");

    for path in [
        "/alerts/list".to_owned(),
        format!("/alerts/{root}/live?v=&w=&o="),
        format!("/alerts/{root}/preview"),
    ] {
        captured.clear();
        let response = stack
            .get(&path)
            .header("cookie", cookie(&session))
            .header("datastar-request", "true")
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let logs = captured.text();
        if path.ends_with("/preview") {
            let warning = logs
                .lines()
                .find(|line| {
                    line.contains("WARN") && line.contains("too many concurrent alert previews")
                })
                .expect("preview refusal warning");
            contains_all(
                warning,
                &[&format!("actor={alice}"), &format!("alert={root}")],
            );
        }
        assert!(
            !logs.contains("reading the theme failed") && !logs.contains("checking "),
            "{path} queried layout before shedding load: {logs}"
        );
    }
}

/// Issue #78: a redirect-only POST that falls back to a full page on conflict (`monitoring::run_task`
/// on 409) still builds the viewer's full layout (theme and navigation links), and `SignedInActor`
/// enforces the same authentication, Datastar 401, API-key rejection, and CSRF rules as `SignedIn`.
#[tokio::test]
async fn signed_in_actor_keeps_auth_checks_and_builds_layout_on_full_page_error() {
    let stack = detection_stack().await;
    let alice = user(&stack, "alice").await;
    for (major, minor) in [
        ("admin", "read"),
        ("monitoring", "read"),
        ("monitoring", "write"),
        ("signature", "read"),
    ] {
        grant_to(&stack, &alice, major, minor).await;
    }
    stack
        .service
        .set_preference(
            &alice,
            &ace_service::PreferenceValue::Theme(ace_service::ThemePreference {
                mode: Theme::Dark,
            }),
        )
        .await
        .expect("sets dark theme");
    let session = session_of(&stack, "alice").await;

    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(stack.test_db.db(), "nrd_refresh", "*/30 * * * *", &future)
        .await
        .expect("ensures nrd_refresh");
    stack
        .service
        .trigger_scheduled_task(&alice, "nrd_refresh")
        .await
        .expect("makes nrd_refresh due");
    let _claimed = ace_core::scheduler::claim(
        stack.test_db.db(),
        "nrd_refresh",
        "node/1",
        std::time::Duration::from_secs(300),
        &future,
    )
    .await
    .expect("claim")
    .expect("claimed");

    // 409 Conflict branch draws MonitoringPage with the viewer's dark theme and nav links.
    let conflict = stack
        .post("/admin/monitoring/tasks/nrd_refresh/run", &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let html = conflict.text().await.expect("a page");
    assert!(
        html.contains(r#"data-theme="dark""#)
            && html.contains(r#"<a href="/signatures">"#)
            && html.contains("already running"),
        "{html}"
    );

    // Unauthenticated browser GET -> 303 to /login?next=...
    let anon_get = stack
        .get("/admin/monitoring/live")
        .send()
        .await
        .expect("answered");
    assert_eq!(anon_get.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&anon_get),
        "/login?next=%2Fadmin%2Fmonitoring%2Flive"
    );

    // Unauthenticated Datastar GET -> 401 Unauthorized.
    let anon_datastar = stack
        .get("/admin/monitoring/live")
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(anon_datastar.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated POST -> 303 to /login (no next= for non-GET).
    let anon_post = stack
        .post("/admin/monitoring/tasks/nrd_refresh/run", &[])
        .send()
        .await
        .expect("answered");
    assert_eq!(anon_post.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&anon_post), "/login");

    // Cross-site POST with a live session cookie -> 403 Forbidden.
    let cross_site = stack
        .http
        .post(format!(
            "{}/admin/monitoring/tasks/nrd_refresh/run",
            stack.url
        ))
        .header("cookie", cookie(&session))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // API key Bearer token opens no GUI fragment endpoint.
    let key = stack
        .service
        .create_api_key(&bootstrap(), "a key", None, &[])
        .await
        .expect("a key");
    let with_key = stack
        .get("/admin/monitoring/live")
        .bearer_auth(key.token.expose())
        .send()
        .await
        .expect("answered");
    assert_eq!(with_key.status(), StatusCode::SEE_OTHER);
}

/// Issue #84: fragment and SSE error logs carry searchable `actor`, target identifier, and error
/// source chain fields so an operator can locate a failing poll or stream by actor or target.
#[tokio::test]
async fn fragment_and_sse_error_logs_carry_actor_target_and_error_chain() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    for (major, minor) in [
        ("alert", "read"),
        ("admin", "read"),
        ("cli", "execute"),
        ("monitoring", "read"),
    ] {
        grant_to(&stack, &alice, major, minor).await;
    }
    let session = session_of(&stack, "alice").await;
    let alert_id = uuid::Uuid::new_v4();
    let run_id: i64 = 42;

    // Rename the backing tables queried after auth/permission checks so each handler hits its
    // internal-error logging branch with a real Postgres error.
    for sql in [
        "ALTER TABLE analysis.roots RENAME TO roots_gone",
        "ALTER TABLE queue.commands RENAME TO commands_gone",
        "ALTER TABLE scheduler.tasks RENAME TO tasks_gone",
    ] {
        sqlx::query(sql)
            .execute(stack.test_db.db().pool())
            .await
            .expect("renames table");
    }

    // 1. alert::live -> actor + alert + error.sources
    captured.clear();
    let live_alert = stack
        .get(&format!("/alerts/{alert_id}/live?v=&w=&o="))
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(live_alert.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("an alert stream couldn't start"))
        .unwrap_or_else(|| panic!("no alert::live error log in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(&format!("alert={alert_id}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "analysis.roots" does not exist"#),
        "{line}"
    );

    // 2. list::refresh -> actor + error.sources
    captured.clear();
    let list_refresh = stack
        .get("/alerts/list")
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(list_refresh.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("a list refresh failed"))
        .unwrap_or_else(|| panic!("no list::refresh error log in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "analysis.roots" does not exist"#),
        "{line}"
    );

    // 3. cli::output -> actor + run + error.sources
    captured.clear();
    let cli_output = stack
        .get(&format!("/admin/cli/{run_id}/output"))
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(cli_output.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("a run's refresh failed"))
        .unwrap_or_else(|| panic!("no cli::output error log in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(&format!("run={run_id}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "queue.commands" does not exist"#),
        "{line}"
    );

    // 4a. monitoring::live with task filter -> actor + task + error.sources
    captured.clear();
    let mon_task = stack
        .get("/admin/monitoring/live?task=nrd_refresh")
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(mon_task.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("a monitoring refresh failed"))
        .unwrap_or_else(|| panic!("no monitoring::live error log in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(r#"task="nrd_refresh""#), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "scheduler.tasks" does not exist"#),
        "{line}"
    );

    // 4b. monitoring::live without task filter -> actor + error.sources, no task field
    captured.clear();
    let mon_all = stack
        .get("/admin/monitoring/live")
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(mon_all.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("a monitoring refresh failed"))
        .unwrap_or_else(|| panic!("no monitoring::live error log in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(!line.contains("task="), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "scheduler.tasks" does not exist"#),
        "{line}"
    );
}

/// Issue #97: a live alert stream logs database errors from `read.await` at ERROR with `actor`,
/// `root`, and the error source chain, while routine `PermissionDenied` and `NotFound` endings
/// stay at INFO.
#[tokio::test]
async fn live_alert_stream_logs_database_errors_at_error_and_routine_ends_at_info() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_secs(60),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    let Actor::User { id: alice_id, .. } = alice else {
        panic!("a user");
    };
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let (root, _) = splunk_alert(&stack).await;
    let wake = |target: uuid::Uuid| {
        let pool = stack.test_db.db().pool().clone();
        async move {
            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(ace_service::RESULTS_CHANNEL)
                .bind(format!("{target}/wake"))
                .execute(&pool)
                .await
                .expect("notifies");
        }
    };

    // 1. PermissionDenied during Streaming::next read.await logs at INFO, not ERROR.
    let work = stack.page_work(root, &session).await;
    let mut denied_stream = stack
        .open_stream(
            &format!("/alerts/{root}/live?v=stale&w={work}&o="),
            &session,
        )
        .await;
    assert_eq!(denied_stream.status(), StatusCode::OK);
    // hang guard: the initial draw pushes immediately because v=stale differs from the tree version
    let (initial, ended) = read_stream(
        &mut denied_stream,
        std::time::Duration::from_secs(60),
        |t| t.contains("\n\n"),
    )
    .await;
    assert!(
        !ended && initial.contains("datastar-patch-elements"),
        "{initial}"
    );
    let revoked = stack
        .service
        .revoke(
            &bootstrap(),
            &Holder::User(alice_id),
            &PermissionPattern::new("alert", "read").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("revokes");
    assert!(revoked);
    captured.clear();
    wake(root).await;
    // hang guard: the wakeup triggers a redraw that fails with PermissionDenied and ends the stream
    let (body, ended) = read_stream(
        &mut denied_stream,
        std::time::Duration::from_secs(60),
        |_| false,
    )
    .await;
    assert!(ended, "the stream ended on permission denial: {body}");
    stack.wait_until_closed().await;
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("an alert stream ends"))
        .unwrap_or_else(|| panic!("expected INFO log for PermissionDenied in:\n{logs}"));
    assert!(line.contains(" INFO "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(&format!("root={root}")), "{line}");
    assert!(line.contains("alert:read"), "{line}");
    assert!(
        !logs.contains("an alert stream failed"),
        "PermissionDenied must not log at ERROR:\n{logs}"
    );

    // 2. NotFound during Streaming::next read.await logs at INFO, not ERROR.
    grant_alert_read(&stack, &alice).await;
    let (root_gone, _) = splunk_alert(&stack).await;
    let work_gone = stack.page_work(root_gone, &session).await;
    let mut missing_stream = stack
        .open_stream(
            &format!("/alerts/{root_gone}/live?v=stale&w={work_gone}&o="),
            &session,
        )
        .await;
    assert_eq!(missing_stream.status(), StatusCode::OK);
    // hang guard: the initial draw pushes immediately because v=stale differs from the tree version
    let (initial, ended) = read_stream(
        &mut missing_stream,
        std::time::Duration::from_secs(60),
        |t| t.contains("\n\n"),
    )
    .await;
    assert!(
        !ended && initial.contains("datastar-patch-elements"),
        "{initial}"
    );
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(root_gone)
        .execute(stack.test_db.db().pool())
        .await
        .expect("clears alerted_at");
    captured.clear();
    wake(root_gone).await;
    // hang guard: the wakeup triggers a redraw that fails with NotFound and ends the stream
    let (body, ended) = read_stream(
        &mut missing_stream,
        std::time::Duration::from_secs(60),
        |_| false,
    )
    .await;
    assert!(ended, "the stream ended when the alert disappeared: {body}");
    stack.wait_until_closed().await;
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("an alert stream ends"))
        .unwrap_or_else(|| panic!("expected INFO log for NotFound in:\n{logs}"));
    assert!(line.contains(" INFO "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(&format!("root={root_gone}")), "{line}");
    assert!(line.contains(&format!("no alert {root_gone}")), "{line}");
    assert!(
        !logs.contains("an alert stream failed"),
        "NotFound must not log at ERROR:\n{logs}"
    );

    // 3. A database error during Streaming::next read.await logs at ERROR with actor, root, and
    // error.sources. Renaming `analysis.observable_comments` keeps `watch_alert` working (it only
    // queries `analysis.roots`) so the stream opens and fails inside `Streaming::next`'s initial
    // draw.
    sqlx::query("ALTER TABLE analysis.observable_comments RENAME TO observable_comments_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames observable_comments");
    captured.clear();
    let mut stream = stack
        .open_stream(&format!("/alerts/{root}/live?v=&w=&o="), &session)
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    // hang guard: the initial draw fails immediately and ends the stream
    let (body, ended) =
        read_stream(&mut stream, std::time::Duration::from_secs(60), |_| false).await;
    assert!(ended, "the stream ended on database error: {body}");
    stack.wait_until_closed().await;
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("an alert stream failed"))
        .unwrap_or_else(|| panic!("expected ERROR log for database failure in:\n{logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(line.contains(&format!("root={root}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "analysis.observable_comments" does not exist"#),
        "{line}"
    );
    assert!(
        !logs.contains("an alert stream ends"),
        "database error must not log at INFO as a routine end:\n{logs}"
    );
}

/// Issue #82: when `own_account` fails in `list::viewer_tz`, `GET /`, `GET /alerts/list`, and
/// `GET /search` still render 200 OK with UTC timestamps and log a WARN with the actor and error
/// chain.
#[tokio::test]
async fn viewer_tz_failure_logs_warn_and_falls_back_to_utc() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    sqlx::query("UPDATE service.users SET timezone = 'America/New_York' WHERE username = 'alice'")
        .execute(stack.test_db.db().pool())
        .await
        .expect("sets timezone");
    let (alert, _) = splunk_alert(&stack).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = '2026-01-15T17:00:00Z' WHERE id = $1")
        .bind(alert)
        .execute(stack.test_db.db().pool())
        .await
        .expect("sets alerted_at");
    let session = session_of(&stack, "alice").await;
    let get = |path: &'static str| stack.get(path).header("cookie", cookie(&session)).send();

    // Control: with `own_account` working, timestamps use America/New_York and no warning is logged.
    captured.clear();
    for path in ["/", "/alerts/list"] {
        let response = get(path).await.expect("answered");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let html = response.text().await.expect("html");
        assert!(
            html.contains("2026-01-15 12:00:00"),
            "{path} should render in America/New_York: {html}"
        );
    }
    let search = get("/search").await.expect("answered");
    assert_eq!(search.status(), StatusCode::OK);
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && (line.contains("reading the viewer's timezone failed")
                    || line.contains("parsing the viewer's timezone failed"))
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    // Unparseable stored timezone falls back to UTC and logs a WARN naming the actor and timezone.
    sqlx::query("UPDATE service.users SET timezone = 'Not/A_Zone' WHERE username = 'alice'")
        .execute(stack.test_db.db().pool())
        .await
        .expect("sets invalid timezone");
    captured.clear();
    let bad_tz = get("/").await.expect("answered");
    assert_eq!(bad_tz.status(), StatusCode::OK);
    let bad_tz_html = bad_tz.text().await.expect("html");
    assert!(
        bad_tz_html.contains("2026-01-15 17:00:00"),
        "unparseable timezone should fall back to UTC: {bad_tz_html}"
    );
    let bad_tz_logs = captured.text();
    let parse_warned: Vec<&str> = bad_tz_logs
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(&format!("actor={alice}"))
                && line.contains("timezone=Not/A_Zone")
                && line.contains("parsing the viewer's timezone failed")
                && line.contains("error=")
        })
        .collect();
    assert_eq!(
        parse_warned.len(),
        1,
        "expected one WARN for unparseable timezone: {bad_tz_logs}"
    );

    // Restore valid timezone, then rename `service.api_keys` so `own_account`'s subquery fails
    // while session auth and alert reads keep working.
    sqlx::query("UPDATE service.users SET timezone = 'America/New_York' WHERE username = 'alice'")
        .execute(stack.test_db.db().pool())
        .await
        .expect("restores timezone");
    sqlx::query("ALTER TABLE service.api_keys RENAME TO api_keys_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames api_keys");

    captured.clear();
    for path in ["/", "/alerts/list", "/search"] {
        let response = get(path).await.expect("answered");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let html = response.text().await.expect("html");
        if path != "/search" {
            assert!(
                html.contains("2026-01-15 17:00:00"),
                "{path} should fall back to UTC: {html}"
            );
        }
    }
    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(&format!("actor={alice}"))
                && line.contains("reading the viewer's timezone failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        3,
        "one WARN per caller (list::page, list::refresh, search::page): {logs}"
    );
    for line in warned {
        assert!(
            line.contains(r#"relation "service.api_keys" does not exist"#),
            "error text missing: {line}"
        );
        assert!(
            line.contains("error.sources="),
            "error chain missing: {line}"
        );
    }
}

/// Issues #82 and #86 (R1-4): quick-filter count error handling and logging on `GET /`.
/// - A per-filter failure (such as an invalid filter in `service.saved_filters`) renders 200 OK,
///   keeps valid badges' counts, omits the failing badge's count, and logs a WARN naming the
///   actor, `filter_id`, and error.
/// - A batch-level `alert_counts` failure (such as a missing table read by a Remediation filter)
///   renders 200 OK with all badge counts omitted and logs an ERROR naming the actor, message, and
///   error chain (`error.sources=`).
#[tokio::test]
async fn quick_filter_indicator_failure_logs_warn_and_omits_count() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "remediation", "read").await;
    let _ = remediated_alert(&stack, "a phish").await;
    let saved = stack
        .service
        .create_saved_filter(
            &alice,
            FilterScreen::Alerts,
            &NewSavedFilter {
                name: "Remediated".to_owned(),
                filters: vec![FilterEntry::new(
                    "Remediation",
                    false,
                    vec![ace_service::FilterValue::Pair(
                        "Any".to_owned(),
                        "remediated".to_owned(),
                    )],
                )],
                quick_filter: true,
                quick_filter_indicator: true,
                ..NewSavedFilter::default()
            },
        )
        .await
        .expect("creates remediated saved filter");
    let broken = stack
        .service
        .create_saved_filter(
            &alice,
            FilterScreen::Alerts,
            &NewSavedFilter {
                name: "Broken".to_owned(),
                filters: vec![FilterEntry::text("Disposition", false, &["OPEN"])],
                quick_filter: true,
                quick_filter_indicator: true,
                ..NewSavedFilter::default()
            },
        )
        .await
        .expect("creates second saved filter");
    let session = session_of(&stack, "alice").await;
    let get = || stack.get("/").header("cookie", cookie(&session)).send();

    // Control: before any failure, both indicators show their counts and neither WARN nor ERROR is
    // logged for quick-filter counting.
    captured.clear();
    let before = get().await.expect("answered");
    assert_eq!(before.status(), StatusCode::OK);
    let before_html = before.text().await.expect("html");
    assert!(
        before_html.contains(r#">Remediated <span class="count">1</span></a>"#),
        "expected remediated indicator count before failure: {before_html}"
    );
    assert!(
        before_html.contains(r#">Broken <span class="count">1</span></a>"#),
        "expected second indicator count before failure: {before_html}"
    );
    let control_logs = captured.text();
    let control_logged: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && (line.contains("counting a quick filter failed")
                    || line.contains("counting quick filters failed"))
        })
        .collect();
    assert!(
        control_logged.is_empty(),
        "unexpected quick-filter log before failure: {control_logged:#?}"
    );

    // 1. Per-filter failure: overwrite `broken`'s filters JSONB with an invalid filter name.
    // `GET /` must still render 200 OK, keep `Remediated`'s count, omit `Broken`'s count, and log
    // a WARN with actor, filter_id, and the error.
    let invalid_filters =
        serde_json::to_value(vec![FilterEntry::text("No Such Filter", false, &["x"])])
            .expect("serializes invalid filter");
    sqlx::query("UPDATE service.saved_filters SET filters = $1 WHERE id = $2")
        .bind(invalid_filters)
        .bind(broken.id)
        .execute(stack.test_db.db().pool())
        .await
        .expect("updates saved filter to invalid name");

    captured.clear();
    let per_filter = get().await.expect("answered");
    assert_eq!(per_filter.status(), StatusCode::OK);
    let per_filter_html = per_filter.text().await.expect("html");
    assert!(
        per_filter_html.contains(r#">Remediated <span class="count">1</span></a>"#),
        "valid badge should keep its count: {per_filter_html}"
    );
    assert!(
        per_filter_html.contains(">Broken</a>"),
        "failing badge link should still render without a count: {per_filter_html}"
    );
    assert!(
        !per_filter_html.contains(r#"Broken <span class="count">"#),
        "failing badge count span should be omitted: {per_filter_html}"
    );
    let per_filter_logs = captured.text();
    let warned: Vec<&str> = per_filter_logs
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(&format!("actor={alice}"))
                && line.contains(&format!("filter_id={}", broken.id))
                && line.contains("counting a quick filter failed")
                && line.contains("error=")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one WARN for the failing indicator: {per_filter_logs}"
    );
    assert!(
        warned[0].contains("No Such Filter"),
        "invalid filter error missing: {}",
        warned[0]
    );
    assert!(
        !per_filter_logs
            .lines()
            .any(|line| line.contains(&format!("actor={alice}"))
                && line.contains("counting quick filters failed")),
        "per-filter failure must not log a batch ERROR: {per_filter_logs}"
    );

    // 2. Batch-level failure: rename `queue.remediation_coverage_states` so `list::page`'s bare
    // `alerts` query succeeds while `alert_counts` fails with a DB error on the Remediation
    // indicator. `GET /` must render 200 OK with no badge counts and log an ERROR with actor and
    // error.sources=.
    sqlx::query(
        "ALTER TABLE queue.remediation_coverage_states RENAME TO remediation_coverage_states_gone",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("renames remediation_coverage_states");

    captured.clear();
    let batch = get().await.expect("answered");
    assert_eq!(batch.status(), StatusCode::OK);
    let batch_html = batch.text().await.expect("html");
    assert!(
        batch_html.contains(">Remediated</a>") && batch_html.contains(">Broken</a>"),
        "quick filter links should still render without counts on batch failure: {batch_html}"
    );
    assert!(
        !batch_html.contains(r#"Remediated <span class="count">"#)
            && !batch_html.contains(r#"Broken <span class="count">"#),
        "count spans should be omitted on batch failure: {batch_html}"
    );
    let batch_logs = captured.text();
    let errored: Vec<&str> = batch_logs
        .lines()
        .filter(|line| {
            line.contains(" ERROR ")
                && line.contains(&format!("actor={alice}"))
                && line.contains("counting quick filters failed")
        })
        .collect();
    assert_eq!(
        errored.len(),
        1,
        "expected one ERROR for the failed batch: {batch_logs}"
    );
    assert!(
        errored[0].contains(r#"relation "queue.remediation_coverage_states" does not exist"#),
        "error text missing: {}",
        errored[0]
    );
    assert!(
        errored[0].contains("error.sources="),
        "error chain missing: {}",
        errored[0]
    );
    let _ = saved;
}

/// Issue #82: when `manage_columns` fails, both `GET /` and `GET /alerts/list` still render 200 OK
/// with default columns and log a WARN with the actor and error chain.
#[tokio::test]
async fn list_refresh_manage_columns_failure_logs_warn_and_uses_defaults() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let _ = splunk_alert(&stack).await;
    stack
        .service
        .set_preference(
            &alice,
            &ace_service::PreferenceValue::ManageColumns(
                ace_service::ManageColumnsPreference {
                    hidden: vec!["date".to_owned()],
                    ..ace_service::ManageColumnsPreference::default()
                }
                .normalized(),
            ),
        )
        .await
        .expect("hides date column");
    let session = session_of(&stack, "alice").await;
    let get = |path: &'static str| stack.get(path).header("cookie", cookie(&session)).send();

    // Control: before breaking `service.user_preferences`, the date column stays hidden and no WARN
    // is logged.
    captured.clear();
    for path in ["/", "/alerts/list"] {
        let response = get(path).await.expect("answered");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let html = response.text().await.expect("html");
        assert!(
            !html.contains(r#"<th data-col-id="date">"#),
            "{path} should honor hidden date column before failure: {html}"
        );
    }
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading manage_columns failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames user_preferences");

    captured.clear();
    for path in ["/", "/alerts/list"] {
        let response = get(path).await.expect("answered");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let html = response.text().await.expect("html");
        assert!(
            html.contains(r#"<th data-col-id="date">"#),
            "{path} should fall back to default columns: {html}"
        );
    }
    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(&format!("actor={alice}"))
                && line.contains("reading manage_columns failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        2,
        "one WARN for list::page and one for list::refresh: {logs}"
    );
    for line in warned {
        assert!(
            line.contains(r#"relation "service.user_preferences" does not exist"#),
            "error text missing: {line}"
        );
        assert!(
            line.contains("error.sources="),
            "error chain missing: {line}"
        );
    }
}

/// Issue #83: a database error during `admin::grant`'s pre-confirmation `allowed(USER_WRITE)` check
/// returns 500, logs at ERROR, and does not fall through to `Service::grant` to apply an escalating
/// grant without confirmation.
#[tokio::test]
async fn admin_grant_logs_and_aborts_when_pre_confirm_allowed_check_fails() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let boss = user(&stack, "boss").await;
    grant_to(&stack, &boss, "admin", "read").await;
    grant_to(&stack, &boss, "user", "write").await;
    let carol = user(&stack, "carol").await;
    let ace_service::Actor::User { id: carol_id, .. } = carol else {
        panic!("expected user actor");
    };
    let carol_id = carol_id.0.to_string();
    let session = session_of(&stack, "boss").await;
    let audit = stack.audit_count().await;

    // Fail only the second permission read in `POST /admin/grants`: the first is `enter`'s
    // `admin:read` check, the second is the pre-confirm `allowed(USER_WRITE)` check, and a third
    // would be `Service::grant`'s own check if the handler fell through on a transient DB error.
    sqlx::raw_sql(
        "CREATE SEQUENCE service.group_members_read_count;
         ALTER TABLE service.group_members RENAME TO group_members_backing;
         CREATE FUNCTION service.read_group_members()
         RETURNS SETOF service.group_members_backing
         LANGUAGE plpgsql AS $$
         BEGIN
             IF nextval('service.group_members_read_count') = 2 THEN
                 RAISE EXCEPTION 'simulated transient permission error';
             END IF;
             RETURN QUERY SELECT * FROM service.group_members_backing;
         END;
         $$;
         CREATE VIEW service.group_members AS SELECT * FROM service.read_group_members();",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("installs failing group_members view");

    captured.clear();
    let response = stack
        .post(
            "/admin/grants",
            &[
                ("holder_kind", "user"),
                ("holder", carol_id.as_str()),
                ("effect", "allow"),
                ("permission", "user:write"),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.text().await.expect("a page");
    assert!(body.contains("internal error"), "{body}");

    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| {
            line.contains("a page failed") && line.contains("simulated transient permission error")
        })
        .unwrap_or_else(|| panic!("expected ERROR log for a page failed, got: {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains("method=POST"), "{line}");
    assert!(line.contains("path=/admin/grants"), "{line}");
    assert!(line.contains(&format!("actor={boss}")), "{line}");
    assert!(line.contains(r#"holder_kind="user""#), "{line}");
    assert!(line.contains(&format!("holder={carol_id}")), "{line}");
    assert!(line.contains("pattern=user:write"), "{line}");
    assert!(
        line.contains("error.sources=[simulated transient permission error"),
        "{line}"
    );
    assert_eq!(
        stack.audit_count().await,
        audit,
        "failed pre-confirm check must not write an audit row"
    );
    assert!(
        !stack
            .service
            .allowed(&carol, &ace_service::USER_WRITE)
            .await
            .expect("checks"),
        "escalating grant must not be applied without confirmation"
    );
}

/// Regression test for #86: `GET /` counts all indicator-enabled quick filters in one batched
/// count-only read instead of running a separate full `alerts` query and row hydration per badge.
#[tokio::test]
async fn quick_filter_indicators_do_not_run_one_full_alerts_query_per_badge() {
    let test_db = TestDb::new().await;
    // One pooled connection so every query from the GUI shares one Postgres backend and
    // `pg_stat_force_next_flush()` reports its exact transaction and table scan counts.
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    let service = Service::new(single_db.clone(), orchestrator);
    let gui = Gui::with_limits(service.clone(), Transport::Plain, LiveLimits::default());
    let router = gui.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let task = tokio::spawn(async move {
        let served = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
        if let Err(e) = served {
            eprintln!("the GUI stopped: {e}");
        }
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    let stack = Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    };

    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    // Insert alerts through `single_db` (not `test_db.db()`) so only one backend touches this DB
    // and `pg_stat_force_next_flush()` sees every transaction and scan deterministically.
    for (title, alerted, disposition) in [
        ("open alpha", "2026-01-01T10:00:00Z", None),
        ("open beta", "2026-01-02T10:00:00Z", None),
        ("ignored one", "2026-01-03T10:00:00Z", Some("IGNORE")),
    ] {
        let root = ace_core::tree::NewRoot {
            description: title.to_owned(),
            ..ace_core::tree::NewRoot::new("correlation")
        };
        let mut tx = single_db.begin().await.expect("begins");
        ace_core::tree::create_root(&mut tx, &root)
            .await
            .expect("creates");
        tx.commit().await.expect("commits");
        sqlx::query(
            "UPDATE analysis.roots SET alerted_at = $2::timestamptz, disposition = $3,
                    dispositioned_at = CASE WHEN $3 IS NULL THEN NULL ELSE now() END,
                    dispositioned_by = CASE WHEN $3 IS NULL THEN NULL
                                       ELSE '{\"kind\": \"internal\", \"id\": \"test\"}'::jsonb END
             WHERE id = $1",
        )
        .bind(root.id)
        .bind(alerted)
        .bind(disposition)
        .execute(single_db.pool())
        .await
        .expect("an alert");
    }

    let save_indicator = |name: &str, filters: Vec<ace_service::FilterEntry>| {
        let svc = stack.service.clone();
        let actor = alice.clone();
        let name = name.to_owned();
        async move {
            svc.create_saved_filter(
                &actor,
                ace_service::FilterScreen::Alerts,
                &ace_service::NewSavedFilter {
                    name,
                    description: None,
                    filters,
                    quick_filter: true,
                    quick_filter_indicator: true,
                },
            )
            .await
            .expect("saves filter");
        }
    };

    save_indicator(
        "Open",
        vec![ace_service::FilterEntry::text(
            "Disposition",
            false,
            &["OPEN"],
        )],
    )
    .await;

    // Warm up once so seeding marker and prepared statements are settled.
    let warm = stack
        .get("/")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(warm.status(), StatusCode::OK);

    let read_stats = || {
        let pool = single_db.pool().clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes stats");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears snapshot");
            let perm_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'service' AND relname = 'permissions'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads permissions scans");
            let comment_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'alert_comments'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads alert_comments scans");
            (perm_scans, comment_scans)
        }
    };

    // Measure `GET /` with 1 indicator-enabled quick filter.
    let (perms_before_one, comments_before_one) = read_stats().await;
    let one_html = stack
        .get("/")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("body");
    let (perms_after_one, comments_after_one) = read_stats().await;
    assert!(
        one_html.contains(r#">Open <span class="count">2</span></a>"#),
        "{one_html}"
    );
    let perms_one = perms_after_one - perms_before_one;
    let comments_one = comments_after_one - comments_before_one;

    // Add 4 more indicator-enabled quick filters (5 total).
    save_indicator(
        "Ignored",
        vec![ace_service::FilterEntry::text(
            "Disposition",
            false,
            &["IGNORE"],
        )],
    )
    .await;
    save_indicator(
        "Alpha",
        vec![ace_service::FilterEntry::text(
            "Description",
            false,
            &["alpha"],
        )],
    )
    .await;
    save_indicator(
        "Beta",
        vec![ace_service::FilterEntry::text(
            "Description",
            false,
            &["beta"],
        )],
    )
    .await;
    save_indicator(
        "All",
        vec![ace_service::FilterEntry::text(
            "Disposition",
            false,
            &["OPEN", "IGNORE"],
        )],
    )
    .await;

    let (perms_before_five, comments_before_five) = read_stats().await;
    let five_html = stack
        .get("/")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("body");
    let (perms_after_five, comments_after_five) = read_stats().await;

    for expected in [
        r#">Open <span class="count">2</span></a>"#,
        r#">Ignored <span class="count">1</span></a>"#,
        r#">Alpha <span class="count">1</span></a>"#,
        r#">Beta <span class="count">1</span></a>"#,
        r#">All <span class="count">3</span></a>"#,
    ] {
        assert!(
            five_html.contains(expected),
            "missing {expected} in {five_html}"
        );
    }

    let perms_five = perms_after_five - perms_before_five;
    let comments_five = comments_after_five - comments_before_five;
    // Main list hydrates comments for its 3 alerts (3 lateral scans); indicator counts must add 0
    // alert_comments scans and 0 extra permission checks as more indicator filters are added.
    assert_eq!(
        (perms_five, comments_one, comments_five),
        (perms_one, 3, 3),
        "adding 4 more quick-filter indicators must not repeat permission checks or hydrate alert rows \
         (permissions scans: 1={perms_one} 5={perms_five}; alert_comments scans: 1={comments_one} 5={comments_five})"
    );

    // Without `remediation:read`, a Remediation quick-filter indicator omits its count while the
    // non-Remediation badges still render theirs.
    save_indicator(
        "Remediated",
        vec![ace_service::FilterEntry::new(
            "Remediation",
            false,
            vec![ace_service::FilterValue::Pair(
                "Any".to_owned(),
                "remediated".to_owned(),
            )],
        )],
    )
    .await;
    let with_rem = stack
        .get("/")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("body");
    assert!(
        with_rem.contains(r#">Open <span class="count">2</span></a>"#)
            && with_rem.contains(r#">Remediated</a>"#)
            && !with_rem.contains(r#">Remediated <span class="count">"#),
        "{with_rem}"
    );
}

/// Issue #96: when reading an alert's remediation timeline fails during `GET /alerts/{id}`, the
/// page still renders 200 OK and logs a WARN with `actor`, `alert`, and the error source chain.
#[tokio::test]
async fn alert_page_remediation_timeline_failure_logs_actor_alert_and_error_chain() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "remediation", "read").await;
    let (alert_id, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let path = format!("/alerts/{alert_id}");

    // Control: before breaking `queue.action_attempts`, loading the alert page succeeds without
    // logging a remediation-timeline warning.
    captured.clear();
    let control = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an alert's remediation timeline failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    // Rename `queue.action_attempts`, which only `remediation_timeline` queries during `alert::page`,
    // so the timeline read hits a real Postgres error while the rest of the page renders.
    sqlx::query("ALTER TABLE queue.action_attempts RENAME TO action_attempts_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames queue.action_attempts");

    captured.clear();
    let response = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an alert's remediation timeline failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one remediation timeline warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("alert={alert_id}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "queue.action_attempts" does not exist"#),
        "error chain missing: {line}"
    );
}

/// Issue #106: when reading `alert_sections` fails during `GET /alerts/{id}`, the page still
/// renders 200 OK with default section states and logs a WARN with `actor` and `alert`.
#[tokio::test]
async fn alert_page_sections_failure_logs_actor_and_alert() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (alert_id, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let path = format!("/alerts/{alert_id}");

    // Pin `alert_details` open so the failure path visibly falls back to the default closed state.
    let pin = stack
        .post(
            "/preferences/alert-section",
            &[
                ("section", "alert_details"),
                ("open", "true"),
                ("next", &path),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(pin.status(), StatusCode::SEE_OTHER);

    // Control: before breaking `service.user_preferences`, loading the alert page renders the
    // pinned section open without logging an `alert_sections` warning.
    captured.clear();
    let control = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_html = control.text().await.expect("a page");
    assert!(
        control_html.contains(r#"data-section-id="alert_details" open>"#),
        "expected pinned section open in control page"
    );
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading alert_sections failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    // Rename `service.user_preferences` so `alert_sections` hits a real Postgres error while the
    // page still renders with default section states.
    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames service.user_preferences");

    captured.clear();
    let response = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.expect("a page");
    assert!(
        html.contains(r#"data-section-id="alert_details">"#),
        "expected default closed section after alert_sections failure"
    );

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading alert_sections failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one alert_sections warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("alert={alert_id}")), "{line}");
}

/// Issue #106: when checking the session during a live alert stream heartbeat fails with a
/// database error, the stream ends and logs a WARN with `actor` and `root`.
#[tokio::test]
async fn live_alert_stream_session_check_failure_logs_actor_and_root() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_millis(200),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (alert_id, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let version = stack.page_version(alert_id, &session).await;
    let live = format!("/alerts/{alert_id}/live?v={version}");

    captured.clear();
    let mut stream = stack.open_stream(&live, &session).await;
    assert_eq!(stream.status(), StatusCode::OK);
    // hang guard: one heartbeat comes within 200 ms; a minute only keeps a stalled stream from
    // hanging the run
    let (beats, ended) = read_stream(&mut stream, std::time::Duration::from_secs(60), |text| {
        text.matches(": heartbeat\n").count() >= 1
    })
    .await;
    assert!(!ended, "{beats}");

    // Control: a healthy heartbeat logs no session-check warning.
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream couldn't check its session")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    // Clear before renaming so a heartbeat firing immediately after the DDL is still captured.
    captured.clear();
    sqlx::query("ALTER TABLE service.sessions RENAME TO sessions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames service.sessions");

    // hang guard: the next heartbeat, 200 ms away, hits the database error and ends the stream
    let (body, ended) =
        read_stream(&mut stream, std::time::Duration::from_secs(60), |_| false).await;
    assert!(ended, "the stream ended on session check failure: {body}");
    stack.wait_until_closed().await;

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream couldn't check its session")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one session-check warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("root={alert_id}")), "{line}");
}

/// Issue #105: when `alert_sections` hits a database error during `GET /alerts/{id}`, the page
/// still renders 200 OK with default sections and logs a WARN with `actor` and the error source
/// chain.
#[tokio::test]
async fn alert_page_sections_failure_logs_warn_with_error_chain() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (alert_id, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let path = format!("/alerts/{alert_id}");

    captured.clear();
    let control = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading alert_sections failed, so the page has the defaults")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames service.user_preferences");

    captured.clear();
    let response = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading alert_sections failed, so the page has the defaults")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one alert_sections warning in:\n{logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "service.user_preferences" does not exist"#),
        "error chain missing: {line}"
    );
}

/// Issue #105: when `alert_work` hits a database error during `GET /alerts/{id}`, the page still
/// renders 200 OK and logs a WARN with `actor`, `alert`, and the error source chain.
#[tokio::test]
async fn alert_page_work_failure_logs_warn_with_error_chain() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (alert_id, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let path = format!("/alerts/{alert_id}");

    captured.clear();
    let control = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an alert's analysis work failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("ALTER TABLE queue.root_completions RENAME TO root_completions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames queue.root_completions");

    captured.clear();
    let response = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an alert's analysis work failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one alert_work warning in:\n{logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("alert={alert_id}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "queue.root_completions" does not exist"#),
        "error chain missing: {line}"
    );
}

/// Issue #105: when `alert_work` hits a database error during `GET /alerts/{id}/live`, the stream
/// still pushes the tree event and logs a WARN with `actor`, `root`, and the error source chain.
#[tokio::test]
async fn live_alert_stream_work_failure_logs_warn_with_error_chain() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_secs(60),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;

    sqlx::query("ALTER TABLE queue.root_completions RENAME TO root_completions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames queue.root_completions");

    captured.clear();
    let mut stream = stack
        .open_stream(&format!("/alerts/{root}/live?v=stale&w=&o="), &session)
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    // hang guard: the initial draw pushes immediately because v=stale differs from the tree version
    let (initial, ended) = read_stream(&mut stream, std::time::Duration::from_secs(60), |t| {
        t.contains("\n\n")
    })
    .await;
    assert!(
        !ended && initial.contains("datastar-patch-elements"),
        "{initial}"
    );
    drop(stream);
    stack.wait_until_closed().await;

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream couldn't read the analysis work")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one live stream work warning in:\n{logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("root={root}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "queue.root_completions" does not exist"#),
        "error chain missing: {line}"
    );
}

/// Issue #105: when `authenticate_request` hits a database error during a live alert stream
/// heartbeat, the stream ends and logs a WARN with `actor` and the error source chain.
#[tokio::test]
async fn live_alert_stream_session_check_failure_logs_warn_with_error_chain() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_millis(100),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;

    let mut stream = stack
        .open_stream(&format!("/alerts/{root}/live?v=stale&w=&o="), &session)
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    // hang guard: the initial draw pushes immediately because v=stale differs from the tree version
    let (initial, ended) = read_stream(&mut stream, std::time::Duration::from_secs(60), |t| {
        t.contains("\n\n")
    })
    .await;
    assert!(
        !ended && initial.contains("datastar-patch-elements"),
        "{initial}"
    );

    captured.clear();
    sqlx::query("ALTER TABLE service.sessions RENAME TO sessions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames service.sessions");

    // hang guard: the next heartbeat, 100 ms away, hits the session table error and ends the stream
    let (body, ended) =
        read_stream(&mut stream, std::time::Duration::from_secs(60), |_| false).await;
    assert!(ended, "the stream ended on session check error: {body}");
    stack.wait_until_closed().await;

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream couldn't check its session")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one live stream session-check warning in:\n{logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "service.sessions" does not exist"#),
        "error chain missing: {line}"
    );
}

/// Issue #107: cancelling the GUI's shutdown token ends open `/alerts/{id}/live` SSE streams with
/// EOF and releases their watch and stream admission slots, both while idle and during the redraw
/// throttle wait.
#[tokio::test]
async fn live_alert_stream_ends_on_shutdown() {
    let shutdown = tokio_util::sync::CancellationToken::new();
    let stack = stack_from(|service| {
        Gui::with_limits(
            service,
            Transport::Plain,
            LiveLimits {
                heartbeat: std::time::Duration::from_secs(60),
                ..LiveLimits::default()
            },
        )
        .with_shutdown(shutdown.clone())
        .with_sse_keepalive(std::time::Duration::from_millis(100))
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root_idle, _) = splunk_alert(&stack).await;
    let (root_active, fqdn_active) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let version = stack.page_version(root_idle, &session).await;
    let work = stack.page_work(root_idle, &session).await;
    let live_idle = format!("/alerts/{root_idle}/live?v={version}&w={work}&o=");

    let mut idle = stack.open_stream(&live_idle, &session).await;
    assert_eq!(idle.status(), StatusCode::OK);
    // While the shutdown token is uncancelled, the stream stays open and emits keepalives.
    // hang guard: one 100 ms keepalive arrives well within 15 s; the timeout only prevents a hang
    let (keepalive, ended) = read_stream(&mut idle, std::time::Duration::from_secs(15), |text| {
        text.contains(": \n\n")
    })
    .await;
    assert!(!ended, "uncancelled stream must stay open: {keepalive:?}");
    assert!(keepalive.contains(": \n\n"), "{keepalive:?}");

    // Open a second stream on a separate alert, behind the page, so it draws immediately and sets
    // `drawn_at` while `idle` remains parked on `root_idle`.
    let active_work = stack.page_work(root_active, &session).await;
    let mut active = stack
        .open_stream(
            &format!("/alerts/{root_active}/live?v=none&w={active_work}&o="),
            &session,
        )
        .await;
    assert_eq!(active.status(), StatusCode::OK);
    // hang guard: the initial tree patch arrives immediately; 15 s only prevents a hang
    let (initial, ended) = read_stream(&mut active, std::time::Duration::from_secs(15), |text| {
        text.contains("datastar-patch-elements") && text.ends_with("\n\n")
    })
    .await;
    assert!(!ended, "active stream must stay open: {initial:?}");
    assert_eq!(stack.service.watching(), 2);
    assert_eq!(stack.gui.open_streams(), 2);

    // Land a result on `root_active` only so `active` wakes into the `MIN_REDRAW` wait while
    // `idle` stays parked in the main `select!`.
    land(
        &stack,
        root_active,
        fqdn_active,
        "rdap_analyzer",
        &stub_result("rdap_analysis", "RDAP shutdown check"),
    )
    .await;
    shutdown.cancel();

    // hang guard: cancelling shutdown ends both streams immediately; 5 s only prevents a hang
    let (_, idle_ended) =
        read_stream(&mut idle, std::time::Duration::from_secs(5), |_| false).await;
    assert!(
        idle_ended,
        "idle live stream did not end with EOF on shutdown"
    );
    // hang guard: cancelling shutdown ends the woken stream immediately; 5 s only prevents a hang
    let (_, active_ended) =
        read_stream(&mut active, std::time::Duration::from_secs(5), |_| false).await;
    assert!(
        active_ended,
        "active live stream did not end with EOF on shutdown"
    );
    stack.wait_until_closed().await;

    // A stream opened after shutdown is already cancelled ends immediately with empty EOF.
    let mut late = stack
        .open_stream(
            &format!("/alerts/{root_idle}/live?v=none&w={work}&o="),
            &session,
        )
        .await;
    assert_eq!(late.status(), StatusCode::OK);
    // hang guard: already-cancelled stream returns EOF immediately; 5 s only prevents a hang
    let (late_body, late_ended) =
        read_stream(&mut late, std::time::Duration::from_secs(5), |_| false).await;
    assert!(
        late_ended,
        "stream opened after shutdown did not end with EOF"
    );
    assert_eq!(
        late_body, "",
        "stream opened after shutdown must not emit events"
    );
    stack.wait_until_closed().await;
}

/// Regression test for #66: each optional panel checks its permission once through the quiet gate
/// path instead of pre-checking with `holds` / `allowed` and checking again inside the read.
/// Comparing a viewer without the optional permission against one with it on a single-connection
/// pool proves both that an unauthorized load logs no WARN denial and that an authorized load runs
/// no extra `service.permissions` scan.
#[tokio::test]
async fn optional_panels_check_permission_once_and_log_no_denial() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by each test viewer's unique `actor` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let test_db = TestDb::new().await;
    // One pooled connection so every GUI query shares one Postgres backend and
    // `pg_stat_force_next_flush()` reports exact `service.permissions` scan counts.
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    let service = Service::new(single_db.clone(), orchestrator);
    let gui = Gui::with_limits(service.clone(), Transport::Plain, LiveLimits::default());
    let router = gui.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let task = tokio::spawn(async move {
        let served = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
        if let Err(e) = served {
            eprintln!("the GUI stopped: {e}");
        }
    });
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    let stack = Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    };

    // Set up one remediated alert attached to one event, all via `single_db`.
    let root = ace_core::tree::NewRoot {
        description: "a phish".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let alert = root.id;
    let delivery = format!("<{alert}@x>|alice@example.com");
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    ace_core::tree::upsert_observable(
        &mut tx,
        alert,
        &ace_results::NewObservable::new(ace_results::ObservableKind::EmailDelivery, &delivery),
    )
    .await
    .expect("adds delivery");
    tx.commit().await.expect("commits");
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = '2026-11-01T10:00:00Z'::timestamptz WHERE id = $1",
    )
    .bind(alert)
    .execute(single_db.pool())
    .await
    .expect("alerts");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', $1, 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .bind(&delivery)
    .execute(single_db.pool())
    .await
    .expect("adds remediation");
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[alert])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    let event: i64 = sqlx::query_scalar(
        "INSERT INTO events.events
             (creation_date, name, status_id, remediation_id, type_id, vector_id, risk_level_id,
              prevention_tool_id)
         VALUES ('2026-11-01'::date, 'remediated',
                 (SELECT id FROM events.statuses WHERE value = 'OPEN'),
                 (SELECT min(id) FROM events.remediations), (SELECT min(id) FROM events.types),
                 (SELECT min(id) FROM events.vectors), (SELECT min(id) FROM events.risk_levels),
                 (SELECT min(id) FROM events.prevention_tools))
         RETURNING id",
    )
    .fetch_one(single_db.pool())
    .await
    .expect("creates event");
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(event)
        .bind(alert)
        .execute(single_db.pool())
        .await
        .expect("attaches alert");

    // Viewers for each (without optional permission, with optional permission) pair.
    let alert_reader = user(&stack, "alert-reader").await;
    grant_to(&stack, &alert_reader, "alert", "read").await;
    let alert_reader_session = session_of(&stack, "alert-reader").await;

    let alert_writer = user(&stack, "alert-writer").await;
    grant_to(&stack, &alert_writer, "alert", "read").await;
    grant_to(&stack, &alert_writer, "alert", "write").await;
    let alert_writer_session = session_of(&stack, "alert-writer").await;
    stack
        .service
        .add_alert_comment(&alert_writer, &[alert], "triage note")
        .await
        .expect("adds comment");

    let empty_event: i64 = sqlx::query_scalar(
        "INSERT INTO events.events
             (creation_date, name, status_id, remediation_id, type_id, vector_id, risk_level_id,
              prevention_tool_id)
         VALUES ('2026-11-01'::date, 'empty',
                 (SELECT id FROM events.statuses WHERE value = 'OPEN'),
                 (SELECT min(id) FROM events.remediations), (SELECT min(id) FROM events.types),
                 (SELECT min(id) FROM events.vectors), (SELECT min(id) FROM events.risk_levels),
                 (SELECT min(id) FROM events.prevention_tools))
         RETURNING id",
    )
    .fetch_one(single_db.pool())
    .await
    .expect("creates empty event");

    let alert_rem_reader = user(&stack, "alert-rem-reader").await;
    grant_to(&stack, &alert_rem_reader, "alert", "read").await;
    grant_to(&stack, &alert_rem_reader, "remediation", "read").await;
    let alert_rem_reader_session = session_of(&stack, "alert-rem-reader").await;

    let event_only_reader = user(&stack, "event-only-reader").await;
    grant_to(&stack, &event_only_reader, "event", "read").await;
    let event_only_reader_session = session_of(&stack, "event-only-reader").await;

    let event_reader = user(&stack, "event-reader").await;
    grant_to(&stack, &event_reader, "event", "read").await;
    grant_to(&stack, &event_reader, "alert", "read").await;
    let event_reader_session = session_of(&stack, "event-reader").await;

    let event_rem_reader = user(&stack, "event-rem-reader").await;
    grant_to(&stack, &event_rem_reader, "event", "read").await;
    grant_to(&stack, &event_rem_reader, "alert", "read").await;
    grant_to(&stack, &event_rem_reader, "remediation", "read").await;
    let event_rem_reader_session = session_of(&stack, "event-rem-reader").await;

    let cache_writer = user(&stack, "cache-writer").await;
    grant_to(&stack, &cache_writer, "admin", "read").await;
    grant_to(&stack, &cache_writer, "cache", "write").await;
    let cache_writer_session = session_of(&stack, "cache-writer").await;

    let cache_op = user(&stack, "cache-op").await;
    grant_to(&stack, &cache_op, "admin", "read").await;
    grant_to(&stack, &cache_op, "cache", "write").await;
    grant_to(&stack, &cache_op, "cache", "read").await;
    let cache_op_session = session_of(&stack, "cache-op").await;

    let perm_scans = || {
        let pool = single_db.pool().clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes stats");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears snapshot");
            sqlx::query_scalar::<_, i64>(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'service' AND relname = 'permissions'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads permissions scans")
        }
    };

    let fetch = |path: &str, session: &str| {
        let req = stack.get(path).header("cookie", cookie(session));
        let path = path.to_owned();
        async move {
            let resp = req.send().await.expect("answered");
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            resp.text().await.expect("body")
        }
    };

    let alert_path = format!("/alerts/{alert}");
    let event_path = format!("/events/{event}");
    let empty_event_path = format!("/events/{empty_event}");
    let cache_path = "/admin/cache/modules/rdap_analyzer/invalidate";

    // Warm up saved-filter seeding and prepared statements before counting scans.
    let _ = fetch("/", &alert_reader_session).await;

    let cases: [(&str, &str, &Actor, &str, &str, &str); 6] = [
        (
            "list remediation column",
            "/alerts/list",
            &alert_reader,
            &alert_reader_session,
            &alert_rem_reader_session,
            "coverage-remediated",
        ),
        (
            "list owner choices",
            "/",
            &alert_reader,
            &alert_reader_session,
            &alert_writer_session,
            r#"formaction="/alerts/owner""#,
        ),
        (
            "alert remediation timeline",
            &alert_path,
            &alert_reader,
            &alert_reader_session,
            &alert_rem_reader_session,
            "<summary>Remediation ",
        ),
        (
            "event alert comments",
            &event_path,
            &event_only_reader,
            &event_only_reader_session,
            &event_reader_session,
            "triage note",
        ),
        (
            "event coverage badges",
            &event_path,
            &event_reader,
            &event_reader_session,
            &event_rem_reader_session,
            "coverage-remediated",
        ),
        (
            "cache confirm active stats",
            cache_path,
            &cache_writer,
            &cache_writer_session,
            &cache_op_session,
            "<b>0</b> active cached entries",
        ),
    ];

    for (label, path, without_actor, without_session, with_session, marker) in cases {
        captured.clear();
        let before_without = perm_scans().await;
        let html_without = fetch(path, without_session).await;
        let scans_without = perm_scans().await - before_without;
        let logs = captured.text();
        let warnings: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains(" WARN ") && line.contains(&without_actor.to_string()))
            .collect();
        assert!(
            warnings.is_empty(),
            "{label}: unauthorized load logged warning: {warnings:#?}"
        );
        assert!(
            !html_without.contains(marker),
            "{label}: unauthorized page unexpectedly contained {marker:?}"
        );

        let before_with = perm_scans().await;
        let html_with = fetch(path, with_session).await;
        let scans_with = perm_scans().await - before_with;
        assert!(
            html_with.contains(marker),
            "{label}: authorized page missing {marker:?}"
        );
        assert_eq!(
            scans_with, scans_without,
            "{label}: authorized load ran extra service.permissions scans ({scans_with} vs {scans_without})"
        );
    }

    // An event with no alerts skips both optional alert reads (comments and remediation coverage),
    // saving two `service.permissions` scans and logging no warnings.
    captured.clear();
    let _ = fetch(&empty_event_path, &event_only_reader_session).await;
    let empty_logs = captured.text();
    let empty_warnings: Vec<&str> = empty_logs
        .lines()
        .filter(|line| line.contains(" WARN ") && line.contains(&event_only_reader.to_string()))
        .collect();
    assert!(
        empty_warnings.is_empty(),
        "empty event load logged warning: {empty_warnings:#?}"
    );
    let before_non_empty = perm_scans().await;
    let _ = fetch(&event_path, &event_reader_session).await;
    let scans_non_empty = perm_scans().await - before_non_empty;
    let before_empty = perm_scans().await;
    let _ = fetch(&empty_event_path, &event_reader_session).await;
    let scans_empty = perm_scans().await - before_empty;
    assert_eq!(
        scans_non_empty - scans_empty,
        2,
        "empty event should skip both alert_comments and remediation_coverage permission scans \
         (non-empty={scans_non_empty}, empty={scans_empty})"
    );
}

/// When reading remediation coverage fails during `GET /events/{id}`, the page still renders
/// 200 OK without coverage badges and logs a WARN with `actor`, `event`, and the error source
/// chain.
#[tokio::test]
async fn event_page_remediation_coverage_failure_logs_actor_event_and_error_chain() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_to(&stack, &alice, "event", "read").await;
    grant_to(&stack, &alice, "alert", "read").await;
    grant_to(&stack, &alice, "remediation", "read").await;
    let session = session_of(&stack, "alice").await;

    let (alert, _) = splunk_alert(&stack).await;
    let event = gui_event(&stack, "remediated event", "2026-11-01", "OPEN").await;
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(event)
        .bind(alert)
        .execute(stack.test_db.db().pool())
        .await
        .expect("attaches alert");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    ace_core::tree::upsert_observable(
        &mut tx,
        alert,
        &ace_results::NewObservable::new(
            ace_results::ObservableKind::EmailDelivery,
            "<m@x>|bob@example.com",
        ),
    )
    .await
    .expect("adds delivery");
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<m@x>|bob@example.com', 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("adds remediation");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[alert])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");

    let path = format!("/events/{event}");
    let get = || stack.get(&path).header("cookie", cookie(&session)).send();

    // Control: before breaking `queue.remediation_coverage`, the coverage badge renders without warning.
    captured.clear();
    let control = get().await.expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_body = control.text().await.expect("a page");
    assert!(
        control_body.contains("coverage-remediated"),
        "{control_body}"
    );
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading the alerts' remediation coverage failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("ALTER TABLE queue.remediation_coverage RENAME TO remediation_coverage_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames queue.remediation_coverage");

    captured.clear();
    let response = get().await.expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("a page");
    assert!(body.contains("remediated event"), "{body}");
    assert!(!body.contains("coverage-"), "{body}");

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading the alerts' remediation coverage failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one remediation coverage warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("event={event}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "queue.remediation_coverage" does not exist"#),
        "error chain missing: {line}"
    );
}

/// When reading alert comments fails during `GET /events/{id}`, the page still renders 200 OK
/// without comments and logs a WARN with `actor`, `event`, and the error source chain.
#[tokio::test]
async fn event_page_alert_comments_failure_logs_actor_event_and_error_chain() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_to(&stack, &alice, "event", "read").await;
    grant_to(&stack, &alice, "alert", "read").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;

    let (alert, _) = splunk_alert(&stack).await;
    let event = gui_event(&stack, "commented event", "2026-11-01", "OPEN").await;
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(event)
        .bind(alert)
        .execute(stack.test_db.db().pool())
        .await
        .expect("attaches alert");
    stack
        .service
        .add_alert_comment(&alice, &[alert], "escalated to tier 2")
        .await
        .expect("adds comment");

    let path = format!("/events/{event}");
    let get = || stack.get(&path).header("cookie", cookie(&session)).send();

    // Control: before breaking `analysis.alert_comments`, the comment renders without warning.
    captured.clear();
    let control = get().await.expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_body = control.text().await.expect("a page");
    assert!(
        control_body.contains("escalated to tier 2"),
        "{control_body}"
    );
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an event's alerts' comments failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("ALTER TABLE analysis.alert_comments RENAME TO alert_comments_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames analysis.alert_comments");

    captured.clear();
    let response = get().await.expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("a page");
    assert!(body.contains("commented event"), "{body}");
    assert!(!body.contains("escalated to tier 2"), "{body}");

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading an event's alerts' comments failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one alert comments warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("event={event}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "analysis.alert_comments" does not exist"#),
        "error chain missing: {line}"
    );
}

/// When reading assignable owner choices fails during `GET /`, the alert list still renders
/// 200 OK without Assign controls and logs a WARN with `actor` and the error source chain.
#[tokio::test]
async fn alert_list_owner_options_failure_logs_actor_and_error_chain() {
    // The test HTTP server handles requests on a spawned tokio worker thread, so capture all
    // threads and filter every log assertion by this test's unique `actor={alice}` UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let _ = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;

    // Wrap `service.users` in a read-only view (safe inside `Gate::read_if_allowed`'s
    // `SET TRANSACTION READ ONLY` snapshot) gated by a flag table so we can run a control request
    // and then fail only `owner_choices_in`'s `ORDER BY` query while session auth still works.
    sqlx::raw_sql(
        "CREATE TABLE service.fail_owner_choices (armed boolean NOT NULL);
         INSERT INTO service.fail_owner_choices VALUES (false);
         ALTER TABLE service.users RENAME TO users_backing;
         CREATE FUNCTION service.read_users()
         RETURNS SETOF service.users_backing
         LANGUAGE plpgsql AS $$
         BEGIN
             IF (SELECT armed FROM service.fail_owner_choices)
                AND current_query() LIKE '%ORDER BY lower(COALESCE(display_name, username::text)), id%'
             THEN
                 RAISE EXCEPTION 'simulated owner choices error';
             END IF;
             RETURN QUERY SELECT * FROM service.users_backing;
         END;
         $$;
         CREATE VIEW service.users AS SELECT * FROM service.read_users();",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("installs failing users view");

    let get = || stack.get("/").header("cookie", cookie(&session)).send();

    // Control: while disarmed, the Assign controls render without warning.
    captured.clear();
    let control = get().await.expect("answered");
    assert_eq!(control.status(), StatusCode::OK);
    let control_body = control.text().await.expect("a page");
    assert!(
        control_body.contains(r#"formaction="/alerts/owner""#),
        "{control_body}"
    );
    let control_logs = captured.text();
    let control_warned: Vec<&str> = control_logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading who an alert can be assigned to failed")
        })
        .collect();
    assert!(
        control_warned.is_empty(),
        "unexpected warning before failure: {control_warned:#?}"
    );

    sqlx::query("UPDATE service.fail_owner_choices SET armed = true")
        .execute(stack.test_db.db().pool())
        .await
        .expect("arms failure");

    captured.clear();
    let response = get().await.expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("a page");
    assert!(!body.contains(r#"formaction="/alerts/owner""#), "{body}");

    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("reading who an alert can be assigned to failed")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "expected one owner choices warning in {logs}"
    );
    let line = warned[0];
    assert!(line.contains(" WARN "), "{line}");
    assert!(
        line.contains("error.sources=[simulated owner choices error"),
        "error chain missing: {line}"
    );
}

/// Issue #202: Save to Event after a bulk disposition hides when the `event:write` lookup fails,
/// as it does for a viewer without the grant, but only the failure logs a warning, with the actor,
/// the permission and the cause. The disposition itself still lands.
#[tokio::test]
async fn a_failed_event_write_lookup_hides_save_to_event_and_warns() {
    // all threads: the handler logs on the server's task; `warned` keeps only lines naming this
    // test's own user, so another test in the process can't add one
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let denied = list_alert(&stack, "denied", "2026-01-01T10:00:00Z", None).await;
    let granted = list_alert(&stack, "granted", "2026-01-02T10:00:00Z", None).await;
    let failing = list_alert(&stack, "failing", "2026-01-03T10:00:00Z", None).await;
    let dispose = |alert: uuid::Uuid| {
        stack.confirm_disposition(
            &session,
            vec![
                ("disposition", "SITE_CHECKED".to_owned()),
                ("next", "/".to_owned()),
                ("alert", alert.to_string()),
            ],
        )
    };
    let warned = |logs: &str| -> Vec<String> {
        logs.lines()
            .filter(|line| {
                line.contains("checking event:write failed")
                    && line.contains(&format!("actor={alice}"))
            })
            .map(str::to_owned)
            .collect()
    };

    // without event:write the button is hidden and nothing is logged about it
    captured.clear();
    let response = dispose(denied).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(page.contains("1 alert dispositioned"), "{page}");
    assert!(!page.contains("Save to Event"), "{page}");
    let logs = captured.text();
    assert_eq!(
        warned(&logs),
        Vec::<String>::new(),
        "a denied grant is quiet:\n{logs}"
    );

    // with it, the button shows
    grant_to(&stack, &alice, "event", "write").await;
    let page = dispose(granted).await.text().await.expect("a page");
    assert!(page.contains("1 alert dispositioned"), "{page}");
    assert!(page.contains("Save to Event"), "{page}");

    // Fail every permission read once `failing` holds SITE_CHECKED, which is only after the
    // disposition wrote it: `alert:write` is checked before, `event:write` after.
    sqlx::raw_sql(
        "CREATE TABLE service.failing_after (id uuid NOT NULL);
         ALTER TABLE service.group_members RENAME TO group_members_backing;
         CREATE FUNCTION service.read_group_members()
         RETURNS SETOF service.group_members_backing
         LANGUAGE plpgsql AS $$
         BEGIN
             IF EXISTS (SELECT 1 FROM analysis.roots JOIN service.failing_after USING (id)
                        WHERE disposition = 'SITE_CHECKED') THEN
                 RAISE EXCEPTION 'simulated permission lookup failure';
             END IF;
             RETURN QUERY SELECT * FROM service.group_members_backing;
         END;
         $$;
         CREATE VIEW service.group_members AS SELECT * FROM service.read_group_members();",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("installs the failing group_members view");
    sqlx::query("INSERT INTO service.failing_after (id) VALUES ($1)")
        .bind(failing)
        .execute(stack.test_db.db().pool())
        .await
        .expect("names the alert");

    captured.clear();
    let response = dispose(failing).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(page.contains("1 alert dispositioned"), "{page}");
    assert!(
        !page.contains("Save to Event"),
        "hidden on a failed lookup: {page}"
    );
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(failing)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(disposition.as_deref(), Some("SITE_CHECKED"));
    let logs = captured.text();
    let lines = warned(&logs);
    let [line] = lines.as_slice() else {
        panic!("one warning for the failed lookup, got:\n{logs}");
    };
    assert!(line.contains(" WARN "), "{line}");
    assert!(line.contains(&format!("actor={alice}")), "{line}");
    assert!(
        line.contains("simulated permission lookup failure"),
        "{line}"
    );
}
