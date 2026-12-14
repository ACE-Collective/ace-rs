//! Shared checks for each workspace the binary can serve. See docs/workspace-checks.md.

use super::*;
use ace_gui::workspace::{CLASSIC, REGISTERED};
use std::time::Duration;
use uuid::Uuid;

struct Case {
    stack: Stack,
    analyst: String,
    reader: String,
    prior: Uuid,
    threat: Uuid,
    repeat: Uuid,
}

async fn fixture(metrics: bool) -> Case {
    let stack = stack_from(|service| {
        Gui::with_limits(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: metrics,
                ..Default::default()
            }),
            Transport::Plain,
            LiveLimits {
                heartbeat: Duration::from_millis(250),
                ..Default::default()
            },
        )
        .with_workspace(stable("classic", REGISTERED))
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    grant_alert_read(&stack, &user(&stack, "bob").await).await;
    let prior = upload(&stack, 1, "store.example.org", 13).await;
    stack
        .service
        .disposition(
            &alice,
            prior,
            "FALSE_POSITIVE",
            None,
            Some("Approved backup"),
        )
        .await
        .unwrap();
    let threat = upload(&stack, 2, "store.example.org", 13).await;
    conflicting_check(&stack, threat).await;
    let repeat = upload(&stack, 3, "store.example.org", 13).await;
    index_uploads(&stack).await;
    Case {
        analyst: session_of(&stack, "alice").await,
        reader: session_of(&stack, "bob").await,
        stack,
        prior,
        threat,
        repeat,
    }
}

fn registered() -> impl Iterator<Item = &'static Workspace> {
    std::iter::once(&CLASSIC).chain(REGISTERED)
}

fn renderer(workspace: &'static Workspace, screen: &str, custom: bool) -> &'static Workspace {
    let expected = if custom { workspace } else { &CLASSIC };
    eprintln!(
        "{} {screen} uses {} v{}",
        workspace.id, expected.id, expected.version
    );
    expected
}

fn check_page(page: &str, workspace: &Workspace, expected: &Workspace) {
    assert_eq!(
        attribute(page, "data-workspace").as_deref(),
        Some(workspace.id)
    );
    assert_eq!(
        attribute(page, "data-renderer").as_deref(),
        Some(expected.id)
    );
    assert_eq!(
        attribute(page, "data-version"),
        Some(expected.version.to_string())
    );
}

#[tokio::test]
async fn each_screen_keeps_the_selected_alert_and_permissions() {
    let Case {
        stack,
        analyst,
        reader,
        prior,
        threat,
        repeat,
    } = fixture(false).await;
    for workspace in registered() {
        let id = workspace.id;
        let queue = renderer(workspace, "queue", workspace.queue.is_some());
        let list = get(
            &stack,
            &analyst,
            &format!("/?sort=alert_date&dir=desc&workspace={id}"),
        )
        .await;
        check_page(&list, workspace, queue);
        let refresh = attribute(&list, "data-refresh").unwrap();
        assert!(refresh.contains(&format!("workspace={id}")), "{refresh}");
        let fragment = get(&stack, &analyst, &refresh).await;
        assert!(list.contains(&fragment), "{id} queue refresh");
        assert_eq!(
            crate::alert_list::row_ids(&fragment),
            [repeat, threat, prior].map(|id| id.to_string())
        );

        let preview = renderer(workspace, "preview", workspace.preview.is_some());
        // The preview fragment has no shell with a renderer attribute.
        let logs = ace_testkit::LogCapture::this_thread();
        let body = get(
            &stack,
            &analyst,
            &format!("/alerts/{threat}/preview?workspace={id}"),
        )
        .await;
        contains_all(
            &body,
            &[
                &format!(r#"href="/alerts/{threat}""#),
                "Destination on block list",
            ],
        );
        let trace = logs.text();
        assert!(
            trace.lines().any(|line| line.contains("drawing GUI screen")
                && line.contains("screen=\"preview\"")
                && line.contains(&format!("renderer=\"{}\"", preview.id))
                && line.contains(&format!("version={}", preview.version))),
            "{trace}"
        );
        drop(logs);

        let investigation = renderer(
            workspace,
            "investigation",
            workspace.investigation.is_some(),
        );
        let path = format!("/alerts/{threat}?workspace={id}");
        let page = get(&stack, &analyst, &path).await;
        check_page(&page, workspace, investigation);
        let form = drawn_form(&page, r#"class="inline disposition">"#, None);
        assert!(
            form.contains(&("alert".into(), threat.to_string())),
            "{id} {form:?}"
        );
        let limited = get(&stack, &reader, &path).await;
        check_page(&limited, workspace, investigation);
        assert!(!limited.contains("id=\"alert-disposition\""));
    }
}

#[tokio::test]
async fn decisions_require_confirmation_and_update_only_the_reviewed_alert() {
    for workspace in registered() {
        for metrics in [false, true] {
            eprintln!(
                "{} review, failed write, live update and expiry, metrics={metrics}",
                workspace.id
            );
            let Case {
                stack,
                analyst,
                reader,
                prior,
                threat,
                repeat,
            } = fixture(metrics).await;
            let path = format!("/alerts/{repeat}?workspace={}", workspace.id);
            let page = get(&stack, &analyst, &path).await;
            let mut form = drawn_form(&page, r#"class="inline disposition">"#, None);
            set(&mut form, "disposition", "FALSE_POSITIVE");
            set(&mut form, "comment", "Scheduled backup");
            let before = stack.audit_count().await;
            let review = stack.disposition_post(&analyst, &form).await;
            assert_eq!(review.status(), StatusCode::OK);
            let html = review.text().await.unwrap();
            let mut confirm = confirmation(&html);
            assert!(confirm.contains(&("alert".into(), repeat.to_string())));
            assert!(confirm.contains(&("confirm".into(), "FALSE_POSITIVE".into())));
            assert!(confirm.contains(&("workspace".into(), workspace.id.into())));
            let db = stack.test_db.db().pool();
            let unchanged = async || {
                let ids: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM analysis.roots WHERE disposition IS NOT NULL OR owner_id IS NOT NULL"
                ).fetch_all(db).await.unwrap();
                assert_eq!(ids, [prior]);
                assert_eq!(stack.audit_count().await, before);
            };
            unchanged().await;
            // A reader can replay the exact controls even when the page hid them.
            let denied = stack.disposition_post(&reader, &confirm).await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            unchanged().await;
            sqlx::query("ALTER TABLE analysis.alert_comments ADD CHECK (comment <> 'Reject me')")
                .execute(db)
                .await
                .unwrap();
            set(&mut confirm, "comment", "Reject me");
            let failed = stack.disposition_post(&analyst, &confirm).await;
            assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let retry = drawn_form(&failed.text().await.unwrap(), r#"class="retry">"#, None);
            assert!(retry.contains(&("comment".into(), "Reject me".into())));
            unchanged().await;
            let live = page
                .split("@get('")
                .find(|part| part.starts_with(&format!("/alerts/{repeat}/live?")))
                .unwrap()
                .split('\'')
                .next()
                .unwrap()
                .replace("&amp;", "&");
            assert!(
                live.contains(&format!("workspace={}", workspace.id)),
                "{live}"
            );
            let mut stream = stack.open_stream(&live, &reader).await;
            assert_eq!(stream.status(), StatusCode::OK);
            let guard = Duration::from_secs(60);
            read_event(&mut stream, guard, "heartbeat").await;
            set(&mut confirm, "comment", "Scheduled backup");
            let saved = stack.disposition_post(&analyst, &confirm).await;
            assert_eq!(saved.status(), StatusCode::OK);
            let (notice, _) = read_event(&mut stream, guard, "owner-notice").await;
            contains_all(&notice, &["alice", &format!(r#"href="/alerts/{repeat}""#)]);
            let rows: Vec<(Uuid, Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT id, disposition, (SELECT comment FROM analysis.alert_comments WHERE root_id=r.id)
                FROM analysis.roots r ORDER BY alerted_at"
            ).fetch_all(db).await.unwrap();
            assert_eq!(
                rows,
                [
                    (
                        prior,
                        Some("FALSE_POSITIVE".into()),
                        Some("Approved backup".into())
                    ),
                    (threat, None, None),
                    (
                        repeat,
                        Some("FALSE_POSITIVE".into()),
                        Some("Scheduled backup".into())
                    ),
                ]
            );
            assert_eq!(stack.audit_count().await, before + 1);
            check_decisions(&stack, workspace, metrics).await;
            sqlx::query("UPDATE service.sessions SET expires_at=now() - interval '1 second'")
                .execute(db)
                .await
                .unwrap();
            let (last, ended) = read_stream(&mut stream, guard, |_| false).await;
            assert!(ended, "stream stayed open after session expiry");
            contains_all(
                event_with(&last, "workspace-notice").expect("expiry notice"),
                &["Session expired", "Reload to sign in"],
            );
        }
    }
}

// A failed attempt and a completed decision on the same alert must carry the
// screen that drew the evidence, including an inherited investigation.
async fn check_decisions(stack: &Stack, workspace: &'static Workspace, enabled: bool) {
    let rows = sqlx::query(
        "SELECT workspace, workspace_version, screen, renderer, renderer_version, kind, outcome
        FROM workspace_metrics.events ORDER BY outcome",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    if !enabled {
        assert!(rows.is_empty());
        return;
    }
    let expected = renderer(
        workspace,
        "investigation",
        workspace.investigation.is_some(),
    );
    let outcomes = rows
        .iter()
        .map(|row| {
            use sqlx::Row;
            assert_eq!(row.get::<&str, _>("workspace"), workspace.id);
            assert_eq!(
                row.get::<i64, _>("workspace_version"),
                i64::from(workspace.version)
            );
            assert_eq!(row.get::<&str, _>("screen"), "investigation");
            assert_eq!(row.get::<&str, _>("renderer"), expected.id);
            assert_eq!(
                row.get::<i64, _>("renderer_version"),
                i64::from(expected.version)
            );
            (row.get::<&str, _>("kind"), row.get::<&str, _>("outcome"))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        outcomes,
        [
            ("technical_outcome", "denied"),
            ("technical_outcome", "failed"),
            ("confirmation", "false_positive"),
        ]
    );
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn contract_browser() {
    for workspace in registered() {
        for metrics in [true, false] {
            let id = workspace.id;
            eprintln!("{id} Chromium review, metrics={metrics}");
            let Case {
                stack,
                repeat,
                threat,
                ..
            } = fixture(metrics).await;
            let status = browser_check(
                &stack,
                "tests/contract_browser.py",
                &[
                    id,
                    &repeat.to_string(),
                    &threat.to_string(),
                    &metrics.to_string(),
                ],
            )
            .await
            .unwrap()
            .unwrap();
            assert!(status.success(), "{id} metrics={metrics}");
            let db = stack.test_db.db().pool();
            let targets: Vec<Uuid> = sqlx::query_scalar(
                "SELECT r.id FROM analysis.roots r JOIN analysis.alert_comments c ON c.root_id=r.id
                 WHERE disposition='FALSE_POSITIVE' AND c.comment='Matched'",
            )
            .fetch_all(db)
            .await
            .unwrap();
            assert_eq!(targets, [repeat]);
            assert_no_decision(&stack, threat).await;
            if !metrics {
                assert_eq!(
                    sqlx_count(
                        &stack.test_db,
                        "SELECT count(*) FROM workspace_metrics.events"
                    )
                    .await,
                    0
                );
                continue;
            }
            let preview = renderer(workspace, "preview", workspace.preview.is_some());
            let exposures: Vec<(String, i64)> = sqlx::query_as(
                "SELECT DISTINCT renderer, renderer_version FROM workspace_metrics.events
                 WHERE workspace=$1 AND screen='preview' AND kind='exposure'",
            )
            .bind(id)
            .fetch_all(db)
            .await
            .unwrap();
            assert_eq!(exposures, [(preview.id.into(), i64::from(preview.version))]);
            let investigation = renderer(
                workspace,
                "investigation",
                workspace.investigation.is_some(),
            );
            let expected = [
                "exposure",
                "investigation",
                "selection",
                "cancellation",
                "selection",
                "review",
                "confirmation",
            ];
            // The form can finish before the browser's last metrics request commits.
            let mut trail: Vec<String> = Vec::new();
            tokio::time::timeout(Duration::from_secs(30), async {
                let mut poll = tokio::time::interval(Duration::from_millis(50));
                while trail.len() < expected.len() {
                    poll.tick().await;
                    trail = sqlx::query_scalar(
                        "SELECT kind FROM workspace_metrics.events
                         WHERE workspace=$1 AND screen='investigation' AND renderer=$2 AND renderer_version=$3
                         AND (review_id,alert) IN (
                             SELECT review_id,alert FROM workspace_metrics.events WHERE kind='confirmation'
                             AND outcome='false_positive' AND bulk_count=1 AND has_comment
                         ) ORDER BY (timing->>'seq')::int",
                    )
                    .bind(id)
                    .bind(investigation.id)
                    .bind(i64::from(investigation.version))
                    .fetch_all(db)
                    .await
                    .unwrap();
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{id} timed out waiting for review events, saw {trail:?}"));
            assert_eq!(trail, expected, "{id}");
        }
    }
}
