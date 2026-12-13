use ace_gui::list::AlertList;
use ace_gui::workspace::{Investigation, Preview, Queue, Workspace, Workspaces};
use std::sync::LazyLock;

use crate::common::*;

#[tokio::test]
async fn an_old_overlay_still_draws_classic() {
    let settings = ace_sdk::Overlay::from_yaml("gui: {commonalities_priority_types: [user]}")
        .expect("old overlay")
        .gui
        .workspaces;
    assert_eq!(settings.default, "classic");
    check_classic_queue(Workspace::select(
        &settings.default,
        &settings.enabled,
        ace_gui::workspace::REGISTERED,
    ))
    .await;
}

async fn check_classic_queue(workspace: Workspaces) {
    let (stack, _, session) = signed_in(workspace).await;
    list_alert(&stack, "<invoice>", "2026-01-12T10:35:00Z", None).await;
    let html = get(&stack, &session, "/").await;
    let fragment = get(&stack, &session, "/alerts/list").await;
    contains_all(
        &fragment,
        &[r#"<div id="alert-list">"#, "&#60;invoice&#62;"],
    );
    assert!(html.contains(&fragment));
    assert!(!html.contains(&TRIAL_STYLE.url()));
    assert_eq!(
        attribute(&html, "data-renderer").as_deref(),
        Some("classic")
    );
    assert_eq!(attribute(&html, "data-version").as_deref(), Some("1"));
}

static TRIAL_STYLE: LazyLock<ace_gui::Asset> = LazyLock::new(|| {
    ace_gui::Asset::stylesheet(
        "trial",
        b".trial li { padding: 1rem; border-bottom: 1px solid; }",
    )
});

#[derive(Template)]
#[template(path = "tests/trial_list.html")]
struct TrialList<'a> {
    list: &'a AlertList,
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}{% block content %}
<h1>Trial queue</h1>
<div data-refresh="{{ refresh }}" data-on-interval__duration.2s="!document.hidden && @get(el.dataset.refresh)">{% include "tests/trial_list.html" %}</div>
{% endblock %}"#,
    ext = "html"
)]
struct TrialPage<'a> {
    layout: &'a Layout,
    refresh: &'a str,
    list: &'a AlertList,
}

pub(crate) const TRIAL: Workspace = Workspace {
    id: "trial",
    name: "Trial",
    version: 2,
    queue: Some(Queue {
        selection: false,
        page: |page| {
            TrialPage {
                layout: &page.layout,
                refresh: &page.view.refresh,
                list: &page.list,
            }
            .render()
        },
        refresh: |fragment| {
            TrialList {
                list: &fragment.list,
            }
            .render()
        },
    }),
    stylesheet: Some(&TRIAL_STYLE),
    preview: None,
    investigation: None,
};

async fn get(stack: &Stack, session: &str, path: &str) -> String {
    let response = stack
        .get(path)
        .header("cookie", cookie(session))
        .send()
        .await
        .expect("answers");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("policy")
        .to_owned();
    let html = response.text().await.expect("HTML");
    if path != "/alerts/list" {
        let nonce = attribute(&html, "data-nonce").expect("nonce");
        assert_eq!(policy, ace_gui::content_security_policy(&nonce));
        contains_all(
            &html,
            &[r#"src="/static/datastar-"#, r#"href="/static/ace."#],
        );
    }
    html
}

#[tokio::test]
async fn a_queue_only_workspace_refreshes_its_own_list() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain).with_workspace(Workspace::select(
            "trial",
            &["trial".into()],
            &[TRIAL],
        ))
    })
    .await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "<invoice> & memo", "2026-01-12T10:35:00Z", None).await;
    for path in ["/", "/alerts/list"] {
        let denied = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answers");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(!denied.text().await.expect("HTML").contains("trial"));
    }
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "admin", "read").await;
    let page = get(&stack, &session, "/").await;
    let fragment = get(&stack, &session, "/alerts/list").await;
    assert_eq!(attribute(&page, "data-renderer").as_deref(), Some("trial"));
    assert_eq!(attribute(&page, "data-version").as_deref(), Some("2"));
    assert_eq!(
        attribute(&page, "data-refresh").as_deref(),
        Some("/alerts/list?workspace=trial")
    );
    let style = TRIAL_STYLE.url();
    assert!(page.contains(&style));
    let asset = stack.get(&style).send().await.expect("CSS");
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(asset.headers()["content-type"], "text/css; charset=utf-8");
    assert_eq!(
        asset.bytes().await.expect("bytes").as_ref(),
        TRIAL_STYLE.bytes
    );
    contains_all(
        &fragment,
        &[
            r#"<ul id="alert-list" class="trial">"#,
            "&#60;invoice&#62; &#38; memo",
        ],
    );
    assert!(page.contains(&fragment), "{fragment} missing from {page}");
    assert!(!fragment.contains("<invoice>"));

    let investigation = get(&stack, &session, &format!("/alerts/{id}")).await;
    assert_eq!(
        attribute(&investigation, "data-renderer").as_deref(),
        Some("classic")
    );
    assert_eq!(
        attribute(&investigation, "data-version").as_deref(),
        Some("1")
    );
    contains_all(
        &investigation,
        &[r#"id="alert-tree""#, "&#60;invoice&#62; &#38; memo"],
    );
    assert!(!investigation.contains(&style));
    for path in ["/preferences", "/admin"] {
        let shared = get(&stack, &session, path).await;
        assert!(!shared.contains(&style));
        assert!(!shared.contains("Trial queue"));
    }
}

#[test]
fn only_registered_enabled_defaults_are_available() {
    use ace_gui::workspace::{CLASSIC, REGISTERED};

    for (default, enabled, expected_warning) in [
        ("trial", vec!["classic".into()], Some("trial")),
        ("gone", vec!["gone".into(), "gone".into()], Some("gone")),
        ("classic", vec!["trial".into()], None),
        ("classic", vec!["gone".into()], Some("gone")),
    ] {
        let (selected, logs) =
            ace_testkit::capture_logs(|| Workspace::select(default, &enabled, &[TRIAL]));
        assert_eq!(selected.default.id, CLASSIC.id);
        let warnings = logs
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect::<Vec<_>>();
        if let Some(id) = expected_warning {
            assert_eq!(warnings.len(), 1, "{logs}");
            assert!(warnings[0].contains(id), "{logs}");
        } else {
            assert!(warnings.is_empty(), "{logs}");
        }
    }

    let selected = Workspace::select("trial", &["trial".into()], &[TRIAL]);
    assert_eq!(selected.default.id, "trial");
    assert_eq!(selected.default.queue().0.id, "trial");
    let (renderer, preview) = selected.default.preview();
    assert_eq!(renderer.id, "classic");
    let alert = fixture_summary(uuid::Uuid::from_u128(1), "<trial>", None);
    let html = preview(&Preview { alert: &alert }).expect("preview");
    assert!(html.contains("&#60;trial&#62;"));
    assert_eq!(selected.default.investigation().0.id, "classic");
    assert_eq!(
        Workspace::select("classic", &[], REGISTERED).default.name,
        "Classic"
    );
}

#[derive(Template)]
#[template(path = "tests/trial_tree.html")]
struct TrialTree {
    total: usize,
}

#[derive(Template)]
#[template(
    source = r#"{% extends "base.html" %}{% block content %}
<h1>{{ page.title }}</h1>
<section data-init="@get('/alerts/{{ page.id }}/live?v={{ page.version }}&amp;workspace={{ layout.workspace.id }}')">{% include "tests/trial_tree.html" %}</section>
{% endblock %}"#,
    ext = "html"
)]
struct InvestigationPage<'a> {
    layout: &'a Layout,
    page: &'a AlertPage,
    total: usize,
}

const CUSTOM: Workspace = Workspace {
    queue: None,
    preview: Some(|preview| Ok(format!("<aside>{}</aside>", preview.alert.id))),
    investigation: Some(Investigation {
        page: |page| {
            InvestigationPage {
                layout: &page.layout,
                page,
                total: page.tree.total,
            }
            .render()
        },
        tree: |fragment| {
            TrialTree {
                total: fragment.tree.total,
            }
            .render()
        },
        work: |_| Ok(r#"<section id="alert-work">Trial work</section>"#.into()),
        owner: |notice| {
            Ok(format!(
                r#"<p id="owner-notice">Trial owner of {}</p>"#,
                notice.alert
            ))
        },
    }),
    ..TRIAL
};

#[test]
fn a_custom_preview_renders_the_selected_alert() {
    let alert = fixture_summary(uuid::Uuid::from_u128(1), "Trial", None);
    let (renderer, preview) = CUSTOM.preview();
    assert_eq!(renderer.id, "trial");
    assert_eq!(
        preview(&Preview { alert: &alert }).expect("preview"),
        format!("<aside>{}</aside>", alert.id)
    );
}

#[tokio::test]
async fn a_workspace_without_a_queue_loads_and_refreshes_classic() {
    check_classic_queue(Workspace::select("trial", &["trial".into()], &[CUSTOM])).await;
}

#[tokio::test]
async fn an_investigation_versions_and_streams_its_own_tree() {
    let (stack, alice, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[CUSTOM])).await;
    let id = list_alert(&stack, "One <alert>", "2026-01-12T10:35:00Z", None).await;
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    let tree = r#"<div id="alert-tree" class="custom">0 observables</div>"#;
    let version = hex::encode(&Sha256::digest(tree.as_bytes())[..8]);
    contains_all(
        &page,
        &[
            tree,
            "One &#60;alert&#62;",
            &format!("/live?v={version}&amp;workspace=trial"),
            &TRIAL_STYLE.url(),
        ],
    );
    let mut stream = stack
        .open_stream(&format!("/alerts/{id}/live?w=stale"), &session)
        .await;
    let within = std::time::Duration::from_secs(10);
    let (updates, _) = read_stream(&mut stream, within, |text| {
        event_with(text, "alert-tree").is_some() && event_with(text, "alert-work").is_some()
    })
    .await;
    let event = event_with(&updates, "alert-tree").expect("the tree");
    let work = event_with(&updates, "alert-work").expect("the panel");
    contains_all(event, &[tree, &format!("id: {version}")]);
    contains_all(
        work,
        &[r#"data: elements <section id="alert-work">Trial work</section>"#],
    );

    take_alert(&stack, &alice, id).await;
    let (notice, _) = read_event(&mut stream, within, "owner-notice").await;
    contains_all(
        &notice,
        &[&format!(
            r#"data: elements <p id="owner-notice">Trial owner of {id}</p>"#
        )],
    );
}

async fn take_alert(stack: &Stack, actor: &Actor, root: uuid::Uuid) {
    let Actor::User { id, .. } = actor else {
        panic!("expected a user")
    };
    grant_to(stack, actor, "alert", "write").await;
    stack
        .service
        .change_alert_owner(actor, &[root], Some(*id), &Default::default())
        .await
        .expect("takes the alert");
}

#[test]
fn the_binary_registers_unique_lowercase_workspace_ids() {
    use ace_gui::workspace::{CLASSIC, REGISTERED};
    let mut ids = BTreeSet::new();
    for entry in std::iter::once(&CLASSIC).chain(REGISTERED) {
        assert!((1..=64).contains(&entry.id.len()));
        assert!(
            entry
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        );
        assert!(ids.insert(entry.id), "duplicate workspace {}", entry.id);
    }
}

async fn signed_in(workspace: Workspaces) -> (Stack, Actor, String) {
    let stack =
        stack_from(|service| Gui::new(service, Transport::Plain).with_workspace(workspace)).await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    (stack, alice, session)
}

fn assert_logged(log: &ace_testkit::LogCapture, message: &str) {
    let text = log.text();
    assert!(
        text.lines()
            .any(|line| line.contains("ERROR") && line.contains(message)),
        "missing error for {message}"
    );
}

#[tokio::test]
async fn renderer_errors_stay_in_the_log() {
    const BROKEN: Workspace = Workspace {
        queue: Some(Queue {
            selection: false,
            page: |_| Err(askama::Error::custom("failed queue page")),
            refresh: |_| Err(askama::Error::custom("failed queue refresh")),
        }),
        investigation: Some(Investigation {
            page: |_| Err(askama::Error::custom("failed alert page")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, _, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[BROKEN])).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    for (path, message) in [
        ("/", "failed queue page"),
        ("/alerts/list", "failed queue refresh"),
        (&format!("/alerts/{id}"), "failed alert page"),
    ] {
        check_render_failure(&stack, &session, path, message).await;
    }
}

async fn check_render_failure(stack: &Stack, session: &str, path: &str, message: &str) {
    let log = ace_testkit::LogCapture::this_thread();
    let response = stack
        .get(path)
        .header("cookie", cookie(session))
        .send()
        .await
        .expect("answers");
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "{path}"
    );
    assert_eq!(
        response.text().await.expect("body"),
        "internal error",
        "{path}"
    );
    assert_logged(&log, message);
}

#[tokio::test]
async fn a_tree_error_fails_the_page_and_ends_the_stream() {
    const BROKEN: Workspace = Workspace {
        investigation: Some(Investigation {
            tree: |_| Err(askama::Error::custom("failed alert tree")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, _, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[BROKEN])).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    check_render_failure(
        &stack,
        &session,
        &format!("/alerts/{id}"),
        "failed alert tree",
    )
    .await;
    check_stream_failure(&stack, &session, id, "failed alert tree").await;
}

#[tokio::test]
async fn an_owner_notice_error_ends_the_stream() {
    const BROKEN: Workspace = Workspace {
        investigation: Some(Investigation {
            owner: |_| Err(askama::Error::custom("failed owner notice")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, alice, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[BROKEN])).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    take_alert(&stack, &alice, id).await;
    check_stream_failure(&stack, &session, id, "failed owner notice").await;
}

async fn check_stream_failure(stack: &Stack, session: &str, id: uuid::Uuid, message: &str) {
    let log = ace_testkit::LogCapture::this_thread();
    let mut stream = stack
        .open_stream(&format!("/alerts/{id}/live"), session)
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    let (text, ended) =
        read_stream(&mut stream, std::time::Duration::from_secs(10), |_| false).await;
    assert!(ended, "{message} left the stream open");
    assert!(!text.contains(message), "{text}");
    assert_logged(&log, message);
}

#[tokio::test]
async fn a_panel_error_still_allows_later_tree_updates() {
    const BROKEN: Workspace = Workspace {
        investigation: Some(Investigation {
            work: |_| Err(askama::Error::custom("failed work panel")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, _, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[BROKEN])).await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let log = ace_testkit::LogCapture::this_thread();
    let mut stream = stack
        .open_stream(&format!("/alerts/{root}/live?w=stale"), &session)
        .await;
    let within = std::time::Duration::from_secs(10);
    let (_, first) = read_event(&mut stream, within, "alert-tree").await;
    assert_logged(&log, "failed work panel");

    land(
        &stack,
        root,
        fqdn,
        "rdap_analyzer",
        &stub_result("rdap_analysis", "New result"),
    )
    .await;
    let (tree, next) = read_event(&mut stream, within, "alert-tree").await;
    assert!(tree.contains("New result"), "{tree}");
    for text in [first, next] {
        assert!(
            !text.contains("alert-work") && !text.contains("failed work panel"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn preview_uses_an_enabled_workspace_without_changing_the_default() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain).with_workspace(Workspace::select(
            "classic",
            &["trial".into()],
            &[TRIAL],
        ))
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let before = workspace_writes(&stack).await;
    let preview = get(&stack, &session, "/?workspace=trial").await;
    assert_eq!(
        attribute(&preview, "data-renderer").as_deref(),
        Some("trial")
    );
    assert_eq!(
        stack
            .get(&TRIAL_STYLE.url())
            .send()
            .await
            .expect("CSS")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        attribute(&get(&stack, &session, "/").await, "data-renderer").as_deref(),
        Some("classic")
    );
    assert_eq!(workspace_writes(&stack).await, before);
}

async fn workspace_writes(stack: &Stack) -> i64 {
    // Toggling Commonalities also writes a preference.
    sqlx_count(
        &stack.test_db,
        "SELECT count(*) FROM service.audit WHERE action IN ('set_preference', 'reset_preference') AND target_id LIKE '%/workspace'",
    )
    .await
}

async fn save(stack: &Stack, session: &str, id: &str) -> StatusCode {
    stack
        .post("/preferences/workspace", &[("id", id)])
        .header("cookie", cookie(session))
        .send()
        .await
        .expect("save response")
        .status()
}

#[tokio::test]
async fn only_an_explicit_save_changes_future_logins_and_only_for_that_user() {
    let (stack, alice, session) =
        signed_in(Workspace::select("classic", &["trial".into()], &[TRIAL])).await;
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    let before = workspace_writes(&stack).await;
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(workspace_writes(&stack).await, before + 1);
    assert_eq!(last_action(&stack).await, "set_preference");
    let id = list_alert(&stack, "Quarterly report", "2026-12-01T10:00:00Z", None).await;
    let link = format!("/alerts/{id}");
    let fresh = session_of(&stack, "alice").await;
    let other = session_of(&stack, "bob").await;
    let before = workspace_writes(&stack).await;
    let cases = [
        (&fresh, "/?workspace=classic", "classic", "classic"),
        (&fresh, "/?workspace=gone", "trial", "trial"),
        (&fresh, "/", "trial", "trial"),
        (&fresh, link.as_str(), "trial", "classic"),
        (&other, link.as_str(), "classic", "classic"),
    ];
    for (session, path, workspace, renderer) in cases {
        let page = get(&stack, session, path).await;
        assert_eq!(
            attribute(&page, "data-workspace").as_deref(),
            Some(workspace),
            "{path}"
        );
        assert_eq!(
            attribute(&page, "data-renderer").as_deref(),
            Some(renderer),
            "{path}"
        );
    }
    assert_eq!(save(&stack, &fresh, "gone").await, StatusCode::BAD_REQUEST);
    assert_eq!(workspace_writes(&stack).await, before);
    let saved = stack
        .service
        .preference(&alice, ace_service::PreferenceKey::Workspace)
        .await
        .expect("preference");
    assert_eq!(saved.value.to_json(), serde_json::json!({"id": "trial"}));
}

#[tokio::test]
async fn a_save_in_another_tab_cannot_replace_the_open_queue_or_stream() {
    const BOTH: Workspace = Workspace {
        queue: TRIAL.queue,
        ..CUSTOM
    };
    let (stack, _, session) =
        signed_in(Workspace::select("classic", &["trial".into()], &[BOTH])).await;
    let id = list_alert(&stack, "Invoice", "2026-12-01T10:00:00Z", None).await;
    let trial = get(&stack, &session, &format!("/alerts/{id}?workspace=trial")).await;
    let tree = r#"<div id="alert-tree" class="custom">0 observables</div>"#;
    assert!(trial.contains(tree), "the preview needs the Trial tree");
    let live = attribute(&trial, "data-init").expect("trial stream");
    assert!(live.contains("&workspace=trial"), "{live}");
    let mut stream = stack
        .open_stream(&format!("/alerts/{id}/live?workspace=trial"), &session)
        .await;
    let (event, _) = read_event(
        &mut stream,
        std::time::Duration::from_secs(10),
        "alert-tree",
    )
    .await;
    assert!(
        event.contains(tree),
        "the live preview needs the Trial tree"
    );
    drop(stream);

    let queue = get(&stack, &session, "/?size=1").await;
    let investigation = get(&stack, &session, &format!("/alerts/{id}")).await;
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::NO_CONTENT
    );
    let refresh = attribute(&queue, "data-refresh")
        .expect("poll")
        .replace("&#38;", "&");
    let fragment = stack
        .get(&refresh)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("poll")
        .text()
        .await
        .expect("list");
    contains_all(&fragment, &[r#"<div id="alert-list">"#, "Invoice"]);
    let live = attribute(&investigation, "data-init").expect("stream");
    assert!(live.contains("&workspace=classic"), "{live}");
    let mut stream = stack
        .open_stream(&format!("/alerts/{id}/live?workspace=classic"), &session)
        .await;
    let (event, _) = read_event(
        &mut stream,
        std::time::Duration::from_secs(10),
        "alert-tree",
    )
    .await;
    assert!(!event.contains("custom"), "{event}");
}

#[tokio::test]
async fn the_shared_header_offers_enabled_choices_and_save_refuses_disabled_ones() {
    let (stack, alice, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[TRIAL])).await;
    let unavailable = ace_service::PreferenceKey::Workspace
        .parse(serde_json::json!({"id": "retired"}))
        .expect("a formerly available ID");
    stack
        .service
        .clone()
        .with_workspace_ids(["classic", "retired"])
        .set_preference(&alice, &unavailable)
        .await
        .expect("stores the ID");
    let shared = get(&stack, &session, "/preferences").await;
    contains_all(
        &shared,
        &[
            r#"id="workspace-menu""#,
            r#"data-workspace="trial""#,
            r#"data-switch="classic""#,
            "Make default",
            "/static/workspace.",
        ],
    );
    assert!(!shared.contains(r#"data-switch="trial""#));

    let (stack, _, session) = signed_in(Workspace::select("classic", &[], &[TRIAL])).await;
    assert!(
        !get(&stack, &session, "/")
            .await
            .contains(r#"id="workspace-menu""#)
    );
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::BAD_REQUEST
    );
    let page = get(&stack, &session, "/?workspace=trial").await;
    assert_eq!(
        attribute(&page, "data-renderer").as_deref(),
        Some("classic")
    );
}

#[tokio::test]
async fn a_failed_workspace_read_warns_and_uses_the_configured_queue() {
    let (stack, alice, session) =
        signed_in(Workspace::select("trial", &["trial".into()], &[TRIAL])).await;
    assert_eq!(
        save(&stack, &session, "classic").await,
        StatusCode::NO_CONTENT
    );
    let page = get(&stack, &session, "/").await;
    assert_eq!(
        attribute(&page, "data-renderer").as_deref(),
        Some("classic")
    );

    sqlx::query("ALTER TABLE service.user_preferences RENAME TO user_preferences_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("break preference reads");
    let captured = ace_testkit::LogCapture::this_thread();
    let page = get(&stack, &session, "/").await;
    assert_eq!(attribute(&page, "data-renderer").as_deref(), Some("trial"));
    let logs = captured.text();
    assert!(
        logs.lines().any(|line| {
            line.contains(" WARN ")
                && line.contains(&format!("actor={alice}"))
                && line.contains("could not read the workspace preference")
                && line.contains(r#"relation "service.user_preferences" does not exist"#)
        }),
        "missing workspace warning for {alice}: {logs}"
    );
}

/// See workspace_browser.py for the pinned Chromium command.
#[tokio::test]
#[ignore = "run by the workspace browser check with Chromium on the dev container's loopback"]
async fn workspace_browser() {
    const COMPACT: Workspace = Workspace {
        id: "compact",
        name: "Compact",
        ..CUSTOM
    };
    let (stack, alice, _) = signed_in(Workspace::select(
        "classic",
        &["trial".into(), "compact".into()],
        &[TRIAL, COMPACT],
    ))
    .await;
    grant_to(&stack, &alice, "alert", "write").await;
    grant_to(&stack, &alice, "event", "read").await;
    grant_to(&stack, &alice, "event", "write").await;
    let event = gui_event(&stack, "Invoices", "2026-01-12", "OPEN").await;
    for minor in ["admin", "run_register", "run_read", "run_manage"] {
        grant_to(&stack, &alice, "svs", minor).await;
    }
    let run = gui_run(&stack, &alice).await;
    let bob = user(&stack, "bob").await;
    grant_to(&stack, &bob, "svs", "run_manage").await;
    stack
        .service
        .take_svs_runs(&bob, &[run], &Default::default(), chrono::Utc::now())
        .await
        .expect("Bob owns the run");
    let owned = list_alert(&stack, "Assigned", "2026-01-12T10:00:00Z", None).await;
    take_alert(&stack, &bob, owned).await;
    sqlx::query("ALTER TABLE analysis.alert_comments ADD CHECK (comment <> 'Retry this comment')")
        .execute(stack.test_db.db().pool())
        .await
        .expect("reject one disposition comment");
    grant_to(&stack, &alice, "user", "self").await;
    for (i, title) in [
        "Invoice from reports.example.com",
        "Invoice from billing.example.com",
        "Invoice from alice@example.com",
    ]
    .iter()
    .enumerate()
    {
        list_alert(&stack, title, &format!("2026-01-12T10:3{i}:00Z"), None).await;
    }
    // Fail a real preference write for Compact only.
    sqlx::query("ALTER TABLE service.user_preferences ADD CHECK (key <> 'workspace' OR value->>'id' <> 'compact')")
        .execute(stack.test_db.db().pool()).await.expect("reject Compact");
    let url = stack.url.clone();
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new("timeout")
            .args([
                "90",
                "python3",
                "tests/workspace_browser.py",
                &url,
                PASSWORD,
                &event.to_string(),
            ])
            .status()
    })
    .await
    .expect("joins")
    .expect("runs Chromium check");
    assert!(result.success());
    assert_eq!(workspace_writes(&stack).await, 1);
    // Only the last alert on the second page should have a saved disposition.
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.roots WHERE disposition IS NOT NULL"
        )
        .await,
        1
    );
}
