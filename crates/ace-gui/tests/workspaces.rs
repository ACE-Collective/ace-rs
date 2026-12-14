mod casefile;
mod console;
mod contract;
mod pulse;
mod replay;

use ace_gui::list::AlertList;
use ace_gui::workspace::{Investigation, Queue, Workspace, Workspaces};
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
    let path = path.split('?').next().unwrap();
    if path != "/alerts/list" && !path.ends_with("/preview") {
        let nonce = attribute(&html, "data-nonce").expect("nonce");
        assert_eq!(policy, ace_gui::content_security_policy(&nonce));
        contains_all(
            &html,
            &[r#"src="/static/datastar-"#, r#"href="/static/base."#],
        );
    }
    html
}

#[tokio::test]
async fn a_queue_only_workspace_refreshes_its_own_list() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain).with_workspace(stable("trial", &[TRIAL]))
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
        assert!(shared.contains("/static/ace."));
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

    let selected = stable("trial", &[TRIAL]);
    assert_eq!(selected.default.id, "trial");
    assert_eq!(selected.default.queue().0.id, "trial");
    assert_eq!(selected.default.preview().0.id, "classic");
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

#[tokio::test]
async fn a_workspace_without_a_queue_loads_and_refreshes_classic() {
    check_classic_queue(stable("trial", &[CUSTOM])).await;
}

#[tokio::test]
async fn an_investigation_versions_and_streams_its_own_tree() {
    let (stack, alice, session) = signed_in(stable("trial", &[CUSTOM])).await;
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
        preview: Some(|_| Err(askama::Error::custom("failed preview"))),
        investigation: Some(Investigation {
            page: |_| Err(askama::Error::custom("failed alert page")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, _, session) = signed_in(stable("trial", &[BROKEN])).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    for (path, message) in [
        ("/", "failed queue page"),
        ("/alerts/list", "failed queue refresh"),
        (&format!("/alerts/{id}/preview"), "failed preview"),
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
    let (stack, _, session) = signed_in(stable("trial", &[BROKEN])).await;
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
    let (stack, alice, session) = signed_in(stable("trial", &[BROKEN])).await;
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
    let (stack, _, session) = signed_in(stable("trial", &[BROKEN])).await;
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
        Gui::new(service, Transport::Plain).with_workspace(stable("classic", &[TRIAL]))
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
    let (stack, alice, session) = signed_in(stable("classic", &[TRIAL])).await;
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
        (&fresh, "/?workspace=gone", "classic", "classic"),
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
    let (stack, _, session) = signed_in(stable("classic", &[BOTH])).await;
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
    let (stack, alice, session) = signed_in(stable("trial", &[TRIAL])).await;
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
async fn the_preview_uses_the_selected_workspace_and_requires_alert_read() {
    assert_eq!(CUSTOM.preview().0.id, "trial");
    let (stack, _, session) = signed_in(stable("classic", &[CUSTOM])).await;
    let id = list_alert(&stack, "Selected", "2026-01-12T10:35:00Z", None).await;
    let path = format!("/alerts/{id}/preview?workspace=trial");
    let read = |session: &str| stack.get(&path).header("cookie", cookie(session)).send();
    let allowed = read(&session).await.expect("answers");
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(allowed.headers()["cache-control"], "no-store");
    assert_eq!(
        allowed.text().await.expect("fragment"),
        format!("<aside>{id}</aside>")
    );
    user(&stack, "bob").await;
    let denied = read(&session_of(&stack, "bob").await)
        .await
        .expect("answers");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.text().await.expect("HTML").contains(&id.to_string()));
}

#[tokio::test]
async fn classic_preview_links_to_the_same_evidence_as_the_investigation() {
    let (stack, alice, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, "Reported <link>", "2026-01-12T10:35:00Z", None).await;
    let path = format!("/alerts/{id}/preview");
    let read = || stack.get(&path).header("cookie", cookie(&session)).send();
    let db = stack.test_db.db();
    let (observable, detection): (i64, i64) = sqlx::query_as(
        "WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
                    VALUES ($1,'fqdn','mail.example.com') RETURNING id)
         INSERT INTO analysis.detections(root_id,observable_id,description)
         SELECT $1,id,'Matched <rule>' FROM o RETURNING observable_id,id",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .expect("evidence");
    grant_to(&stack, &alice, "alert", "write").await;
    for text in ["older comment", "Checked <headers>"] {
        stack
            .service
            .add_alert_comment(&alice, &[id], text)
            .await
            .expect("comment");
    }
    let bob = user(&stack, "bob").await;
    grant_to(&stack, &bob, "remediation", "read").await;
    let denied = stack
        .get(&path)
        .header("cookie", cookie(&session_of(&stack, "bob").await))
        .send()
        .await
        .expect("answers");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.text().await.expect("body").contains("Checked"));
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    let preview = read()
        .await
        .expect("answers")
        .text()
        .await
        .expect("preview");
    for html in [&page, &preview] {
        contains_all(
            html,
            &[
                "Reported &#60;link&#62;",
                "Matched &#60;rule&#62;",
                "mail.example.com",
                "Checked &#60;headers&#62;",
            ],
        );
    }
    contains_all(
        &page,
        &[
            &format!(r#"id="d{detection}""#),
            &format!(r#"id="o{observable}""#),
        ],
    );
    contains_all(
        &preview,
        &[
            &format!("/alerts/{id}#d{detection}"),
            &format!("/alerts/{id}/observables/{observable}#o{observable}"),
            "Analyzing",
            "OPEN",
        ],
    );
    assert!(!preview.contains("older comment"));
    assert!(!preview.contains("Remediation"));
    sqlx::query("INSERT INTO queue.remediation_coverage_states(root_id,source,state) VALUES ($1,'Any','watching')")
        .bind(id).execute(db.pool()).await.expect("coverage");
    let restricted = read()
        .await
        .expect("answers")
        .text()
        .await
        .expect("preview");
    assert!(!restricted.contains("watching"));
    grant_to(&stack, &alice, "remediation", "read").await;
    let allowed = read()
        .await
        .expect("answers")
        .text()
        .await
        .expect("preview");
    contains_all(
        &allowed,
        &["watching", &format!("/alerts/{id}#remediation")],
    );
    sqlx::query("UPDATE service.sessions SET expires_at = now() - interval '1 second'")
        .execute(db.pool())
        .await
        .expect("expire session");
    let expired = stack
        .get(&path)
        .header("cookie", cookie(&session))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answers");
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    assert!(!expired.text().await.expect("body").contains("Checked"));
}

#[tokio::test]
async fn the_queue_offers_previews_without_reading_each_alert() {
    let (stack, _, session) = signed_in(Workspace::select("classic", &[], &[])).await;
    let mut reads = Vec::new();
    for rows in 1..=12 {
        let id = list_alert(&stack, "A report", "2026-01-12T10:35:00Z", None).await;
        if rows == 1 || rows == 12 {
            let logs = ace_testkit::LogCapture::this_thread();
            let fragment = get(&stack, &session, "/alerts/list").await;
            let log = logs.text();
            reads.push(
                log.lines()
                    .filter(|line| line.contains("sqlx::query:") && line.contains("FROM analysis."))
                    .count(),
            );
            assert!(!log.contains("FROM analysis.results"));
            let row = fragment
                .split_once(&format!(r#"id="alert-row-{id}""#))
                .expect("refreshed row")
                .1
                .split_once("</tr>")
                .expect("row")
                .0;
            let link = row
                .split("<a ")
                .find(|tag| tag.contains(&format!(r#"data-preview="{id}""#)))
                .expect("preview fallback");
            assert_eq!(
                attribute(&format!(" {link}"), "href"),
                Some(format!("/alerts/{id}"))
            );
            assert_eq!(fragment.matches("data-preview=").count(), rows);
        }
    }
    assert!(reads[0] > 0);
    assert_eq!(reads[0], reads[1]);
    assert!(
        get(&stack, &session, "/")
            .await
            .contains(r#"<dialog id="alert-preview""#)
    );
}

#[tokio::test]
async fn a_failed_workspace_read_warns_and_uses_the_configured_queue() {
    let (stack, alice, session) = signed_in(stable("trial", &[TRIAL])).await;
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

// The script checks the TestDb marker before opening the login page.
// Each browser scenario is bounded by timeout, including its subprocesses.
fn browser_check(
    stack: &Stack,
    script: &str,
    args: &[&str],
) -> tokio::task::JoinHandle<std::io::Result<std::process::ExitStatus>> {
    let mut command = std::process::Command::new("timeout");
    command
        .args(["90", "python3", "-B", script, &stack.url, PASSWORD])
        .args(args);
    tokio::task::spawn_blocking(move || command.status())
}

#[tokio::test]
#[ignore = "run by the workspace browser check with Chromium on the dev container's loopback"]
async fn workspace_browser() {
    const COMPACT: Workspace = Workspace {
        id: "compact",
        name: "Compact 2",
        ..CUSTOM
    };
    const LEGACY: Workspace = Workspace {
        id: "legacy",
        name: "Compact",
        ..CUSTOM
    };
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:
  workspaces:
    enabled: [trial, compact, legacy]
    trials:
      trial: {stage: preview}
      compact: {stage: stable}
      legacy: {stage: deprecated}",
    )
    .expect("trial settings");
    let (stack, alice, _) = signed_in(Workspace::configured(
        &overlay.gui.workspaces,
        &[TRIAL, COMPACT, LEGACY],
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
    let invoice = |title, time| list_alert(&stack, title, time, None);
    invoice("Invoice from reports.example.com", "2026-01-12T10:30:00Z").await;
    let billing = invoice("Invoice from billing.example.com", "2026-01-12T10:31:00Z").await;
    invoice("Invoice from alice@example.com", "2026-01-12T10:32:00Z").await;
    let (observable, result): (i64, i64) = sqlx::query_as(
        "WITH domain AS (
            INSERT INTO analysis.observables(root_id,type,value,created_at)
            SELECT id,'fqdn','billing.example.com',created_at FROM analysis.roots WHERE id=$1
            RETURNING id)
         INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details,error)
         SELECT $1,id,'lookup','lookup_analysis',1,'{}','Domain lookup failed' FROM domain
         RETURNING observable_id,id",
    )
    .bind(billing)
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("invoice with a failed lookup");
    // Fail a real preference write for Compact only.
    sqlx::query("ALTER TABLE service.user_preferences ADD CHECK (key <> 'workspace' OR value->>'id' <> 'compact')")
        .execute(stack.test_db.db().pool()).await.expect("reject Compact");
    let result = browser_check(
        &stack,
        "tests/workspace_browser.py",
        &[
            &event.to_string(),
            &observable.to_string(),
            &result.to_string(),
        ],
    )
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

#[tokio::test]
async fn a_preview_timeout_leaves_the_queue_available_and_can_be_retried() {
    let (stack, actor, session) = signed_in(Workspace::select("classic", &[], &[])).await;
    let id = list_alert(
        &stack,
        "Empty alert",
        "2026-01-12T10:35:00Z",
        Some("IGNORE"),
    )
    .await;
    let Actor::User { id: owner, .. } = actor else {
        panic!("signed-in user")
    };
    let db = stack.test_db.db();
    sqlx::query("UPDATE analysis.roots SET pass=1, completed_pass=1, owner_id=$2, owned_at=now() WHERE id=$1")
        .bind(id).bind(owner.0).execute(db.pool()).await.expect("completed alert");
    let path = format!("/alerts/{id}/preview");
    let read = || stack.get(&path).header("cookie", cookie(&session)).send();
    let mut lock = db.begin().await.expect("begin");
    sqlx::query("LOCK TABLE queue.tasks IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .expect("lock the tasks");
    let logs = ace_testkit::LogCapture::this_thread();
    let failed = read().await.expect("answers");
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_logged(&logs, "statement timeout");
    assert!(
        get(&stack, &session, "/alerts/list")
            .await
            .contains("Empty alert")
    );
    lock.commit().await.expect("unlock");
    let retry = read().await.expect("answers");
    assert_eq!(retry.status(), StatusCode::OK);
    let html = retry.text().await.expect("HTML");
    contains_all(
        &html,
        &[
            "No detection recorded",
            "No key observables recorded",
            "Complete",
            "alice",
            "IGNORE",
        ],
    );
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    contains_all(
        &page,
        &["No detection is recorded", "complete", "alice", "IGNORE"],
    );
}

#[tokio::test]
async fn missing_preview_coverage_can_have_a_removal_in_the_timeline() {
    let (stack, alice, session) = signed_in(stable("trial", &[TRIAL])).await;
    grant_to(&stack, &alice, "remediation", "read").await;
    let id = list_alert(&stack, "Removal", "2026-01-12T10:35:00Z", None).await;
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    let value = "<m1@example.net>|ghost@example.com";
    let mut delivery =
        ace_results::NewObservable::new(ace_results::ObservableKind::EmailDelivery, value);
    delivery.tags.push("delivery_not_journaled".into());
    ace_core::tree::upsert_observable(&mut tx, id, &delivery)
        .await
        .expect("delivery");
    sqlx::query(
        "WITH removal AS (
             INSERT INTO queue.actions(kind,handler,observable_type,observable_value,action,status,result)
             VALUES ('remediation','test','email_delivery',$1,'remove','COMPLETED','NOT_FOUND')
             RETURNING id)
         INSERT INTO queue.action_attempts(action_id,status,result,message)
         SELECT id,'COMPLETED','NOT_FOUND','missing' FROM removal",
    ).bind(value).execute(tx.conn()).await.expect("a removal");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[id])
        .await
        .expect("refresh");
    tx.commit().await.expect("commits");
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    assert!(page.contains(r#"id="remediation""#));
    let preview = get(&stack, &session, &format!("/alerts/{id}/preview")).await;
    contains_all(
        &preview,
        &[
            "No coverage status available",
            &format!(r#"href="/alerts/{id}""#),
        ],
    );
}

#[tokio::test]
async fn preview_detections_and_keys_show_the_same_file_as_classic() {
    let (stack, _, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    sqlx::query(
        "WITH o AS (
             INSERT INTO analysis.observables(root_id,type,value,display_value)
             VALUES ($1,'file',repeat('a',64),'Invoice') RETURNING id),
         f AS (
             INSERT INTO analysis.files(root_id,observable_id,path,analyzed)
             SELECT $1,id,path,analyzed FROM o CROSS JOIN
             (VALUES ('alias.pdf',false), ('invoice.pdf',true)) p(path,analyzed))
         INSERT INTO analysis.detections(root_id,observable_id,description)
         SELECT $1,id,'Matched file' FROM o",
    )
    .bind(id)
    .execute(stack.test_db.db().pool())
    .await
    .expect("file and alias");
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    let preview = get(&stack, &session, &format!("/alerts/{id}/preview")).await;
    for html in [&page, &preview] {
        for heading in ["What fired", "Key observables"] {
            let section = html
                .split_once(heading)
                .expect("heading")
                .1
                .split_once("</ul>")
                .expect("items")
                .0;
            assert_eq!(
                section.matches("Invoice (invoice.pdf)").count(),
                1,
                "{section}"
            );
        }
    }
    assert_eq!(preview.matches("Matched file").count(), 1);
}

#[tokio::test]
async fn preview_keys_keep_classics_first_manual_detection_at_the_cutoff() {
    let (stack, _, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, "Domains", "2026-01-12T10:35:00Z", None).await;
    sqlx::query(
        r#"WITH o AS (
            INSERT INTO analysis.observables(root_id,type,value,added_by,created_at)
            SELECT $1,'fqdn',i::text || '.example.com',
                   CASE WHEN i=9 THEN '{"kind":"user","id":"alice"}'::jsonb END,
                   r.created_at + interval '1 second'
            FROM analysis.roots r, generate_series(1,9) i WHERE r.id=$1 ORDER BY i RETURNING id)
        INSERT INTO analysis.detections(root_id,observable_id,description)
        SELECT $1,id,'Domain' FROM o"#,
    )
    .bind(id)
    .execute(stack.test_db.db().pool())
    .await
    .expect("manual detection after eight derived ones");
    let page = get(&stack, &session, &format!("/alerts/{id}")).await;
    let preview = get(&stack, &session, &format!("/alerts/{id}/preview")).await;
    let ids = |html: &str| {
        html.split_once("Key observables")
            .expect("keys")
            .1
            .split_once("</ul>")
            .expect("list")
            .0
            .split("#o")
            .skip(1)
            .map(|link| {
                link.split_once('"')
                    .expect("anchor")
                    .0
                    .parse::<i64>()
                    .expect("id")
            })
            .collect::<Vec<_>>()
    };
    let classic = ids(&page);
    assert_eq!(classic.len(), 8);
    assert_eq!(ids(&preview), classic);
}

#[tokio::test]
async fn a_preview_refuses_non_alerts_missing_roots_and_malformed_ids() {
    let (stack, _, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, "Private title", "2026-01-12T10:35:00Z", None).await;
    sqlx::query("WITH cleared AS (UPDATE analysis.roots SET alerted_at=NULL WHERE id=$1 RETURNING id)
                 INSERT INTO analysis.detections(root_id,description) SELECT id,'Private finding' FROM cleared")
        .bind(id).execute(stack.test_db.db().pool()).await.expect("non-alert evidence");
    for raw in [
        id.to_string(),
        uuid::Uuid::nil().to_string(),
        "malformed".to_owned(),
    ] {
        let response = stack
            .get(&format!("/alerts/{raw}/preview"))
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answers");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{raw}");
        let html = response.text().await.expect("HTML");
        assert!(!html.contains("Private title") && !html.contains("Private finding"));
    }
}

#[tokio::test]
async fn the_preview_warns_when_a_short_finding_would_be_omitted() {
    let (stack, _, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, "Findings", "2026-01-12T10:35:00Z", None).await;
    let db = stack.test_db.db();
    let path = format!("/alerts/{id}/preview");
    sqlx::query(
        "INSERT INTO analysis.detections(root_id,description)
                 SELECT $1, 'Finding ' || i FROM generate_series(1,8) i ORDER BY i",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("eight findings");
    let exact = get(&stack, &session, &path).await;
    assert!(exact.contains("Finding 8") && !exact.contains("Preview truncated"));
    sqlx::query("INSERT INTO analysis.detections(root_id,description) VALUES ($1,'Finding 9')")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("one more");
    let clipped = get(&stack, &session, &path).await;
    contains_all(
        &clipped,
        &[
            "Finding 8",
            "Preview truncated",
            &format!(r#"href="/alerts/{id}?tree=full#analysis""#),
        ],
    );
    assert!(!clipped.contains("Finding 9"));
}

#[tokio::test]
async fn the_preview_warns_when_only_the_text_is_clipped() {
    let (stack, _, session) = signed_in(stable("trial", &[TRIAL])).await;
    let id = list_alert(&stack, &"à".repeat(321), "2026-01-12T10:35:00Z", None).await;
    let html = get(&stack, &session, &format!("/alerts/{id}/preview")).await;
    contains_all(
        &html,
        &["Preview truncated", &format!("{}…", "à".repeat(320))],
    );
}

#[tokio::test]
async fn an_enabled_workspace_without_a_trial_has_no_testers() {
    let (stack, _, session) =
        signed_in(Workspace::select("classic", &["trial".into()], &[TRIAL])).await;
    let page = get(&stack, &session, "/?workspace=trial").await;
    assert_eq!(
        attribute(&page, "data-workspace").as_deref(),
        Some("classic")
    );
    assert!(!page.contains("Trial queue"));
    assert!(!page.contains(r#"data-switch="trial""#));
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(workspace_writes(&stack).await, 0);
}

pub(crate) fn configured(stage: &str, entries: &'static [Workspace]) -> Workspaces {
    let yaml = format!(
        "gui:
  workspaces:
    default: trial
    enabled: [trial]
    trials:
      classic: {{stage: retired}}
      trial: {{stage: {stage}, groups: [Other, Testers]}}"
    );
    Workspace::configured(
        &ace_sdk::Overlay::from_yaml(&yaml)
            .expect("overlay")
            .gui
            .workspaces,
        entries,
    )
}

pub(crate) async fn join_group(
    stack: &Stack,
    actor: &Actor,
    name: &str,
) -> (ace_service::GroupId, ace_service::UserId) {
    let Actor::User { id, .. } = actor else {
        panic!("user")
    };
    grant_to(stack, actor, "user", "write").await;
    let group = stack
        .service
        .create_group(actor, name)
        .await
        .expect("group");
    stack
        .service
        .add_group_member(actor, group, *id)
        .await
        .expect("join");
    (group, *id)
}

#[tokio::test]
async fn trial_stages_control_the_site_default_menu_links_and_saves() {
    for (stage, site, tester, other, saveable) in [
        ("experimental", "classic", "trial", "classic", true),
        ("preview", "classic", "trial", "trial", true),
        ("stable", "trial", "trial", "trial", true),
        ("deprecated", "classic", "trial", "trial", false),
        ("retired", "classic", "classic", "classic", false),
    ] {
        let (stack, alice, session) = signed_in(configured(stage, &[TRIAL])).await;
        join_group(&stack, &alice, "Testers").await;
        let bob = user(&stack, "bob").await;
        grant_alert_read(&stack, &bob).await;
        join_group(&stack, &bob, "testers").await;
        let excluded = session_of(&stack, "bob").await;
        for (who, expected) in [(&session, tester), (&excluded, other)] {
            let page = get(&stack, who, "/").await;
            assert_eq!(
                attribute(&page, "data-workspace").as_deref(),
                Some(site),
                "{stage}"
            );
            let menu = get(&stack, who, "/?workspace=classic").await;
            assert_eq!(
                menu.contains(r#"data-switch="trial""#),
                expected == "trial",
                "{stage}"
            );
            let link = get(&stack, who, "/?workspace=trial").await;
            assert_eq!(
                attribute(&link, "data-workspace").as_deref(),
                Some(expected),
                "{stage}"
            );
            assert_eq!(
                link.contains("Trial is being retired"),
                stage == "deprecated"
            );
            assert_eq!(
                link.contains("workspace is unavailable"),
                expected == "classic"
            );
            assert_eq!(
                link.contains("Make default"),
                expected == "trial" && saveable
            );
            let status = if expected == "trial" && saveable {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(save(&stack, who, "trial").await, status, "{stage}");
            assert_eq!(save(&stack, who, "classic").await, StatusCode::NO_CONTENT);
        }
    }
}

pub(crate) fn stable(default: &str, entries: &'static [Workspace]) -> Workspaces {
    use ace_sdk::overlay::{WorkspaceStage, WorkspaceTrial, Workspaces as Settings};
    let settings = Settings {
        default: default.into(),
        enabled: entries.iter().map(|w| w.id.to_string()).collect(),
        trials: entries
            .iter()
            .map(|w| {
                (
                    w.id.to_string(),
                    WorkspaceTrial {
                        stage: WorkspaceStage::Stable,
                        groups: vec![],
                    },
                )
            })
            .collect(),
    };
    Workspace::configured(&settings, entries)
}

async fn trial_stream(heartbeat: std::time::Duration) -> Stack {
    const BOTH: Workspace = Workspace {
        queue: TRIAL.queue,
        ..CUSTOM
    };
    stack_from(|service| {
        Gui::with_limits(
            service,
            Transport::Plain,
            LiveLimits {
                heartbeat,
                ..Default::default()
            },
        )
        .with_workspace(configured("experimental", &[BOTH]))
    })
    .await
}

#[tokio::test]
async fn a_redraw_after_revocation_closes_the_stream_before_any_more_patches() {
    // The heartbeat cannot trigger the notice within the hang guard.
    let stack = trial_stream(std::time::Duration::from_secs(120)).await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let (group, tester) = join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let mut stream = stack
        .open_stream(&format!("/alerts/{id}/live?workspace=trial"), &session)
        .await;
    let within = std::time::Duration::from_secs(10);
    let (initial, _) = read_stream(&mut stream, within, |text| {
        event_with(text, "alert-tree").is_some() && event_with(text, "alert-work").is_some()
    })
    .await;
    contains_all(&initial, &[r#"class="custom""#, "Trial work"]);
    let logs = ace_testkit::LogCapture::this_thread();
    stack
        .service
        .remove_group_member(&alice, group, tester)
        .await
        .unwrap();
    take_alert(&stack, &alice, id).await;
    let (updates, ended) = read_stream(&mut stream, within, |_| false).await;
    assert!(
        ended
            && !updates.contains("owner-notice")
            && !updates.contains("alert-tree")
            && !updates.contains("alert-work"),
        "{updates}"
    );
    contains_all(
        &updates,
        &[
            "workspace-notice",
            &format!(r#"href="/alerts/{id}?workspace=classic""#),
        ],
    );
    assert!(
        logs.text().lines().any(|line| {
            line.contains("ending an alert stream")
                && line.contains(r#"workspace="trial""#)
                && line.contains(&id.to_string())
        }),
        "{}",
        logs.text()
    );
}

#[tokio::test]
async fn losing_membership_while_an_alert_is_open_rechecks_the_stream_and_fragments() {
    let stack = trial_stream(std::time::Duration::from_millis(100)).await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let (group, tester) = join_group(&stack, &alice, "Testers").await;
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::NO_CONTENT
    );
    let id = list_alert(&stack, "Quarterly report", "2026-12-01T10:00:00Z", None).await;
    let link = format!("/alerts/{id}");
    let path = format!("{link}/live?workspace=trial");
    assert!(
        get(&stack, &session, &link)
            .await
            .contains(r#"class="custom""#)
    );
    let queue = get(&stack, &session, "/").await;
    assert!(queue.contains("Trial queue") && !queue.contains(r#"id="bulk""#));
    let mut stream = stack.open_stream(&path, &session).await;
    let within = std::time::Duration::from_secs(10);
    let (event, _) = read_event(&mut stream, within, "alert-tree").await;
    assert!(event.contains(r#"class="custom""#));
    stack
        .service
        .remove_group_member(&alice, group, tester)
        .await
        .expect("leave");
    let (event, _) = read_event(&mut stream, within, "workspace-notice").await;
    contains_all(
        &event,
        &[
            "workspace is unavailable",
            &format!(r#"href="{link}?workspace=classic""#),
        ],
    );
    let (rest, ended) = read_stream(&mut stream, within, |_| false).await;
    assert!(ended && !rest.contains("Trial"), "{rest}");
    let mut stream = stack.open_stream(&path, &session).await;
    let poll = get(&stack, &session, "/alerts/list?workspace=trial").await;
    contains_all(
        &poll,
        &["workspace-notice", r#"href="""#, "Reload this page"],
    );
    assert!(
        !poll.contains("alert-list") && !poll.contains("Quarterly report"),
        "{poll}"
    );
    let (updates, ended) = read_stream(&mut stream, within, |_| false).await;
    assert!(
        ended && !updates.contains("alert-tree") && !updates.contains("alert-work"),
        "{updates}"
    );
    contains_all(
        &updates,
        &[
            "workspace-notice",
            &format!(r#"href="{link}?workspace=classic""#),
        ],
    );
    let page = get(&stack, &session, &link).await;
    contains_all(
        &page,
        &[
            "workspace is unavailable",
            "Quarterly report",
            r#"data-workspace="classic""#,
        ],
    );
    let preview = get(&stack, &session, &format!("{link}/preview?workspace=trial")).await;
    contains_all(&preview, &["Quarterly report", "workspace is unavailable"]);
    assert!(!preview.contains("<aside>"));
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::BAD_REQUEST
    );
    stack
        .service
        .add_group_member(&alice, group, tester)
        .await
        .expect("restore");
    assert!(
        get(&stack, &session, &link)
            .await
            .contains(r#"class="custom""#)
    );
    assert_eq!(workspace_writes(&stack).await, 1);
}

#[tokio::test]
async fn retiring_and_removing_a_renderer_keeps_the_alert_and_saved_choice_for_rollback() {
    const OTHER: Workspace = Workspace {
        id: "other",
        ..TRIAL
    };
    let (mut stack, _, session) = signed_in(configured("preview", &[CUSTOM])).await;
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::NO_CONTENT
    );
    let id = list_alert(&stack, "Report", "2026-12-01T10:00:00Z", None).await;
    for (workspaces, expected, notice, check_other) in [
        (
            configured("deprecated", &[CUSTOM]),
            "trial",
            "Trial is being retired",
            false,
        ),
        (
            configured("retired", &[CUSTOM]),
            "classic",
            "workspace is unavailable",
            false,
        ),
        (
            Workspace::select("classic", &[], &[CUSTOM]),
            "classic",
            "workspace is unavailable",
            false,
        ),
        (
            configured("stable", &[]),
            "classic",
            "workspace is unavailable",
            false,
        ),
        (
            stable("classic", &[OTHER]),
            "classic",
            "workspace is unavailable",
            true,
        ),
        (
            configured("preview", &[CUSTOM]),
            "trial",
            r#"class="custom""#,
            false,
        ),
    ] {
        stack.task.abort();
        stack.gui = Gui::new(stack.service.clone(), Transport::Plain).with_workspace(workspaces);
        (stack.url, stack.task) = serve_gui(&stack.gui).await;
        let fresh = session_of(&stack, "alice").await;
        for suffix in ["", "?tree=full&workspace=trial"] {
            let page = get(&stack, &fresh, &format!("/alerts/{id}{suffix}")).await;
            assert_eq!(
                attribute(&page, "data-workspace").as_deref(),
                Some(expected)
            );
            contains_all(&page, &["Report", notice, &format!("/alerts/{id}/live")]);
        }
        if check_other {
            let page = get(&stack, &fresh, &format!("/alerts/{id}?workspace=other")).await;
            assert_eq!(attribute(&page, "data-workspace").as_deref(), Some("other"));
            assert_eq!(
                attribute(&page, "data-renderer").as_deref(),
                Some("classic")
            );
            assert!(page.contains("Report"));
        }
        assert_eq!(workspace_writes(&stack).await, 1);
    }
}

#[tokio::test]
async fn missing_group_data_excludes_experiments_and_logs_the_failure() {
    let (stack, alice, session) = signed_in(configured("experimental", &[TRIAL])).await;
    join_group(&stack, &alice, "Testers").await;
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::NO_CONTENT
    );
    sqlx::query("ALTER TABLE service.groups RENAME TO unavailable_groups")
        .execute(stack.test_db.db().pool())
        .await
        .expect("break group reads");
    let logs = ace_testkit::LogCapture::this_thread();
    let page = get(&stack, &session, "/").await;
    contains_all(
        &page,
        &[r#"data-workspace="classic""#, "workspace is unavailable"],
    );
    assert!(!page.contains(r#"data-switch="trial""#));
    assert_logged(&logs, r#"relation "service.groups" does not exist"#);
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        save(&stack, &session, "classic").await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn disabling_a_registered_stable_default_overrides_its_trial_policy() {
    let settings = ace_sdk::Overlay::from_yaml(
        "gui:
  workspaces:
    default: trial
    enabled: [classic]
    trials:
      trial: {stage: stable}",
    )
    .expect("disabled default");
    let (stack, _, session) =
        signed_in(Workspace::configured(&settings.gui.workspaces, &[TRIAL])).await;
    let page = get(&stack, &session, "/").await;
    assert_eq!(
        attribute(&page, "data-workspace").as_deref(),
        Some("classic")
    );
    assert!(!page.contains(r#"data-switch="trial""#));
    let link = get(&stack, &session, "/?workspace=trial").await;
    contains_all(
        &link,
        &[r#"data-workspace="classic""#, "workspace is unavailable"],
    );
    assert_eq!(
        save(&stack, &session, "trial").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(workspace_writes(&stack).await, 0);
}

fn workbench() -> Workspaces {
    trial("workbench")
}

fn trial(name: &str) -> Workspaces {
    let overlay = ace_sdk::Overlay::from_yaml(&format!(
        "gui:
  workspaces:
    enabled: [{name}]
    trials:
      {name}: {{stage: experimental, groups: [Testers]}}",
    ))
    .expect("trial settings");
    Workspace::configured(&overlay.gui.workspaces, ace_gui::workspace::REGISTERED)
}

#[tokio::test]
async fn triage_requires_trial_access_and_keeps_the_queue_on_return() {
    let (stack, alice, session) = signed_in(trial("triage")).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let path = "/?workspace=triage";
    let denied = get(&stack, &session, path).await;
    assert_eq!(
        attribute(&denied, "data-renderer").as_deref(),
        Some("classic")
    );
    assert!(!denied.contains("/static/triage."));
    join_group(&stack, &alice, "Testers").await;
    for url in [path.to_string(), format!("/alerts/{id}?workspace=triage")] {
        let page = get(&stack, &session, &url).await;
        assert_eq!(attribute(&page, "data-renderer").as_deref(), Some("triage"));
        contains_all(&page, &["/static/triage.", "href=\"/?workspace=triage\""]);
        assert!(!page.contains("/static/ace."));
    }
    let default = get(&stack, &session, "/").await;
    assert_eq!(
        attribute(&default, "data-renderer").as_deref(),
        Some("classic")
    );
}

#[tokio::test]
async fn workbench_draws_the_filtered_queue_for_trial_members_only() {
    let (stack, alice, session) = signed_in(workbench()).await;
    let id = list_alert(&stack, "Invoice <a>", "2026-01-12T10:35:00Z", None).await;
    list_alert(&stack, "Other", "2026-01-12T10:34:00Z", None).await;
    let query = "?workspace=workbench&f=description:Invoice";
    let path = format!("/{query}");
    let denied = get(&stack, &session, &path).await;
    assert_eq!(
        attribute(&denied, "data-renderer").as_deref(),
        Some("classic")
    );
    assert!(!denied.contains("workbench."));
    join_group(&stack, &alice, "Testers").await;
    let page = get(&stack, &session, &path).await;
    assert_eq!(
        attribute(&page, "data-renderer").as_deref(),
        Some("workbench")
    );
    let list = get(&stack, &session, &format!("/alerts/list{query}")).await;
    contains_all(
        &page,
        &[
            &list,
            "Invoice &#60;a&#62;",
            "id=\"preview-content\"",
            "/static/workbench.",
        ],
    );
    assert!(!list.contains("Other"));
    assert!(!list.contains("preview-content"));
    let investigation = get(&stack, &session, &format!("/alerts/{id}{query}")).await;
    assert_eq!(
        attribute(&investigation, "data-renderer").as_deref(),
        Some("workbench")
    );
    for screen in [&page, &investigation] {
        assert!(!screen.contains("/static/ace."));
        contains_all(
            screen,
            &[
                "id=\"bench-tabs\"",
                "/static/workbench.",
                "data-version=\"3\"",
            ],
        );
    }
    contains_all(
        &investigation,
        &["Related evidence", "Source details", "Analysis tree"],
    );
    let classic = get(&stack, &session, &format!("/alerts/{id}")).await;
    assert!(!classic.contains("bench-tabs"));
}

#[tokio::test]
async fn inline_ownership_requires_an_existing_alert() {
    let (stack, alice, session) = signed_in(workbench()).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let take = async |alert: uuid::Uuid| {
        stack
            .post(
                "/alerts/owner",
                &[("owner", "me"), ("alert", &alert.to_string())],
            )
            .header("cookie", cookie(&session))
            .header("Datastar-Request", "true")
            .send()
            .await
            .unwrap()
            .status()
    };
    let before = stack.audit_count().await;
    assert_eq!(take(uuid::Uuid::new_v4()).await, StatusCode::NOT_FOUND);
    assert_eq!(stack.audit_count().await, before);
    assert_eq!(take(id).await, StatusCode::NO_CONTENT);
    assert_eq!(stack.audit_count().await, before + 1);
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn commonalities_browser() {
    let (stack, _, _) = signed_in(stable("classic", ace_gui::workspace::REGISTERED)).await;
    let mut ids = Vec::new();
    for title in ["Invoice", "Receipt", "Upload", "Download"] {
        ids.push(list_alert(&stack, title, "2026-01-12T10:35:00Z", None).await);
    }
    // Two pairs share a single host between them. The first pair has enough
    // shared hosts to fold into one column until the analyst expands it.
    sqlx::query(
        "INSERT INTO analysis.observables(root_id,type,value)
         SELECT id,'hostname','mail-' || n FROM unnest($1::uuid[]) id, generate_series(1,11) n
         UNION ALL SELECT id,'hostname','files-' || n FROM unnest($2::uuid[]) id, generate_series(1,2) n
         UNION ALL SELECT id,'hostname','shared' FROM unnest($3::uuid[]) id",
    )
    .bind(&ids[..2])
    .bind(&ids[2..])
    .bind([ids[0], ids[2]])
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let result = browser_check(&stack, "tests/commonalities_browser.py", &[]);
    assert!(result.await.unwrap().unwrap().success());
}

async fn mail_queue(
    workspace: Workspaces,
) -> (Stack, Actor, ace_service::UserId, Vec<uuid::Uuid>, i64) {
    let metrics = ace_sdk::overlay::WorkspaceMetrics {
        enabled: true,
        ..Default::default()
    };
    let stack = stack_from(|service| {
        Gui::with_limits(
            service.with_workspace_metrics(metrics),
            Transport::Plain,
            LiveLimits {
                per_user: 1,
                heartbeat: std::time::Duration::from_millis(250),
                ..Default::default()
            },
        )
        .with_workspace(workspace)
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (_, analyst) = join_group(&stack, &alice, "Testers").await;
    let mut ids = vec![];
    for name in [
        "Mailbox rule changed",
        "New sender domain",
        "Unusual delivery time",
        "Payment link",
        "Unexpected attachment",
        "New login",
        "Shared file",
        "Auto-forwarding rule",
        "Delivery failure",
        "Reset request",
    ] {
        let time = format!("2026-01-12T10:{:02}:00Z", 45 - ids.len());
        ids.push(list_alert(&stack, &format!("Mail review / {name}"), &time, None).await);
    }
    let db = stack.test_db.db().pool();
    sqlx::query(
        "WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
                    VALUES ($1,'fqdn','billing.example.com') RETURNING id)
         INSERT INTO analysis.detections(root_id,observable_id,description)
         SELECT $1,id,'First message from this domain' FROM o",
    )
    .bind(ids[1])
    .execute(db)
    .await
    .expect("evidence");
    let domain: i64 = sqlx::query_scalar(
        "WITH domain AS (
            INSERT INTO analysis.observables(root_id,type,value,created_at)
            SELECT id,'fqdn','billing.example.com',created_at FROM analysis.roots WHERE id=$1
            RETURNING id)
         INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details,error)
         SELECT $1,id,'lookup','rdap_analysis',1,
                jsonb_build_object('rdap_raw_json', to_jsonb(ARRAY(SELECT generate_series(1,100)))::text),
                'Domain lookup failed' FROM domain RETURNING observable_id",
    )
    .bind(ids[2])
    .fetch_one(db)
    .await
    .expect("shared domain with a failed lookup");
    sqlx::query(
        "INSERT INTO analysis.observables(root_id,type,value,created_at)
         SELECT id,'fqdn',repeat('longlabel.',14) || 'example.org',created_at FROM analysis.roots WHERE id=$1",
    )
    .bind(ids[6])
    .execute(db)
    .await
    .unwrap();
    let bob = user(&stack, "bob").await;
    take_alert(&stack, &bob, ids[3]).await;
    (stack, alice, analyst, ids, domain)
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn triage_browser() {
    let (stack, alice, _, ids, _) = mail_queue(trial("triage")).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let check = browser_check(&stack, "tests/triage_browser.py", &[]);
    assert!(check.await.unwrap().unwrap().success());
    let db = stack.test_db.db().pool();
    let decisions: Vec<(uuid::Uuid, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.disposition, c.comment FROM analysis.roots r
         LEFT JOIN analysis.alert_comments c ON c.root_id=r.id
         WHERE r.disposition IS NOT NULL OR c.id IS NOT NULL ORDER BY r.alerted_at DESC",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        decisions,
        [
            (ids[0], Some("FALSE_POSITIVE".into()), None),
            (
                ids[1],
                Some("FALSE_POSITIVE".into()),
                Some("Shortcut".into())
            ),
            (ids[2], Some("FALSE_POSITIVE".into()), None),
            (ids[4], Some("FALSE_POSITIVE".into()), None),
        ]
    );
    use sqlx::Row;
    let report = crate::workspace_metrics::baseline(&stack).await;
    let pane = report
        .iter()
        .find(|row| row.get::<&str, _>("cohort") == "triage reading pane")
        .expect("report counts the confirmed preview");
    assert_eq!(pane.get::<i64, _>("reviews"), 2);
    let investigated = report
        .iter()
        .find(|row| row.get::<&str, _>("cohort") == "triage investigation")
        .expect("returning to the queue keeps the investigation");
    assert_eq!(investigated.get::<i64, _>("reviews"), 1);
    let retried = report
        .iter()
        .find(|row| row.get::<&str, _>("cohort") == "mixed or trial")
        .expect("a failed preview excludes the retried decision from both Triage groups");
    assert_eq!(retried.get::<i64, _>("reviews"), 1);
    assert_eq!(pane.get::<i64, _>("with_comment"), 1);
    assert_eq!(pane.get::<i64, _>("version"), 1);
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn workbench_browser() {
    let (stack, alice, analyst, ids, domain) = mail_queue(workbench()).await;
    let db = stack.test_db.db().pool();
    let metrics = ace_sdk::overlay::WorkspaceMetrics {
        enabled: true,
        ..Default::default()
    };
    let check = |phase: &str| browser_check(&stack, "tests/workbench_browser.py", &[phase]);
    let occupied = stack
        .open_stream(
            &format!("/alerts/{}/live", ids[0]),
            &session_of(&stack, "alice").await,
        )
        .await;
    assert_eq!(occupied.status(), StatusCode::OK);
    assert!(check("denied").await.unwrap().unwrap().success());
    drop(occupied);
    stack.wait_until_closed().await;
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.alert_comments"
        )
        .await,
        0
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.roots WHERE disposition IS NOT NULL"
        )
        .await,
        0
    );
    grant_to(&stack, &alice, "alert", "write").await;
    // The browser takes this alert while its investigation is open. Deliver
    // the next result through the live stream.
    let mut updates = sqlx::postgres::PgListener::connect_with(db).await.unwrap();
    updates.listen("ace_rs_results").await.unwrap();
    let mut browser = check("allowed");
    let taken = format!("{}/owner", ids[2]);
    loop {
        tokio::select! {
            status = &mut browser => panic!("browser exited before ownership change: {status:?}"),
            event = updates.recv() => if event.unwrap().payload() == taken { break; }
        }
    }
    drop(updates);
    land(
        &stack,
        ids[2],
        ace_core::tree::ObservableId(domain),
        "dns",
        &stub_result("dns_analysis", "New DNS result"),
    )
    .await;
    assert!(browser.await.unwrap().unwrap().success());
    stack.wait_until_closed().await;
    let comments: Vec<(uuid::Uuid, String)> =
        sqlx::query_as("SELECT root_id, comment FROM analysis.alert_comments ORDER BY id")
            .fetch_all(db)
            .await
            .unwrap();
    assert_eq!(
        comments,
        vec![
            (ids[1], "Mine".into()),
            (ids[1], "Shortcut".into()),
            (ids[0], "Checked".into())
        ]
    );
    let decisions: Vec<(uuid::Uuid, String, Option<uuid::Uuid>)> = sqlx::query_as(
        "SELECT id, disposition, owner_id FROM analysis.roots WHERE disposition IS NOT NULL ORDER BY alerted_at DESC"
    ).fetch_all(db).await.unwrap();
    assert_eq!(
        decisions,
        vec![
            (ids[0], "REVIEWED".into(), Some(analyst.0)),
            (ids[1], "FALSE_POSITIVE".into(), Some(analyst.0))
        ]
    );
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM workspace_metrics.events
         WHERE workspace='workbench' AND renderer='workbench' AND review_id IN
         (SELECT review_id FROM workspace_metrics.events WHERE outcome='false_positive')
         ORDER BY kind",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "cancellation",
            "confirmation",
            "exposure",
            "review",
            "selection"
        ]
    );
    // Analytics publishes only closed weeks with at least five analysts.
    // Replay this browser's review for each analyst without changing its timing or renderer.
    sqlx::query(
        "INSERT INTO workspace_metrics.events (
            dedupe, version, recorded_at, expires_at, analyst, review_id, alert, alert_type,
            queue_class, workspace, workspace_version, is_default, screen, renderer,
            renderer_version, kind, outcome, bulk_count, has_comment, timing)
         SELECT uuid_send(gen_random_uuid()), version,
            date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',
            expires_at, md5(i::text)::uuid, review_id, alert, alert_type, queue_class,
            workspace, workspace_version, is_default, screen, renderer, renderer_version,
            kind, outcome, bulk_count, has_comment, timing
         FROM workspace_metrics.events CROSS JOIN generate_series(1,5) i
         WHERE review_id IN
         (SELECT review_id FROM workspace_metrics.events WHERE outcome='false_positive')",
    )
    .execute(db)
    .await
    .unwrap();
    grant_to(&stack, &alice, "admin", "read").await;
    grant_to(&stack, &alice, "monitoring", "read").await;
    let report = stack
        .service
        .clone()
        .with_workspace_metrics(metrics)
        .workspace_analytics(&alice, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].mixed, Some(0));
    assert_eq!(report.rows[0].timing.as_ref().unwrap().singles, 5);
    grant_to(&stack, &alice, "event", "write").await;
    assert!(check("event").await.unwrap().unwrap().success());
    // The individual REVIEWED confirmation follows both a partial and a complete
    // bulk decision. Its first evidence must still belong to this review.
    let phases: Vec<String> = sqlx::query_scalar(
        "SELECT timing->>'phase' FROM workspace_metrics.events
         WHERE review_id IN (SELECT review_id FROM workspace_metrics.events
            WHERE outcome='other_decision' AND bulk_count=1)
           AND ((screen='preview' AND timing->>'phase'='start' AND timing->>'first_ms' IS NOT NULL)
                OR timing->>'phase' IN ('submit','abandon'))
         ORDER BY (timing->>'seq')::int",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(phases, ["start", "submit"]);

    let lost = list_alert(
        &stack,
        "Mail review / Delivery delay",
        "2026-01-12T10:50:00Z",
        None,
    )
    .await;
    assert!(check("lost").await.unwrap().unwrap().success());
    let saved: (String, Vec<String>, i64) = sqlx::query_as(
        "SELECT disposition,
            ARRAY(SELECT comment FROM analysis.alert_comments WHERE root_id = $1),
            (SELECT count(*) FROM service.audit WHERE action = 'disposition' AND target_id = $1::uuid::text)
         FROM analysis.roots WHERE id = $1",
    ).bind(lost).fetch_one(db).await.unwrap();
    assert_eq!(
        saved,
        ("FALSE_POSITIVE".into(), vec!["Check first".into()], 1)
    );
}

#[tokio::test]
async fn related_evidence_only_links_values_shared_with_this_alert() {
    let (stack, alice, session) = signed_in(workbench()).await;
    let (group, _) = join_group(&stack, &alice, "Testers").await;
    let mut ids = Vec::new();
    for title in ["Invoice", "Delivery", "Reminder"] {
        ids.push(list_alert(&stack, title, "2026-01-12T10:35:00Z", None).await);
    }
    sqlx::query(
        "INSERT INTO analysis.observables(root_id,type,value)
         VALUES ($1,'email_subject','<linked>'), ($2,'email_subject','<linked>'),
                ($1,'file',repeat('a',64)), ($1,'sha256',repeat('a',64)), ($2,'sha256',repeat('a',64)),
                ($2,'fqdn','unrelated.example.com'), ($3,'fqdn','unrelated.example.com')",
    )
    .bind(ids[0])
    .bind(ids[1])
    .bind(ids[2])
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let path = format!("/alerts/{}/related?workspace=workbench", ids[0]);
    let read = |token: &str| {
        stack
            .post(
                &path,
                &[
                    ("alert", &ids[1].to_string()),
                    ("alert", &ids[2].to_string()),
                ],
            )
            .header("cookie", cookie(token))
            .send()
    };
    let response = read(&session).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.unwrap();
    contains_all(
        &html,
        &[
            "<b>email_subject</b> &#60;linked&#62;",
            &"a".repeat(64),
            &format!("/alerts/{}", ids[1]),
            "2 other alerts",
        ],
    );
    assert!(!html.contains("<b>file</b>"), "{html}");
    assert!(!html.contains("unrelated.example.com") && !html.contains("checked"));

    // A third value reaches both other alerts. The first two reach only Delivery.
    sqlx::query(
        "INSERT INTO analysis.observables(root_id,type,value)
        SELECT id, 'fqdn', 'all.example.com' FROM analysis.roots WHERE id=ANY($1)",
    )
    .bind(&ids)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let grouped = read(&session).await.unwrap().text().await.unwrap();
    assert_eq!(grouped.matches("<a href=").count(), 3, "{grouped}");
    let matching_group = |value: &str| {
        grouped
            .split("</li>")
            .find(|row| row.contains(value))
            .unwrap()
    };
    let delivery = matching_group("&#60;linked&#62;");
    contains_all(delivery, &[&"a".repeat(64), &format!("/alerts/{}", ids[1])]);
    assert!(!delivery.contains(&ids[2].to_string()));
    contains_all(
        matching_group("all.example.com"),
        &[
            &format!("/alerts/{}", ids[1]),
            &format!("/alerts/{}", ids[2]),
        ],
    );

    for invalid in [vec![("alert", "bad")], vec![("alert", "")]] {
        let response = stack
            .post(&path, &invalid)
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let bob = user(&stack, "bob").await;
    let other_session = session_of(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    let denied = read(&other_session).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.text().await.unwrap().contains("linked"));
    let Actor::User { id, .. } = user(&stack, "carol").await else {
        panic!("user")
    };
    stack
        .service
        .add_group_member(&alice, group, id)
        .await
        .unwrap();
    let denied = read(&session_of(&stack, "carol").await).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn workbench_reopens_the_queue_after_a_result_disappears() {
    check_missing_result("workbench").await;
}

#[tokio::test]
async fn triage_reopens_the_queue_after_a_result_disappears() {
    check_missing_result("triage").await;
}

async fn check_missing_result(workspace: &str) {
    let (stack, alice, session) = signed_in(trial(workspace)).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Mail", "2026-01-12T10:35:00Z", None).await;
    let observable: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables(root_id,type,value)
         VALUES ($1, 'fqdn', 'example.com') RETURNING id",
    )
    .bind(id)
    .fetch_one(stack.test_db.db().pool())
    .await
    .unwrap();
    let branch = get(
        &stack,
        &session,
        &format!("/alerts/{id}/observables/{observable}?workspace={workspace}"),
    )
    .await;
    let queue = &format!(r#"href="/?workspace={workspace}">Queue</a>"#);
    contains_all(&branch, &["bench-tabs", queue, "example.com"]);
    for (alert, suffix) in [
        (id, String::new()),
        (id, format!("&observable={observable}")),
        (uuid::Uuid::new_v4(), String::new()),
    ] {
        let response = stack
            .get(&format!(
                "/alerts/{alert}/results/42?workspace={workspace}{suffix}"
            ))
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        contains_all(
            &response.text().await.unwrap(),
            &[
                "bench-tabs",
                queue,
                "result is no longer available",
                &format!(r#"href="/alerts/{alert}">Reopen the alert</a>"#),
            ],
        );
    }
}

#[tokio::test]
async fn triage_keeps_the_observable_on_inspector_links() {
    let (stack, _, _, ids, observable) = mail_queue(trial("triage")).await;
    let session = session_of(&stack, "alice").await;
    let branch = get(
        &stack,
        &session,
        &format!(
            "/alerts/{}/observables/{observable}?workspace=triage",
            ids[2]
        ),
    )
    .await;
    let lookup = |html: &str| {
        let (_, result) = html
            .split_once(r#"data-module="lookup""#)
            .expect("lookup in tree");
        attribute(result, "href").expect("link to result")
    };
    let link = lookup(&branch);
    assert!(link.ends_with(&format!("?observable={observable}")));
    let open =
        async |href: String| get(&stack, &session, &format!("{href}&workspace=triage")).await;
    let page = open(link.clone()).await;
    let inspector = lookup(&page);
    assert_eq!(inspector, link);
    let reopened = open(inspector).await;
    contains_all(
        &reopened,
        &[
            "failure-message",
            "Domain lookup failed",
            "billing.example.com",
        ],
    );
}

#[tokio::test]
async fn related_evidence_logs_a_cancelled_comparison() {
    let (stack, alice, session) = signed_in(workbench()).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Mail", "2026-01-12T10:35:00Z", None).await;
    let db = stack.test_db.db();
    let mut lock = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE analysis.observables IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    let response = stack
        .post(
            &format!("/alerts/{id}/related"),
            &[("alert", &uuid::Uuid::new_v4().to_string())],
        )
        .header("cookie", cookie(&session))
        .send();
    let cancel = async {
        loop {
            let cancelled: Option<bool> = sqlx::query_scalar(
                "SELECT pg_cancel_backend(pid) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'
                 AND query LIKE '%JOIN analysis.observables%' LIMIT 1",
            )
            .fetch_optional(db.pool())
            .await
            .unwrap();
            if let Some(sent) = cancelled {
                assert!(sent);
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    // hang guard: a missing lock waiter would leave the cancellation loop running forever.
    let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(response, cancel)
    })
    .await
    .unwrap();
    let response = response.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response.text().await.unwrap();
    let text = logs.text();
    let cause = "canceling statement due to user request";
    assert!(
        text.lines().any(|line| line.contains("INFO")
            && line.contains(&format!("actor={alice}"))
            && line.contains(&format!("alert={id}"))
            && line.contains("requested=2")
            && line.contains(cause)),
        "{text}"
    );
    assert!(!text.contains("took longer than"), "{text}");
    assert!(body.contains("compare fewer"), "{body}");
    assert!(
        !body.contains(cause) && !body.contains("took longer than"),
        "{body}"
    );
}

#[tokio::test]
async fn related_evidence_limits_the_queue_to_one_page() {
    let (stack, alice, session) = signed_in(workbench()).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Mail", "2026-01-12T10:35:00Z", None).await;
    let ids: Vec<_> = (0..201).map(|_| uuid::Uuid::new_v4().to_string()).collect();
    let form: Vec<_> = ids.iter().map(|other| ("alert", other.as_str())).collect();
    for (size, expected) in [(200, StatusCode::OK), (201, StatusCode::BAD_REQUEST)] {
        let response = stack
            .post(&format!("/alerts/{id}/related"), &form[..size])
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn related_evidence_warns_when_the_request_slots_are_full() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain)
            .with_workspace(workbench())
            .with_refresh_limits(0, 0)
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    join_group(&stack, &alice, "Testers").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "Mail", "2026-01-12T10:35:00Z", None).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let response = stack
        .post(&format!("/alerts/{id}/related"), &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(logs.text().lines().any(|line| line.contains("WARN")
        && line.contains(&format!("actor={alice}"))
        && line.contains(&format!("alert={id}"))
        && line.contains("too many concurrent evidence requests")));
}

pub(crate) fn recognition() -> Workspaces {
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:
  workspaces:
    enabled: [recognition]
    trials:
      recognition: {stage: experimental, groups: [Testers]}",
    )
    .unwrap();
    Workspace::configured(&overlay.gui.workspaces, ace_gui::workspace::REGISTERED)
}

async fn upload(stack: &Stack, day: u8, destination: &str, hour: u8) -> uuid::Uuid {
    let id = list_alert(
        stack,
        "Scheduled upload",
        &format!("2026-07-{day:02}T15:00:00Z"),
        None,
    )
    .await;
    let origin = serde_json::json!({"details":{
        "hunt_metadata":{"uuid":"scheduled-upload"},
        "events":[{"host":"worker.example.org","account":"Uploader","process":"upload --batch",
                   "destination":destination,"event_time":format!("2026-07-{day:02}T{hour:02}:00:00Z")}]
    }});
    sqlx::query("UPDATE analysis.roots SET origin=$2, pass=1, completed_pass=1 WHERE id=$1")
        .bind(id)
        .bind(origin)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    id
}

async fn index_uploads(stack: &Stack) {
    stack
        .service
        .index_activity(&ace_service::search::indexer_actor())
        .await
        .unwrap();
}

#[tokio::test]
async fn recognition_rows_keep_matches_and_changes_separate_for_trial_members() {
    let (stack, alice, session) = signed_in(recognition()).await;
    let prior = upload(&stack, 1, "store.example.org", 13).await;
    upload(&stack, 2, "old.example.org", 13).await;
    let current = upload(&stack, 3, "store.example.org", 13).await;
    grant_to(&stack, &alice, "alert", "write").await;
    stack
        .service
        .disposition(
            &alice,
            prior,
            "FALSE_POSITIVE",
            None,
            Some("Scheduled <copy>"),
        )
        .await
        .unwrap();
    sqlx::query(
        "UPDATE analysis.roots SET dispositioned_at=now()-interval '1 day 5 hours' WHERE id=$1",
    )
    .bind(prior)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    index_uploads(&stack).await;
    let denied = get(&stack, &session, "/?workspace=recognition").await;
    assert_eq!(
        attribute(&denied, "data-renderer").as_deref(),
        Some("classic")
    );
    assert!(!denied.contains("scheduled-upload"));
    join_group(&stack, &alice, "Testers").await;
    let page = get(&stack, &session, "/?workspace=recognition").await;
    assert_eq!(
        attribute(&page, "data-renderer").as_deref(),
        Some("recognition")
    );
    assert_eq!(attribute(&page, "data-version").as_deref(), Some("2"));
    assert!(!page.contains("/static/ace."));
    assert!(page.contains("/static/recognition."));
    assert!(!page.contains("bench-tabs"));
    let investigation = get(
        &stack,
        &session,
        &format!("/alerts/{current}?workspace=recognition"),
    )
    .await;
    assert_eq!(
        attribute(&investigation, "data-renderer").as_deref(),
        Some("classic")
    );
    assert!(!investigation.contains("bench-tabs"));
    assert!(investigation.contains("/static/ace."));
    assert!(!investigation.contains("/static/recognition."));
    let fragment = get(&stack, &session, "/alerts/list?workspace=recognition").await;
    assert!(page.contains(&fragment));
    let row = fragment
        .split(&format!("alert-row-{current}"))
        .nth(1)
        .unwrap()
        .split("</tr>")
        .next()
        .unwrap();
    contains_all(
        row,
        &[
            "scheduled-upload",
            "1 exact",
            "1 FP",
            "1 different",
            "destination",
            "old.example.org",
            "store.example.org",
            "reviewed 1d ago",
        ],
    );
    assert!(!fragment.contains("Scheduled &#60;copy"));
}

async fn review_clock(stack: &Stack) -> ace_core::Db {
    // Keep the test clock on one connection so every queue read sees the time we set.
    let db = ace_core::Db::connect(&stack.test_db.config().clone().max_connections(1))
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE SCHEMA review_clock;
         CREATE FUNCTION review_clock.now() RETURNS timestamptz LANGUAGE sql STABLE AS $$
             SELECT current_setting('test.read_at')::timestamptz
         $$;
         CREATE FUNCTION review_clock.statement_timestamp() RETURNS timestamptz LANGUAGE sql STABLE AS $$
             SELECT review_clock.now()
         $$;
         SET search_path = review_clock, pg_catalog, public;
         SET test.read_at = '2026-07-02T15:00:00Z'",
    )
    .execute(db.pool())
    .await
    .unwrap();
    db
}

#[tokio::test]
async fn recognition_ages_the_same_review_by_the_database_clock() {
    let mut stack = stack().await;
    let db = review_clock(&stack).await;
    stack.task.abort();
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    stack.service = Service::new(db.clone(), orchestrator);
    stack.gui = Gui::new(stack.service.clone(), Transport::Plain).with_workspace(recognition());
    (stack.url, stack.task) = serve_gui(&stack.gui).await;

    let (alice, session) = recognition_analyst(&stack).await;
    let prior = upload(&stack, 1, "store.example.org", 13).await;
    upload(&stack, 2, "store.example.org", 13).await;
    stack
        .service
        .disposition(&alice, prior, "FALSE_POSITIVE", None, None)
        .await
        .unwrap();
    index_uploads(&stack).await;
    for (read_at, age) in [
        ("2026-07-02T15:05:00Z", "reviewed 5m ago"),
        ("2026-07-02T16:05:00Z", "reviewed 1h ago"),
    ] {
        sqlx::query("SELECT set_config('test.read_at', $1, false)")
            .bind(read_at)
            .execute(db.pool())
            .await
            .unwrap();
        let queue = get(&stack, &session, "/alerts/list?workspace=recognition").await;
        assert!(queue.contains(age), "expected {age} at {read_at}");
    }
}

#[tokio::test]
async fn recognition_preview_shows_changed_values_and_authorized_reasons_after_warnings() {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    let prior = upload(&stack, 1, "store.example.org", 13).await;
    let other = upload(&stack, 2, "new.example.org", 22).await;
    let current = upload(&stack, 3, "new.example.org", 22).await;
    grant_to(&stack, &alice, "alert", "write").await;
    stack
        .service
        .disposition(
            &alice,
            prior,
            "FALSE_POSITIVE",
            None,
            Some("Scheduled <copy>"),
        )
        .await
        .unwrap();
    stack
        .service
        .disposition(&alice, other, "DELIVERY", None, None)
        .await
        .unwrap();
    index_uploads(&stack).await;
    let path = format!("/alerts/{current}/preview?workspace=recognition");
    let html = get(&stack, &session, &path).await;
    contains_all(
        &html,
        &[
            "Mixed prior decisions",
            "30 days",
            "2026-06-03",
            "2026-07-03",
            "1 exact",
            "1 different",
            "1 TP",
            "alice",
            "Scheduled &#60;copy&#62;",
            "In window",
            "Outside window",
            "store.example.org",
            "new.example.org",
            "worker.example.org",
            "version 1",
            &format!("/alerts/{prior}"),
            &format!("/alerts/{other}"),
        ],
    );
    assert!(
        html.find("Mixed prior decisions").unwrap() < html.find("Scheduled &#60;copy").unwrap()
    );
    assert!(html.find("destination").unwrap() < html.find("account").unwrap());
    let basic = get(&stack, &session, &format!("/alerts/{current}/preview")).await;
    assert!(!basic.contains("Scheduled &#60;copy"));
}

async fn conflicting_check(stack: &Stack, alert: uuid::Uuid) {
    sqlx::query(
        "WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
                VALUES ($1,'fqdn','store.example.org') RETURNING id)
                INSERT INTO analysis.detections(root_id,observable_id,description)
                SELECT $1,id,'Destination on block list' FROM o",
    )
    .bind(alert)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn recognition_rechecks_evidence_even_before_the_next_poll() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let db = stack.test_db.db();
    let oid: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables(root_id,type,value)
        VALUES ($1,'fqdn','store.example.org') RETURNING id",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO analysis.detections(root_id,observable_id,description)
        SELECT $1,$2,'Initial check '||i FROM generate_series(1,9) i",
    )
    .bind(id)
    .bind(oid)
    .execute(db.pool())
    .await
    .unwrap();
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let before = get(&stack, &session, &path).await;
    assert!(before.contains("Preview truncated"));
    let form = recognition_confirmation(id, attribute(&before, "data-evidence").unwrap());
    assert_eq!(
        stack
            .disposition_post(&session, &form[..form.len() - 1])
            .await
            .status(),
        StatusCode::CONFLICT
    );
    sqlx::query(
        "INSERT INTO analysis.detections(root_id,observable_id,description)
        VALUES ($1,$2,'New visible check')",
    )
    .bind(id)
    .bind(oid)
    .execute(db.pool())
    .await
    .unwrap();
    sqlx::query(
        "WITH o AS (INSERT INTO analysis.observables(root_id,type,value,ignored)
            VALUES ($1,'fqdn','ignored.example.org',true) RETURNING id)
        INSERT INTO analysis.detections(root_id,observable_id,description)
            SELECT $1,id,'New ignored check' FROM o",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .unwrap();
    let queue = get(&stack, &session, "/alerts/list?workspace=recognition").await;
    let preview = get(&stack, &session, &path).await;
    assert!(queue.contains("Check detection: New visible check"));
    assert!(preview.contains("Latest detection · New visible check"));
    assert!(!queue.contains("New ignored check") && !preview.contains("New ignored check"));
    let result = stack.disposition_post(&session, &form).await;
    assert_eq!(result.status(), StatusCode::CONFLICT);
    assert!(result.text().await.unwrap().contains("Evidence changed"));
    assert_no_decision(&stack, id).await;
}

type RecognitionTab = tokio::task::JoinHandle<std::io::Result<std::process::ExitStatus>>;

fn recognition_tab(stack: &Stack, phase: &str) -> RecognitionTab {
    browser_check(stack, "tests/recognition_browser.py", &[phase])
}

async fn wait_for_review(stack: &Stack, browser: &mut RecognitionTab, selections: i64) {
    let pending = async {
        loop {
            if sqlx_count(
                &stack.test_db,
                "SELECT count(DISTINCT alert) FROM workspace_metrics.events WHERE kind='selection'",
            )
            .await
                == selections
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        status = browser => panic!("browser exited before review: {status:?}"),
        () = pending => {}
    }
}

async fn stale_recognition_review(phase: &str) {
    let stack = measured_recognition().await;
    let (alice, session) = recognition_analyst(&stack).await;
    let source = upload(&stack, 1, "store.example.org", 13).await;
    let repeat = upload(&stack, 2, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, source).await;
    assert_eq!(
        stack.post_review(&session, &form, PIN_ROUTE).await.status(),
        StatusCode::OK
    );
    let mut browser = recognition_tab(&stack, phase);
    if phase == "changed" {
        wait_for_review(&stack, &mut browser, 1).await;
        stack
            .service
            .disposition(&alice, repeat, "DELIVERY", None, None)
            .await
            .unwrap();
    } else if phase == "access" {
        wait_for_review(&stack, &mut browser, 1).await;
        revoke_alert_grant(&stack, &alice, "read").await;
    }
    assert!(browser.await.unwrap().unwrap().success(), "{phase}");
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn recognition_browser() {
    stale_recognition_review("expired").await;
    stale_recognition_review("access").await;
    stale_recognition_review("changed").await;
    let stack = measured_recognition().await;
    let (alice, _) = recognition_analyst(&stack).await;
    let first = upload(&stack, 1, "store.example.org", 13).await;
    let repeat = upload(&stack, 2, "store.example.org", 13).await;
    let changed = upload(&stack, 3, "new.example.org", 13).await;
    stack
        .service
        .disposition(&alice, changed, "DELIVERY", None, None)
        .await
        .unwrap();
    let outside = upload(&stack, 4, "store.example.org", 22).await;
    let db = stack.test_db.db();
    sqlx::query("UPDATE analysis.roots SET pass=2 WHERE id=$1")
        .bind(outside)
        .execute(db.pool())
        .await
        .unwrap();
    sqlx::query("WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
                VALUES ($1,'fqdn','store.example.org') RETURNING id)
                INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details,error)
                SELECT $1,id,'lookup','lookup_analysis',1,'{}','Domain lookup failed' FROM o")
        .bind(outside).execute(db.pool()).await.unwrap();
    index_uploads(&stack).await;
    let mut browser = recognition_tab(&stack, "review");
    wait_for_review(&stack, &mut browser, 2).await;
    assert!(
        stack
            .service
            .alert(&alice, repeat)
            .await
            .unwrap()
            .summary
            .disposition
            .is_none()
    );
    let duration: bool = sqlx::query_scalar(
        "SELECT p.expires_at = p.revision + interval '720 hours' FROM analysis.activity_pins p
         JOIN analysis.alert_comments c ON c.id=p.comment_id WHERE c.root_id=$1",
    )
    .bind(first)
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert!(duration);
    conflicting_check(&stack, repeat).await;
    assert!(browser.await.unwrap().unwrap().success());
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.activity_pins"
        )
        .await,
        0
    );
    let saved: (String,String) = sqlx::query_as("SELECT disposition,comment FROM analysis.roots JOIN analysis.alert_comments ON root_id=roots.id WHERE roots.id=$1")
        .bind(repeat).fetch_one(db.pool()).await.unwrap();
    assert_eq!(
        saved,
        ("FALSE_POSITIVE".into(), "Checked the exception".into())
    );
    let mut lock = db.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE analysis.activity IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    assert!(
        recognition_tab(&stack, "unavailable")
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    lock.rollback().await.unwrap();
    sqlx::query("WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
            SELECT $1,'fqdn','host-' || i || '.example.org' FROM generate_series(1,8) i RETURNING id)
            INSERT INTO analysis.detections(root_id,observable_id,description)
            SELECT $1,id,repeat('Long warning ',24) FROM o")
            .bind(outside).execute(db.pool()).await.unwrap();
    grant_to(&stack, &alice, "admin", "read").await;
    assert!(
        recognition_tab(&stack, "visibility")
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    for status in ["history_complete", "history_unavailable"] {
        let n:i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_metrics.events WHERE workspace='recognition' AND workspace_version=2 AND renderer='recognition' AND renderer_version=2 AND screen='preview' AND kind='exposure' AND outcome=$1").bind(status).fetch_one(db.pool()).await.unwrap();
        assert!(n > 0, "no preview exposure for {status}");
    }
}

#[tokio::test]
async fn recognition_reads_current_detections_with_the_whole_page() {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    let first = upload(&stack, 1, "store.example.org", 13).await;
    for _ in 1..200 {
        upload(&stack, 2, "store.example.org", 13).await;
    }
    for _ in 0..7 {
        index_uploads(&stack).await;
    }
    conflicting_check(&stack, first).await;
    for size in [1, 50, 200] {
        let logs = ace_testkit::LogCapture::this_thread();
        let list = get(
            &stack,
            &session,
            &format!("/alerts/list?workspace=recognition&sort=alert_date&dir=asc&size={size}"),
        )
        .await;
        assert_eq!(list.matches("data-preview=").count(), size);
        assert_eq!(list.matches("1 exact").count(), size - 1);
        let row = list
            .split(&format!("alert-row-{first}"))
            .nth(1)
            .unwrap()
            .split("</tr>")
            .next()
            .unwrap();
        assert!(row.contains("Destination on block list"), "{row}");
        assert!(attribute(row, "data-views").unwrap().contains("warnings"));
        assert_eq!(logs.text().matches("analysis.activity_backfill").count(), 1);
    }
}

fn recognition_confirmation(id: uuid::Uuid, evidence: String) -> Vec<(&'static str, String)> {
    vec![
        ("workspace", "recognition".to_owned()),
        ("workspace_version", "2".to_owned()),
        ("alert", id.to_string()),
        ("review", format!("{id}::")),
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("confirm", "FALSE_POSITIVE".to_owned()),
        ("comment", "Wait for checks".to_owned()),
        ("evidence", evidence),
    ]
}

async fn assert_no_decision(stack: &Stack, id: uuid::Uuid) {
    let unchanged: bool = sqlx::query_scalar(
        "SELECT disposition IS NULL AND NOT EXISTS
        (SELECT FROM analysis.alert_comments WHERE root_id=$1) FROM analysis.roots WHERE id=$1",
    )
    .bind(id)
    .fetch_one(stack.test_db.db().pool())
    .await
    .unwrap();
    assert!(unchanged);
}

#[tokio::test]
async fn recognition_refuses_confirmation_after_read_access_is_revoked() {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let preview = get(&stack, &session, &path).await;
    let form = recognition_confirmation(id, attribute(&preview, "data-evidence").unwrap());

    revoke_alert_grant(&stack, &alice, "read").await;
    assert!(
        stack
            .service
            .allowed(&alice, &ace_service::ALERT_WRITE)
            .await
            .unwrap()
    );
    let response = stack
        .post_review(&session, &form, "/alerts/disposition/recognition")
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_no_decision(&stack, id).await;
}

#[tokio::test]
async fn recognition_logs_saturated_confirmation() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain)
            .with_workspace(recognition())
            .with_refresh_limits(0, 0)
    })
    .await;
    let (alice, session) = recognition_analyst(&stack).await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    let captured = ace_testkit::LogCapture::this_thread();
    let response = stack
        .disposition_post(&session, &recognition_confirmation(id, "pending".into()))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_no_decision(&stack, id).await;
    let logs = captured.text();
    let warning = logs
        .lines()
        .find(|line| line.contains("WARN") && line.contains("too many concurrent alert previews"))
        .expect("confirmation refusal warning");
    contains_all(
        warning,
        &[&format!("actor={alice}"), &format!("alert={id}")],
    );
}

#[tokio::test]
async fn recognition_identifies_failed_preview_reads() {
    let stack = measured_recognition().await;
    let (alice, session) = recognition_analyst(&stack).await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    sqlx::query("ALTER TABLE analysis.detections RENAME TO unavailable")
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let captured = ace_testkit::LogCapture::this_thread();
    let response = stack
        .disposition_post(&session, &recognition_confirmation(id, "pending".into()))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_decision(&stack, id).await;
    let logs = captured.text();
    let error = logs
        .lines()
        .find(|line| line.contains("ERROR") && line.contains("analysis.detections"))
        .expect("failed preview read");
    contains_all(error, &[&format!("actor={alice}"), &format!("alert={id}")]);
    assert!(!error.contains("Wait for checks"));
    let outcomes: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind,outcome FROM workspace_metrics.events WHERE workspace='recognition'",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    assert_eq!(outcomes, [("technical_outcome".into(), "failed".into())]);
}

async fn measured_recognition() -> Stack {
    stack_from(|service| {
        Gui::new(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: true,
                ..Default::default()
            }),
            Transport::Plain,
        )
        .with_workspace(recognition())
    })
    .await
}

#[tokio::test]
async fn recognition_counts_refusals_on_the_submitted_review() {
    let stack = measured_recognition().await;
    let (_, session) = recognition_analyst(&stack).await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let before = get(&stack, &session, &path).await;
    let review = uuid::Uuid::new_v4();
    let mut form = recognition_confirmation(id, attribute(&before, "data-evidence").unwrap());
    form.push(("review_id", review.to_string()));
    conflicting_check(&stack, id).await;
    let refusal = stack.disposition_post(&session, &form).await;
    assert_eq!(refusal.status(), StatusCode::CONFLICT);
    assert_no_decision(&stack, id).await;
    let outcomes: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT review_id,kind,outcome FROM workspace_metrics.events WHERE workspace='recognition'",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    let [(stored, kind, reason)] = outcomes.as_slice() else {
        panic!("{outcomes:?}")
    };
    assert_eq!(
        (kind.as_str(), reason.as_str()),
        ("technical_outcome", "conflict")
    );
    let after = get(&stack, &session, &path).await;
    let mut retry = recognition_confirmation(id, attribute(&after, "data-evidence").unwrap());
    retry.push(("review_id", review.to_string()));
    assert_eq!(
        stack.disposition_post(&session, &retry).await.status(),
        StatusCode::OK
    );
    // Metrics pseudonymize review IDs. Both attempts must use the same stored ID.
    let saved: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT review_id FROM workspace_metrics.events WHERE kind='confirmation'",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    assert_eq!(saved, [*stored]);
}

async fn lock_alert(db: &ace_core::Db, id: uuid::Uuid) -> (ace_core::Tx<'static>, i32) {
    let mut tx = db.begin().await.unwrap();
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM analysis.roots WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    (tx, blocker)
}

async fn wait_for_confirmation(db: &ace_core::Db, blocker: i32) {
    // hang guard: only bound the wait for the service to reach the row lock.
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM pg_stat_activity
                     WHERE datname=current_database() AND wait_event_type='Lock'
                     AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(blocker)
            .fetch_one(db.pool())
            .await
            .unwrap();
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn recognition_pin_expires_while_confirmation_waits_for_the_alert_lock() {
    let (stack, alice, _, _, repeat, comment) = pinned_upload().await;
    let page = stack
        .service
        .activity_comparison(&alice, repeat)
        .await
        .unwrap();
    assert_eq!(page.pin.unwrap().comment_id, comment);
    let db = stack.test_db.db();
    let (mut tx, blocker) = lock_alert(db, repeat).await;
    // Compare only the comment ID. Moving the deadline must invalidate the
    // review because the pin disappeared, not because its timestamp changed.
    let check = |_: &ace_service::alert_preview::AlertPreview,
                 history: Option<ace_service::activity::history::History>| {
        Ok(history.unwrap().pin.map(|p| p.comment_id) == Some(comment))
    };
    let target = ace_service::DispositionTarget::from(repeat).with_preview_check(&check);
    let write = stack
        .service
        .disposition(&alice, target, "FALSE_POSITIVE", None, Some("Reviewed"));
    let expire = async {
        wait_for_confirmation(db, blocker).await;
        sqlx::query("UPDATE analysis.activity_pins SET expires_at = clock_timestamp()")
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let (result, ()) = tokio::join!(write, expire);
    assert!(
        matches!(result, Err(ace_service::ServiceError::Conflict(reason)) if reason.contains("Evidence changed"))
    );
    assert_no_decision(&stack, repeat).await;
}

#[tokio::test]
async fn recognition_rechecks_after_waiting_for_the_alert_lock() {
    let (stack, session, id) = recognition_alert().await;
    let db = stack.test_db.db();
    sqlx::query("UPDATE analysis.roots SET pass = 2 WHERE id = $1")
        .bind(id)
        .execute(db.pool())
        .await
        .unwrap();
    let oid: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables(root_id,type,value)
         VALUES ($1,'fqdn','store.example.org') RETURNING id",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .unwrap();
    let task: i64 = sqlx::query_scalar(
        "INSERT INTO queue.tasks(root_id,observable_id,module,state)
         VALUES ($1,$2,'pending_check','queued') RETURNING id",
    )
    .bind(id)
    .bind(oid)
    .fetch_one(db.pool())
    .await
    .unwrap();
    index_uploads(&stack).await;
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let before = get(&stack, &session, &path).await;
    assert!(!before.contains("Destination on block list"));
    let form = recognition_confirmation(id, attribute(&before, "data-evidence").unwrap());
    let (mut tx, blocker) = lock_alert(db, id).await;
    let write = stack.disposition_post(&session, &form);
    let commit_detection = async {
        wait_for_confirmation(db, blocker).await;
        sqlx::query(
            "INSERT INTO analysis.detections(root_id,observable_id,description)
                     VALUES ($1,$2,'Destination on block list')",
        )
        .bind(id)
        .bind(oid)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let (res, ()) = tokio::join!(write, commit_detection);
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_no_decision(&stack, id).await;
    let state: String = sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id=$1")
        .bind(task)
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(state, "queued");
    assert!(
        get(&stack, &session, &path)
            .await
            .contains("Destination on block list")
    );
}

#[tokio::test]
async fn recognition_can_confirm_the_unavailable_history_it_showed() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let db = stack.test_db.db();
    let mut lock = db.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE analysis.activity IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let before = get(&stack, &session, &path).await;
    assert!(before.contains("History unavailable"));
    let form = recognition_confirmation(id, attribute(&before, "data-evidence").unwrap());
    // hang guard: both history reads have a one second deadline.
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        stack.disposition_post(&session, &form),
    )
    .await
    .unwrap();
    lock.rollback().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let saved: String = sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id=$1")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(saved, "FALSE_POSITIVE");
}

#[tokio::test]
async fn recognition_preserves_the_original_evidence_on_takeover_and_retry() {
    for (kind, stale, days, opt_out) in [
        ("take-owned", false, Some("7"), false),
        ("retry", false, Some("30"), false),
        ("take-owned", false, Some("30"), true),
        ("retry", false, Some("7"), true),
        ("take-owned", true, Some("7"), false),
        ("retry", true, Some("30"), false),
        ("take-owned", false, None, false),
        ("retry", false, None, false),
        ("take-owned", true, None, false),
        ("retry", true, None, false),
    ] {
        let (stack, alice, session) = signed_in(recognition()).await;
        join_group(&stack, &alice, "Testers").await;
        let id = upload(&stack, 1, "store.example.org", 13).await;
        if kind == "take-owned" {
            grant_to(&stack, &alice, "alert", "write").await;
            let bob = user(&stack, "bob").await;
            take_alert(&stack, &bob, id).await;
        }
        index_uploads(&stack).await;
        let path = format!("/alerts/{id}/preview?workspace=recognition");
        let token = attribute(&get(&stack, &session, &path).await, "data-evidence").unwrap();
        let mut form = recognition_confirmation(id, token.clone());
        let route = if let Some(days) = days {
            form.push(("pin", days.to_owned()));
            PIN_ROUTE
        } else {
            "/alerts/disposition/recognition"
        };
        let result = stack.post_review(&session, &form, route).await;
        let page = result.text().await.unwrap();
        let marker = format!(r#"action="{route}" class="{kind}">"#);
        assert!(
            page.contains(&marker),
            "the follow-up could reach an older writer"
        );
        let follow = drawn_form(&page, &marker, None);
        if kind == "retry" {
            grant_to(&stack, &alice, "alert", "write").await;
        }
        let review = stack.post_review(&session, &follow, route).await;
        assert_eq!(review.status(), StatusCode::OK);
        let page = review.text().await.unwrap();
        let mut confirmed = drawn_form(
            &page,
            &format!(r#"id="disposition-review" method="post" action="{route}">"#),
            Some("confirm"),
        );
        assert!(confirmed.contains(&("evidence".into(), token)));
        let pin = confirmed.iter_mut().find(|(key, _)| key == "pin");
        assert_eq!(pin.as_ref().map(|(_, value)| value.as_str()), days);
        if opt_out {
            assert!(page.contains(r#"<option value="none">Do not pin</option>"#));
            pin.unwrap().1 = "none".into();
        }
        if stale {
            conflicting_check(&stack, id).await;
            let refusal = stack.post_review(&session, &confirmed, route).await;
            assert_eq!(refusal.status(), StatusCode::CONFLICT);
            assert_no_decision(&stack, id).await;
            continue;
        }
        let success = stack.post_review(&session, &confirmed, route).await;
        assert_eq!(success.status(), StatusCode::OK);
        let summary = stack.service.alert(&alice, id).await.unwrap().summary;
        assert_eq!(summary.disposition.as_deref(), Some("FALSE_POSITIVE"));
        assert_eq!(summary.owner.unwrap().username, "alice");
        let saved: Option<i32> = sqlx::query_scalar(
            "SELECT extract(epoch FROM expires_at - revision)::int FROM analysis.activity_pins",
        )
        .fetch_optional(stack.test_db.db().pool())
        .await
        .unwrap();
        assert_eq!(
            saved,
            days.filter(|_| !opt_out)
                .map(|d| d.parse::<i32>().unwrap() * 86400)
        );
    }
}

async fn upload_lookup(stack: &Stack, id: uuid::Uuid, dst: &str, incomplete: bool) -> i64 {
    sqlx::query_scalar("WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
            VALUES ($1,'fqdn',$2) RETURNING id),
        task AS (INSERT INTO queue.tasks(root_id,observable_id,module,state,incomplete)
            SELECT $1,id,'lookup','done',$3 FROM o)
        INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details)
        SELECT $1,id,'lookup','lookup_analysis',1,'{}' FROM o RETURNING observable_id")
        .bind(id).bind(dst).bind(incomplete).fetch_one(stack.test_db.db().pool()).await.unwrap()
}

#[tokio::test]
async fn recognition_warns_about_partial_checks_on_completed_passes() {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let prior = upload(&stack, 1, "store.example.org", 13).await;
    stack
        .service
        .disposition(
            &alice,
            prior,
            "FALSE_POSITIVE",
            None,
            Some("Approved daily upload"),
        )
        .await
        .unwrap();
    let current = upload(&stack, 2, "store.example.org", 13).await;
    for id in [prior, current] {
        upload_lookup(&stack, id, "store.example.org", true).await;
    }
    index_uploads(&stack).await;
    let html = get(
        &stack,
        &session,
        &format!("/alerts/{current}/preview?workspace=recognition"),
    )
    .await;
    let queue = get(&stack, &session, "/alerts/list?workspace=recognition").await;
    let row = queue
        .split(&format!("alert-row-{current}"))
        .nth(1)
        .unwrap()
        .split("</tr>")
        .next()
        .unwrap();
    assert!(attribute(row, "data-views").unwrap().contains("warnings"));
    assert!(row.contains("Analysis incomplete"));
    assert!(html.contains("Prior analysis incomplete"));
    assert_eq!(html.matches("lookup</a> incomplete").count(), 1);
    assert!(
        html.find("lookup</a> incomplete").unwrap() < html.find("Approved daily upload").unwrap()
    );
}

#[tokio::test]
async fn recognition_marks_pending_and_insufficient_history_as_missing() {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    for warning in ["History incomplete", "Insufficient evidence"] {
        if warning == "Insufficient evidence" {
            sqlx::query("UPDATE analysis.roots SET origin=jsonb_set(origin, '{details,hunt_metadata,uuid}', to_jsonb('unknown-rule'::text)) WHERE id=$1")
                .bind(id).execute(stack.test_db.db().pool()).await.unwrap();
            index_uploads(&stack).await;
        }
        let queue = get(&stack, &session, "/alerts/list?workspace=recognition").await;
        let preview = get(&stack, &session, &path).await;
        assert!(attribute(&queue, "data-views").unwrap().contains("missing"));
        for html in [&queue, &preview] {
            assert!(html.contains(warning), "{warning}");
            assert!(!html.contains("No prior activity"));
        }
        assert_eq!(
            attribute(&preview, "data-history").as_deref(),
            Some("incomplete")
        );
    }
}

async fn recognition_alert() -> (Stack, String, uuid::Uuid) {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let id = upload(&stack, 1, "store.example.org", 13).await;
    (stack, session, id)
}

async fn recognition_analyst(stack: &Stack) -> (Actor, String) {
    let alice = user(stack, "alice").await;
    grant_alert_read(stack, &alice).await;
    grant_to(stack, &alice, "alert", "write").await;
    join_group(stack, &alice, "Testers").await;
    (alice, session_of(stack, "alice").await)
}

async fn pin_request(stack: &Stack, session: &str, id: uuid::Uuid) -> Vec<(&'static str, String)> {
    let path = format!("/alerts/{id}/preview?workspace=recognition");
    let preview = get(stack, session, &path).await;
    let mut form = recognition_confirmation(id, attribute(&preview, "data-evidence").unwrap());
    form.push(("pin", "7".to_owned()));
    form
}

#[tokio::test]
async fn recognition_requires_a_comment_only_to_pin_a_decision() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let mut form = pin_request(&stack, &session, id).await;
    form.iter_mut().find(|(k, _)| *k == "comment").unwrap().1 = " \r\n ".to_owned();
    let response = stack.post_review(&session, &form, PIN_ROUTE).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_no_decision(&stack, id).await;
    form.pop();
    assert_eq!(
        stack.disposition_post(&session, &form).await.status(),
        StatusCode::OK
    );
    let result: (String, i64) = sqlx::query_as("SELECT disposition, (SELECT count(*) FROM analysis.alert_comments WHERE root_id=$1) FROM analysis.roots WHERE id=$1")
        .bind(id).fetch_one(stack.test_db.db().pool()).await.unwrap();
    assert_eq!(result, ("FALSE_POSITIVE".into(), 0));
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.activity_pins"
        )
        .await,
        0
    );
}

const PIN_ROUTE: &str = "/alerts/disposition/recognition/pin";

#[tokio::test]
async fn recognition_pins_the_committed_comment_for_an_exact_repeat() {
    let (stack, alice, session) = signed_in(recognition()).await;
    let (group, _) = join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let source = upload(&stack, 1, "store.example.org", 13).await;
    let repeat = upload(&stack, 2, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, source).await;
    let response = stack.post_review(&session, &form, PIN_ROUTE).await;
    assert_eq!(response.status(), StatusCode::OK);
    let db = stack.test_db.db();
    let saved: (String, String, bool) = sqlx::query_as(
        "SELECT r.disposition, c.comment, a.details->'pin'->>'comment_id'=c.id::text
         FROM analysis.roots r JOIN analysis.alert_comments c ON r.id=c.root_id
         JOIN service.audit a ON a.target_id=r.id::text AND action='disposition' WHERE r.id=$1",
    )
    .bind(source)
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        saved,
        ("FALSE_POSITIVE".into(), "Wait for checks".into(), true)
    );
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    let Actor::User { id, .. } = bob else {
        unreachable!()
    };
    stack
        .service
        .add_group_member(&alice, group, id)
        .await
        .unwrap();
    let other = session_of(&stack, "bob").await;
    let path = format!("/alerts/{repeat}/preview?workspace=recognition");
    let html = get(&stack, &other, &path).await;
    contains_all(
        &html,
        &["Pinned explanation", "alice", "Wait for checks", "Expires"],
    );
    assert!(!html.contains("Revoke pin"));
    assert!(
        stack
            .service
            .revoke(
                &bootstrap(),
                &Holder::User(id),
                &PermissionPattern::new("alert", "read").unwrap(),
                Effect::Allow
            )
            .await
            .unwrap()
    );
    let refused = stack
        .get(&path)
        .header("cookie", cookie(&other))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!refused.text().await.unwrap().contains("Wait for checks"));
    assert_no_decision(&stack, repeat).await;
}

async fn pinned_upload() -> (Stack, Actor, String, uuid::Uuid, uuid::Uuid, i64) {
    let (stack, alice, session) = signed_in(recognition()).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    let source = upload(&stack, 1, "store.example.org", 13).await;
    let repeat = upload(&stack, 20, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, source).await;
    let response = stack.post_review(&session, &form, PIN_ROUTE).await;
    assert_eq!(response.status(), StatusCode::OK);
    let comment = sqlx::query_scalar("SELECT comment_id FROM analysis.activity_pins")
        .fetch_one(stack.test_db.db().pool())
        .await
        .unwrap();
    (stack, alice, session, source, repeat, comment)
}

async fn revoke_alert_grant(stack: &Stack, actor: &Actor, grant: &str) {
    let Actor::User { id, .. } = actor else {
        unreachable!()
    };
    assert!(
        stack
            .service
            .revoke(
                &bootstrap(),
                &Holder::User(*id),
                &PermissionPattern::new("alert", grant).unwrap(),
                Effect::Allow
            )
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn recognition_hides_revoke_when_the_author_loses_write_access() {
    let (stack, alice, session, _, repeat, _) = pinned_upload().await;
    let path = format!("/alerts/{repeat}/preview?workspace=recognition");
    assert!(get(&stack, &session, &path).await.contains("Revoke pin"));
    revoke_alert_grant(&stack, &alice, "write").await;
    let html = get(&stack, &session, &path).await;
    assert!(html.contains("Pinned explanation"));
    assert!(!html.contains("Revoke pin"));
}

#[tokio::test]
async fn recognition_rechecks_both_grants_before_revoking_a_pin() {
    for grant in ["read", "write"] {
        let (stack, alice, session, _, repeat, comment) = pinned_upload().await;
        let path = format!("/alerts/{repeat}/preview?workspace=recognition");
        let revoke = format!("/alerts/pins/{comment}/revoke");
        assert!(get(&stack, &session, &path).await.contains(&revoke));
        revoke_alert_grant(&stack, &alice, grant).await;
        let body: [(&str, String); 0] = [];
        let response = stack.post_review(&session, &body, &revoke).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{grant}");
        let saved: i64 = sqlx::query_scalar("SELECT comment_id FROM analysis.activity_pins")
            .fetch_one(stack.test_db.db().pool())
            .await
            .unwrap();
        assert_eq!(saved, comment);
        assert_eq!(
            sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM service.audit WHERE action='revoke_activity_pin'"
            )
            .await,
            0
        );
    }
}

#[tokio::test]
async fn recognition_only_the_author_can_revoke_a_pin_and_history_survives() {
    let (stack, _, session, _, repeat, comment) = pinned_upload().await;
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    grant_to(&stack, &bob, "alert", "write").await;
    let other = session_of(&stack, "bob").await;
    let path = format!("/alerts/{repeat}/preview?workspace=recognition");
    let revoke = format!("/alerts/pins/{comment}/revoke");
    let body: [(&str, String); 0] = [];
    let log = ace_testkit::LogCapture::this_thread();
    assert_eq!(
        stack.post_review(&other, &body, &revoke).await.status(),
        StatusCode::FORBIDDEN
    );
    let logs = log.text();
    let refusal = logs
        .lines()
        .find(|line| line.contains("WARN") && line.contains("revoke_activity_pin"))
        .expect("missing pin revocation warning");
    contains_all(
        refusal,
        &[
            &format!("actor={bob}"),
            &format!("comment_id={comment}"),
            "action=",
        ],
    );
    assert!(!refusal.contains("Wait for checks") && !refusal.contains("alice"));
    let html = get(&stack, &session, &path).await;
    contains_all(&html, &["Revoke pin", &revoke]);
    let pending = recognition_confirmation(repeat, attribute(&html, "data-evidence").unwrap());
    assert_eq!(
        stack.post_review(&session, &body, &revoke).await.status(),
        StatusCode::NO_CONTENT
    );
    let html = get(&stack, &session, &path).await;
    assert!(!html.contains("Pinned explanation"));
    contains_all(&html, &["Decision comment", "Wait for checks"]);
    assert_eq!(
        stack.disposition_post(&session, &pending).await.status(),
        StatusCode::CONFLICT
    );
    assert_no_decision(&stack, repeat).await;
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.audit WHERE action='revoke_activity_pin'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn recognition_rolls_back_if_activity_changes_after_the_comment_insert() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, id).await;
    sqlx::raw_sql(
        "CREATE FUNCTION change_version() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             UPDATE analysis.activity SET version = version + 1 WHERE root_id = NEW.root_id;
             RETURN NEW;
         END $$;
         CREATE TRIGGER change_version AFTER INSERT ON analysis.alert_comments
             FOR EACH ROW EXECUTE FUNCTION change_version()",
    )
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let response = stack.post_review(&session, &form, PIN_ROUTE).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(response.text().await.unwrap().contains("Activity changed"));
    assert_no_decision(&stack, id).await;
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.activity_pins"
        )
        .await,
        0
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.audit WHERE action='disposition'"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn recognition_a_failed_audit_rolls_back_the_pin_and_the_decision() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, id).await;
    sqlx::query("ALTER TABLE service.audit ADD CONSTRAINT refuse_pin CHECK (NOT details ? 'pin')")
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let response = stack.post_review(&session, &form, PIN_ROUTE).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_decision(&stack, id).await;
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.activity_pins"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn recognition_shows_the_latest_eligible_pin_until_revocation() {
    let (stack, alice, session, _, repeat, older) = pinned_upload().await;
    let source = upload(&stack, 2, "store.example.org", 13).await;
    index_uploads(&stack).await;
    let mut form = pin_request(&stack, &session, source).await;
    form.iter_mut()
        .find(|(name, _)| *name == "comment")
        .unwrap()
        .1 = "Approved backup".into();
    assert_eq!(
        stack.post_review(&session, &form, PIN_ROUTE).await.status(),
        StatusCode::OK
    );
    let newer: i64 = sqlx::query_scalar(
        "SELECT comment_id FROM analysis.activity_pins WHERE revision >
            (SELECT revision FROM analysis.activity_pins WHERE comment_id = $1)",
    )
    .bind(older)
    .fetch_one(stack.test_db.db().pool())
    .await
    .unwrap();
    let read = || stack.service.activity_comparison(&alice, repeat);
    assert_eq!(read().await.unwrap().pin.unwrap().comment_id, newer);
    stack
        .service
        .revoke_activity_pin(&alice, newer)
        .await
        .unwrap();
    assert_eq!(read().await.unwrap().pin.unwrap().comment_id, older);
}

#[tokio::test]
async fn recognition_pin_ends_at_expiry_even_outside_the_example_list() {
    let (stack, alice, _, source, repeat, _) = pinned_upload().await;
    for day in 2..=12 {
        let id = upload(&stack, day, "store.example.org", 13).await;
        stack
            .service
            .disposition(&alice, id, "FALSE_POSITIVE", None, None)
            .await
            .unwrap();
    }
    index_uploads(&stack).await;
    let db = review_clock(&stack).await;
    let reader = Service::new(
        db.clone(),
        Orchestrator::new(Catalog::new(vec![]), Modes::ace3()),
    );
    let expiry: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT expires_at FROM analysis.activity_pins WHERE expires_at = revision + interval '168 hours'"
    ).fetch_one(db.pool()).await.unwrap();
    for (instant, visible) in [
        (expiry - chrono::TimeDelta::microseconds(1), true),
        (expiry, false),
    ] {
        sqlx::query("SELECT set_config('test.read_at', $1, false)")
            .bind(instant.to_rfc3339())
            .execute(db.pool())
            .await
            .unwrap();
        let page = reader.activity_comparison(&alice, repeat).await.unwrap();
        assert_eq!(page.exact.total, 12);
        assert!(page.exact.examples.iter().all(|p| p.id != source));
        assert_eq!(page.pin.map(|p| p.source), visible.then_some(source));
    }
}

#[tokio::test]
async fn recognition_pin_hides_on_evidence_changes_or_a_mixed_history() {
    let (stack, alice, session, source, repeat, _) = pinned_upload().await;
    let db = stack.test_db.db();
    let path = format!("/alerts/{repeat}/preview?workspace=recognition");
    let visible = async || {
        get(&stack, &session, &path)
            .await
            .contains("Pinned explanation")
    };
    assert!(visible().await);
    for (changed, restore, id) in [
        (
            "UPDATE analysis.activity SET version=2 WHERE root_id=$1",
            "UPDATE analysis.activity SET version=1 WHERE root_id=$1",
            repeat,
        ),
        (
            "UPDATE analysis.activity SET pending=true WHERE root_id=$1",
            "UPDATE analysis.activity SET pending=false WHERE root_id=$1",
            repeat,
        ),
        (
            "UPDATE analysis.roots SET pass=pass+1 WHERE id=$1",
            "UPDATE analysis.roots SET pass=pass-1 WHERE id=$1",
            source,
        ),
        (
            "UPDATE analysis.roots SET pass=pass+1 WHERE id=$1",
            "UPDATE analysis.roots SET pass=pass-1 WHERE id=$1",
            repeat,
        ),
    ] {
        sqlx::query(changed)
            .bind(id)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(!visible().await, "{changed}");
        sqlx::query(restore)
            .bind(id)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(visible().await, "{restore}");
    }
    let prior = upload(&stack, 2, "other.example.org", 13).await;
    index_uploads(&stack).await;
    let other = get(
        &stack,
        &session,
        &format!("/alerts/{prior}/preview?workspace=recognition"),
    )
    .await;
    assert!(!other.contains("Pinned explanation"));
    stack
        .service
        .disposition(&alice, prior, "DELIVERY", None, None)
        .await
        .unwrap();
    let mixed = get(&stack, &session, &path).await;
    contains_all(&mixed, &["Mixed prior decisions", "Decision comment"]);
    assert!(!mixed.contains("Pinned explanation") && !mixed.contains("data-pin-choices"));
    let form = pin_request(&stack, &session, repeat).await;
    assert_eq!(
        stack.post_review(&session, &form, PIN_ROUTE).await.status(),
        StatusCode::CONFLICT
    );
    assert_no_decision(&stack, repeat).await;
    stack
        .service
        .disposition(&alice, prior, "FALSE_POSITIVE", None, None)
        .await
        .unwrap();
    assert!(visible().await);
    conflicting_check(&stack, repeat).await;
    assert!(!visible().await);
    let queue = get(&stack, &session, "/alerts/list?workspace=recognition").await;
    for id in [source, repeat, prior] {
        assert!(queue.contains(&format!("id=\"alert-row-{id}\"")));
    }
}

#[tokio::test]
async fn recognition_pin_hides_when_only_the_source_changes() {
    use ace_service::activity::Attribute;
    let (stack, alice, _, source, repeat, _) = pinned_upload().await;
    let read = || stack.service.activity_comparison(&alice, repeat);
    assert_eq!(read().await.unwrap().pin.unwrap().source, source);
    sqlx::query("UPDATE analysis.roots SET origin = jsonb_set(origin, '{details,events,0,destination}',to_jsonb('different.example.org'::text)) WHERE id=$1")
        .bind(source).execute(stack.test_db.db().pool()).await.unwrap();
    index_uploads(&stack).await;
    let page = read().await.unwrap();
    assert_eq!(
        page.attributes["destination"],
        Attribute::Text("store.example.org".into())
    );
    let prior = page
        .different
        .examples
        .iter()
        .find(|p| p.id == source)
        .unwrap();
    assert_eq!(
        prior.attributes["destination"],
        Attribute::Text("different.example.org".into())
    );
    assert_eq!(page.pin, None);
}

#[tokio::test]
async fn recognition_pin_requires_the_original_decision_and_comment_revision() {
    for change in [
        "edit",
        "delete",
        "replace",
        "source detection",
        "both destinations",
    ] {
        let (stack, alice, session, source, repeat, comment) = pinned_upload().await;
        let path = format!("/alerts/{repeat}/preview?workspace=recognition");
        let before = get(&stack, &session, &path).await;
        assert!(before.contains("Pinned explanation"));
        match change {
            "edit" => {
                stack
                    .service
                    .edit_alert_comment(&alice, source, comment, "Revised reason")
                    .await
                    .unwrap();
            }
            "delete" => stack
                .service
                .delete_alert_comment(&alice, source, comment)
                .await
                .unwrap(),
            "replace" => {
                for disposition in ["DELIVERY", "FALSE_POSITIVE"] {
                    stack
                        .service
                        .disposition(&alice, source, disposition, None, None)
                        .await
                        .unwrap();
                    assert!(
                        !get(&stack, &session, &path)
                            .await
                            .contains("Pinned explanation")
                    );
                }
            }
            "source detection" => conflicting_check(&stack, source).await,
            _ => {
                sqlx::query("UPDATE analysis.roots SET origin = jsonb_set(origin, '{details,events,0,destination}',to_jsonb('different.example.org'::text)) WHERE id=$1 OR id=$2")
                    .bind(source).bind(repeat).execute(stack.test_db.db().pool()).await.unwrap();
                index_uploads(&stack).await;
            }
        }
        let after = get(&stack, &session, &path).await;
        assert!(!after.contains("Pinned explanation"), "{change}");
        if change == "edit" {
            contains_all(&after, &["Decision comment (edited)", "Revised reason"]);
        }
        if matches!(change, "edit" | "delete") {
            assert!(!after.contains("Wait for checks"));
        }
    }
}

#[tokio::test]
async fn recognition_refuses_to_pin_invalid_requests_even_with_fresh_evidence() {
    let (stack, session, id) = recognition_alert().await;
    index_uploads(&stack).await;
    let form = pin_request(&stack, &session, id).await;
    for (days, decision) in [("0", "FALSE_POSITIVE"), ("7", "DELIVERY")] {
        let mut request = form.clone();
        for (key, value) in &mut request {
            match *key {
                "disposition" | "confirm" => *value = decision.to_owned(),
                "pin" => *value = days.to_owned(),
                _ => (),
            }
        }
        let response = stack.post_review(&session, &request, PIN_ROUTE).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_decision(&stack, id).await;
    }
    let db = stack.test_db.db();
    sqlx::query("WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
            VALUES ($1,'fqdn','store.example.org') RETURNING id)
            INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details,error)
            SELECT $1,id,'lookup','lookup_analysis',1,'{}','Domain lookup failed' FROM o")
        .bind(id).execute(db.pool()).await.unwrap();
    let failed = pin_request(&stack, &session, id).await;
    assert_eq!(
        stack
            .post_review(&session, &failed, PIN_ROUTE)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_no_decision(&stack, id).await;
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.activity_pins"
        )
        .await,
        0
    );
}
