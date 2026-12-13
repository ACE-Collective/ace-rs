use ace_gui::list::AlertList;
use ace_gui::workspace::{Investigation, Preview, Queue, Workspace};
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

async fn check_classic_queue(workspace: &'static Workspace) {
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
        Some("/alerts/list")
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
        assert_eq!(selected.id, CLASSIC.id);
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
    assert_eq!(selected.id, "trial");
    assert_eq!(selected.queue().0.id, "trial");
    let (renderer, preview) = selected.preview();
    assert_eq!(renderer.id, "classic");
    let alert = fixture_summary(uuid::Uuid::from_u128(1), "<trial>", None);
    let html = preview(&Preview { alert: &alert }).expect("preview");
    assert!(html.contains("&#60;trial&#62;"));
    assert_eq!(selected.investigation().0.id, "classic");
    assert_eq!(
        Workspace::select("classic", &[], REGISTERED).name,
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
<section data-init="@get('/alerts/{{ page.id }}/live?v={{ page.version }}')">{% include "tests/trial_tree.html" %}</section>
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
    check_classic_queue(&CUSTOM).await;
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
            &format!("/live?v={version}"),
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
        assert!(!entry.id.is_empty());
        assert!(
            entry
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        );
        assert!(ids.insert(entry.id), "duplicate workspace {}", entry.id);
    }
}

async fn signed_in(workspace: &'static Workspace) -> (Stack, Actor, String) {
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
            page: |_| Err(askama::Error::custom("failed queue page")),
            refresh: |_| Err(askama::Error::custom("failed queue refresh")),
        }),
        investigation: Some(Investigation {
            page: |_| Err(askama::Error::custom("failed alert page")),
            ..Investigation::CLASSIC
        }),
        ..TRIAL
    };
    let (stack, _, session) = signed_in(&BROKEN).await;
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
    let (stack, _, session) = signed_in(&BROKEN).await;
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
    let (stack, alice, session) = signed_in(&BROKEN).await;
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
    let (stack, _, session) = signed_in(&BROKEN).await;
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
