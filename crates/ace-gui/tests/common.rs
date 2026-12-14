//! Shared harness, fixtures, and helpers for the `ace-gui` integration tests.

pub(crate) use ace_core::eligibility::Catalog;
pub(crate) use ace_core::modes::Modes;
pub(crate) use ace_core::orchestrator::Orchestrator;
pub(crate) use ace_core::testing::TestDb;
pub(crate) use ace_gui::admin::{
    AdminKeyPage, ConfirmGrantPage, GroupPage, HubPage, Named, SecretPage, UserPage, UsersPage,
    gives, group_view, scope_choices, user_view, users_view,
};
pub(crate) use ace_gui::alert::OwnershipForms;
pub(crate) use ace_gui::alert::{
    AlertPage, AlertTreeFragment, GraphPage, OwnerNoticeFragment, PageOptions, TreeMode, tree_view,
    tree_view_in,
};
pub(crate) use ace_gui::events::{AddPage, AddedPage, add_view, added_view};
pub(crate) use ace_gui::events::{
    ClosePage, EventListPageHtml, EventListQuery, EventMay, EventPageHtml, close_view,
    event_list_view, event_view,
};
pub(crate) use ace_gui::events::{EditForm, EventEditPage, TaggedPage, TaggedView, edit_view};
pub(crate) use ace_gui::help::{GUIDE_SETS, GuideSet, RenderedGuide, render_markdown};
pub(crate) use ace_gui::list::{AlertListFragment, alert_list};
pub(crate) use ace_gui::list::{BulkPage, LeftAlone, OwnedPage, OwnerOption};
pub(crate) use ace_gui::list::{ListPage, ListQuery, list_view};
pub(crate) use ace_gui::preferences::{
    KeyDraft, KeyPage, NewKeyPage, PreferencesPage, preferences_view,
};
pub(crate) use ace_gui::saved_filters::{EditPage, FilterDraft, ManagePage, manage_view, moved};
pub(crate) use ace_gui::svs::{
    BatchesPage, HostPage, HostsPage, RunPage, RunPageData, RunsPage, Tabs, batches_view,
    host_view, hosts_view, run_href, run_view, runs_view,
};
pub(crate) use ace_gui::svs_coverage::{
    CoveragePage, SignaturePage, TechniquePage, TestPage, TestsPage, WorklistPage, bulk_notice,
    coverage_view, signature_href, signature_view, technique_href, technique_view, test_href,
    test_view, tests_view, worklist_view,
};
pub(crate) use ace_gui::svs_samples::{
    ConfirmDeletePage, DeleteView, DeletedPage, SamplePage, SamplesPage, sample_href, sample_row,
    sample_view, samples_view,
};
pub(crate) use ace_gui::svs_validations::{
    ValidationPage, ValidationsPage, validation_href, validation_view, validations_view,
};
pub(crate) use ace_gui::templates::{ChangePasswordPage, ErrorPage, Layout, LoginPage};
pub(crate) use ace_gui::verdicts::VerdictsView;
pub(crate) use ace_gui::{Gui, LiveLimits, ObservableActions, Views, asset_named};
pub(crate) use ace_service::EventEditChoices;
pub(crate) use ace_service::TuningState;
pub(crate) use ace_service::commonalities::{
    Commonalities, CommonalityGroup, CommonalityObservable, Ranking,
};
pub(crate) use ace_service::filters::FilterScreen;
pub(crate) use ace_service::{
    Actor, Addition, Alert, AlertDetection, AlertFile, AlertObservable, AlertSummary, AlertTree,
    AnalysisState, CommentAuthor, Component, Effect, Holder, ModuleResult, ObservableComment,
    Password, PermissionPattern, Profile, RecordedActor, Service, ServiceError, Theme, Transport,
    Username,
};
pub(crate) use ace_service::{AddedToEvent, Event as GuiEvent};
pub(crate) use ace_service::{AlertOwner, OwnerChoice, SkippedAlert};
pub(crate) use ace_service::{AlertPage as ListedPage, FilterEntry, ManageColumnsPreference};
pub(crate) use ace_service::{ApiKey, ApiKeyId, CATALOG, Grant, User};
pub(crate) use ace_service::{
    CaptureState, MissingCount, MissingReason, Sample, SampleCapture, SampleDetail,
    SampleDetection, SampleLabel, SampleQuery, SampleVotes, VoteStrength,
};
pub(crate) use ace_service::{DetectionPoint, Verdict, VerdictSource};
pub(crate) use ace_service::{
    EventAlert, EventChoices, EventListPage, EventMalware, EventOwner, EventOwnerChoice,
    EventOwnerFilter, EventSort, EventValue,
};
pub(crate) use ace_service::{Group, GroupId, UserDetail};
pub(crate) use ace_service::{
    HistoryRun, Ignore, Run, RunBatch, RunComment, RunEvent, RunHistory, RunQuery, RunResult,
    RunRow, RunSummary, RunTarget, SignatureHistory, SuppressionShare, TestHost,
};
pub(crate) use ace_service::{NewSavedFilter, SavedFilter, UserId};
pub(crate) use ace_service::{
    Validation, ValidationDetail, ValidationQuery, ValidationResult, ValidationState,
};
pub(crate) use askama::Template;
pub(crate) use reqwest::StatusCode;
pub(crate) use reqwest::header::{HeaderMap, LOCATION, SET_COOKIE};
pub(crate) use sha2::{Digest, Sha256};
pub(crate) use std::collections::BTreeSet;
pub(crate) use std::net::SocketAddr;
pub(crate) use std::sync::{Arc, Mutex};

pub(crate) const PASSWORD: &str = "correct horse battery staple";

pub(crate) struct Stack {
    pub(crate) test_db: TestDb,
    pub(crate) service: Service,
    pub(crate) gui: Gui,
    pub(crate) url: String,
    pub(crate) http: reqwest::Client,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) async fn stack() -> Stack {
    stack_with(LiveLimits::default()).await
}

pub(crate) async fn stack_with(limits: LiveLimits) -> Stack {
    stack_from(|service| Gui::with_limits(service, Transport::Plain, limits)).await
}

pub(crate) async fn stack_from(build: impl FnOnce(Service) -> Gui) -> Stack {
    stack_of(Catalog::new(vec![]), build).await
}

/// A stack whose modules are `catalog`'s.
pub(crate) async fn stack_of(catalog: Catalog, build: impl FnOnce(Service) -> Gui) -> Stack {
    stack_of_db(catalog, |service, _| build(service)).await
}

/// `stack_of`, building the GUI with the stack's database too.
pub(crate) async fn stack_of_db(
    catalog: Catalog,
    build: impl FnOnce(Service, &ace_core::Db) -> Gui,
) -> Stack {
    let test_db = TestDb::new().await;
    let orchestrator = Orchestrator::new(catalog, Modes::ace3());
    // ace3's dispositions with two of the site's own, one of which only ACE sets
    let overlay = ace_sdk::Overlay::from_yaml(
        "dispositions:\n  SITE_CHECKED: {rank: 45, css: site-checked_1, show_save_to_event: true}\n  \
         SITE_SWEEP: {rank: 5, css: dark, analyst_selectable: false}\n  DAMAGE: {css: warning}\n",
    )
    .expect("the overlay parses");
    let service = Service::new(test_db.db().clone(), orchestrator)
        .with_actions(test_actions())
        .with_dispositions(ace_service::Dispositions::configured(&overlay).expect("good sections"));
    let gui = build(service.clone(), test_db.db());
    let (url, task) = serve_gui(&gui).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    }
}

pub(crate) async fn serve_gui(gui: &Gui) -> (String, tokio::task::JoinHandle<()>) {
    let router = gui.router().route(
        "/__workspace_fixture",
        axum::routing::get(async || "ace-gui TestDb"),
    );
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
    (url, task)
}

pub(crate) fn bootstrap() -> Actor {
    Actor::Internal {
        id: Component::new("bootstrap").expect("a valid name"),
    }
}

pub(crate) async fn user(stack: &Stack, name: &str) -> Actor {
    let id = stack
        .service
        .create_user(
            &bootstrap(),
            &Username::new(name).expect("a name"),
            Password::new(PASSWORD),
            &Profile::default(),
        )
        .await
        .expect("makes a user");
    Actor::User {
        id,
        name: name.to_owned(),
    }
}

impl Stack {
    pub(crate) fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.get(format!("{}{path}", self.url))
    }

    /// A form post from this site's own page, as a browser sends it.
    pub(crate) fn post(&self, path: &str, form: &[(&str, &str)]) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.url))
            .header("origin", &self.url)
            .form(form)
    }

    pub(crate) async fn log_in(&self, name: &str, password: &str) -> reqwest::Response {
        self.post("/login", &[("username", name), ("password", password)])
            .send()
            .await
            .expect("answered")
    }

    pub(crate) async fn audit_count(&self) -> i64 {
        sqlx_count(&self.test_db, "SELECT count(*) FROM service.audit").await
    }

    pub(crate) async fn session_count(&self) -> i64 {
        sqlx_count(&self.test_db, "SELECT count(*) FROM service.sessions").await
    }
}

pub(crate) async fn sqlx_count(test_db: &TestDb, query: &'static str) -> i64 {
    sqlx::query_scalar(query)
        .fetch_one(test_db.db().pool())
        .await
        .expect("counts")
}

/// The session token a response's `Set-Cookie` sets, or None for one that clears it or sets none.
pub(crate) fn session_set(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(SET_COOKIE)?.to_str().expect("text");
    let value = cookie.strip_prefix("ace_rs_session=")?.split(';').next()?;
    (!value.is_empty()).then(|| value.to_owned())
}

pub(crate) fn cookie(token: &str) -> String {
    format!("ace_rs_session={token}")
}

pub(crate) fn location(response: &reqwest::Response) -> &str {
    response.headers()[LOCATION].to_str().expect("text")
}

pub(crate) const HOSTILE: &str =
    r#""><script>alert('x')</script><img src=x onerror=alert(1)>&amp;"#;

pub(crate) fn next_query(next: &str) -> String {
    reqwest::Url::parse_with_params("http://x/", [("next", next)])
        .expect("a URL")
        .query()
        .expect("a query")
        .to_owned()
}

/// Whether HTML has no inline style and no event handler: no `style` attribute or element, and no
/// ` on<name>=` attribute.
pub(crate) fn inline_free(html: &str) -> bool {
    let handler = html.match_indices(" on").any(|(at, _)| {
        let rest = &html[at + 3..];
        let name = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_lowercase())
                .len();
        name > 0 && rest[name..].starts_with('=')
    });
    !handler && !html.contains("style=") && !html.contains("<style")
}

pub(crate) fn summary(id: uuid::Uuid, title: &str) -> AlertSummary {
    let at = chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time");
    AlertSummary {
        id,
        title: title.to_owned(),
        analysis_mode: "correlation".to_owned(),
        event_time: Some(at),
        event_time_source: "event".to_owned(),
        created_at: at,
        alerted_at: at,
        disposition: None,
        dispositioned_at: None,
        dispositioned_by: None,
        submitted_by: Some(RecordedActor {
            kind: "api_key".to_owned(),
            id: "k".to_owned(),
            name: Some("<the submitter>".to_owned()),
        }),
        analysis: AnalysisState::Running,
        queue: "<q>ueue & \"co\"".to_owned(),
        tags: Vec::new(),
        svs: None,
        owner: None,
        owned_at: None,
        comments: None,
    }
}

pub(crate) fn observable(id: i64, kind: &str, value: &str) -> AlertObservable {
    AlertObservable {
        id,
        kind: kind.to_owned(),
        value: value.to_owned(),
        time: None,
        tags: Vec::new(),
        directives: Vec::new(),
        exclude_modules: Vec::new(),
        redirection: None,
        display_type: None,
        display_value: None,
        ignored: false,
        files: Vec::new(),
        file_type: None,
        relationships: Vec::new(),
        results: Vec::new(),
        failed: Some(Vec::new()),
        added_by: None,
        added_at: None,
        detections: Vec::new(),
    }
}

pub(crate) fn module_result(id: i64, module: &str, summary: Option<&str>) -> ModuleResult {
    ModuleResult {
        id,
        module: module.to_owned(),
        analysis_type: format!("{module}_analysis"),
        schema_version: 1,
        summary: summary.map(str::to_owned),
        error: None,
        tags: Vec::new(),
        details: serde_json::json!({}),
        created_at: chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time"),
        cached_at: None,
        pivot_links: Vec::new(),
    }
}

/// A tree with a loop and a repeat in it, and hostile text everywhere a module can put text.
pub(crate) fn fixture_tree() -> (AlertTree, Vec<ObservableComment>) {
    let id = uuid::Uuid::from_u128(0x5800);
    let mut email = observable(
        1,
        "file",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    email.files.push(AlertFile {
        path: "email.rfc822".to_owned(),
        yara_meta: Vec::new(),
        role: None,
    });
    let mut parsed = module_result(10, "email_analyzer", Some("Email <b>Analysis</b>"));
    parsed.tags = vec!["x\"onmouseover=\"y".to_owned()];
    email.results.push(parsed);
    let mut sender = observable(2, "email_from", "a@example.com");
    sender.tags = vec!["<script>alert(1)</script>".to_owned()];
    sender.detections.push(AlertDetection {
        description: "a known <bad> sender".to_owned(),
        details: None,
        module: Some("email_analyzer".to_owned()),
    });
    let mut ip = observable(3, "ip", "192.0.2.10");
    ip.display_type = Some("Source IP".to_owned());
    ip.results.push(module_result(11, "rdap_analyzer", None));
    let fqdn = observable(4, "fqdn", "evil.example.com'><img src=x>");
    let tree = AlertTree {
        alert: Alert {
            summary: summary(id, "<i>Phish</i>"),
            observables: 4,
            files: 1,
            detections: 1,
            pivot_links: Vec::new(),
        },
        observables: vec![email, sender, ip, fqdn],
        top: vec![1],
        additions: [
            (10, 2),
            (10, 3),
            // the email's own result names it again, so the walk meets it twice
            (10, 1),
            (11, 4),
            (11, 2),
        ]
        .into_iter()
        .map(|(result, observable)| Addition { result, observable })
        .collect(),
        root_detections: Vec::new(),
        truncated: false,
        origin: serde_json::Value::Null,
    };
    let comments = vec![ObservableComment {
        id: 1,
        kind: "ip".to_owned(),
        value: "192.0.2.10".to_owned(),
        author: CommentAuthor {
            id: ace_service::UserId(uuid::Uuid::from_u128(1)),
            username: "alice".to_owned(),
            display_name: Some("Alice <A>".to_owned()),
        },
        created_by: RecordedActor {
            kind: "user".to_owned(),
            id: "1".to_owned(),
            name: Some("alice".to_owned()),
        },
        comment: "seen </li><li>before".to_owned(),
        created_at: chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time"),
        edited_at: None,
    }];
    (tree, comments)
}

pub(crate) fn grant_alert_read(
    stack: &Stack,
    actor: &Actor,
) -> impl std::future::Future<Output = ()> {
    let Actor::User { id, .. } = actor else {
        panic!("a user");
    };
    let (service, holder) = (stack.service.clone(), Holder::User(*id));
    async move {
        service
            .grant(
                &bootstrap(),
                &holder,
                &PermissionPattern::new("alert", "read").expect("a pattern"),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
}

/// What a module's result adds, landed as the orchestrator lands it.
pub(crate) async fn land(
    stack: &Stack,
    root: uuid::Uuid,
    on: ace_core::tree::ObservableId,
    module: &str,
    result: &ace_results::ResultEnvelope<serde_json::Value>,
) {
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    let id = ace_core::tree::insert_result(&mut tx, root, on, module, result)
        .await
        .expect("stores the result");
    for observable in &result.observables {
        let added = ace_core::tree::upsert_observable(&mut tx, root, observable)
            .await
            .expect("adds")
            .id;
        ace_core::tree::add_result_addition(&mut tx, root, id, added, None)
            .await
            .expect("records the addition");
    }
    tx.commit().await.expect("commits");
}

pub(crate) fn stub_result(
    analysis_type: &str,
    summary: &str,
) -> ace_results::ResultEnvelope<serde_json::Value> {
    serde_json::from_value(serde_json::json!({
        "analysis_type": analysis_type,
        "schema_version": 1,
        "details": {},
        "summary": summary,
    }))
    .expect("a result")
}

/// An alert on `www.example.com` holding what the Splunk module wrote for ace3's reference search
/// (`crates/ace-mod-splunk/tests/reference.rs` keeps the fixture its result), and its fqdn's row.
pub(crate) async fn splunk_alert(stack: &Stack) -> (uuid::Uuid, ace_core::tree::ObservableId) {
    let root = ace_core::tree::NewRoot {
        description: "Proxy <correlation>".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    let fqdn = ace_core::tree::upsert_observable(
        &mut tx,
        root.id,
        &ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "www.example.com"),
    )
    .await
    .expect("adds")
    .id;
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("an alert");
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            ace_testkit::manifest_dir().join("tests/fixtures/splunk_proxy_domain_lookup.json"),
        )
        .expect("the fixture reads"),
    )
    .expect("JSON");
    let result = serde_json::from_value(fixture).expect("a result envelope");
    land(stack, root.id, fqdn, "proxy_domain_lookup", &result).await;
    (root.id, fqdn)
}

pub(crate) async fn session_of(stack: &Stack, name: &str) -> String {
    let response = stack.log_in(name, PASSWORD).await;
    session_set(response.headers()).expect("a session")
}

/// Reads a stream's body until `done` says what it has so far is enough, or `within` passes. Returns
/// the text, and whether the stream ended.
pub(crate) async fn read_stream(
    response: &mut reqwest::Response,
    within: std::time::Duration,
    done: impl Fn(&str) -> bool,
) -> (String, bool) {
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if done(&text) {
            return (text, false);
        }
        match tokio::time::timeout_at(deadline, response.chunk()).await {
            Err(_) => return (text, false),
            Ok(Ok(Some(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Ok(None)) => return (text, true),
            Ok(Err(error)) => panic!("the stream failed: {error}"),
        }
    }
}

/// The first whole event in a stream's text that holds `marker`. A read's text holds every event
/// since the last read, heartbeats' among them, and an earlier event can share words with the one a
/// test waits for, so a test checks the event its change caused and not the text around it.
pub(crate) fn event_with<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.split_inclusive("\n\n")
        .find(|event| event.ends_with("\n\n") && event.contains(marker))
}

/// Reads `response` until a whole event holding `marker` has come, and returns that event and all
/// the read's text.
pub(crate) async fn read_event(
    response: &mut reqwest::Response,
    within: std::time::Duration,
    marker: &str,
) -> (String, String) {
    let (text, _) = read_stream(response, within, |text| event_with(text, marker).is_some()).await;
    let event = event_with(&text, marker)
        .unwrap_or_else(|| panic!("no event with {marker:?}: {text}"))
        .to_owned();
    (event, text)
}

impl Stack {
    pub(crate) async fn open_stream(&self, path: &str, session: &str) -> reqwest::Response {
        self.get(path)
            .header("cookie", cookie(session))
            .header("datastar-request", "true")
            .send()
            .await
            .expect("answered")
    }

    pub(crate) async fn page_version(&self, root: uuid::Uuid, session: &str) -> String {
        let page = self
            .get(&format!("/alerts/{root}"))
            .header("cookie", cookie(session))
            .send()
            .await
            .expect("answered")
            .text()
            .await
            .expect("a page");
        page.split("/live?v=")
            .nth(1)
            .and_then(|rest| rest.split(['\'', '&']).next())
            .expect("the stream's URL")
            .to_owned()
    }

    /// The analysis panel's version in the alert page's stream URL (PLAN.md 7.19).
    pub(crate) async fn page_work(&self, root: uuid::Uuid, session: &str) -> String {
        let page = self
            .get(&format!("/alerts/{root}"))
            .header("cookie", cookie(session))
            .send()
            .await
            .expect("answered")
            .text()
            .await
            .expect("a page");
        page.split("&amp;w=")
            .nth(1)
            .and_then(|rest| rest.split('&').next())
            .expect("the panel's version")
            .to_owned()
    }

    /// Waits until nothing watches and no stream is open.
    pub(crate) async fn wait_until_closed(&self) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while self.service.watching() != 0 || self.gui.open_streams() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "still watching {:?} with {} streams open",
                self.service.watching(),
                self.gui.open_streams()
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

/// A result's details drawn by its type's view, which has to be its own and keep the page's policy.
pub(crate) fn drawn(
    views: &Views,
    result: &ace_results::ResultEnvelope<serde_json::Value>,
) -> String {
    let version = i32::try_from(result.schema_version()).expect("a version");
    let drawn = views.draw(result.analysis_type(), version, &result.details);
    assert_eq!(drawn.fallback, None, "{}", result.analysis_type());
    let html = drawn.html.as_str().to_owned();
    assert!(inline_free(&html), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert_eq!(html.matches("<pre").count(), html.matches("</pre>").count());
    assert_eq!(
        html.matches("<details").count(),
        html.matches("</details>").count()
    );
    assert_eq!(
        html.matches("<table").count(),
        html.matches("</table>").count()
    );
    html
}

pub(crate) fn contains_all(html: &str, parts: &[&str]) {
    for part in parts {
        assert!(html.contains(part), "{part}\nisn't in\n{html}");
    }
}

/// The `<script>` tags of a page, as written.
pub(crate) fn script_tags(page: &str) -> Vec<&str> {
    page.match_indices("<script")
        .map(|(at, _)| &page[at..at + page[at..].find('>').expect("the tag's end") + 1])
        .collect()
}

/// An alert for the list, made an alert at `alerted`, with an optional disposition.
pub(crate) async fn list_alert(
    stack: &Stack,
    title: &str,
    alerted: &str,
    disposition: Option<&str>,
) -> uuid::Uuid {
    let root = ace_core::tree::NewRoot {
        description: title.to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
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
    .execute(db.pool())
    .await
    .expect("an alert");
    root.id
}

pub(crate) fn fixture_summary(
    id: uuid::Uuid,
    title: &str,
    disposition: Option<&str>,
) -> AlertSummary {
    AlertSummary {
        disposition: disposition.map(str::to_owned),
        ..summary(id, title)
    }
}

pub(crate) fn fixture_user(name: &str) -> User {
    User {
        id: ace_service::UserId(uuid::Uuid::from_u128(1)),
        username: name.to_owned(),
        display_name: Some(name.to_owned()),
        email: Some(name.to_owned()),
        timezone: "America/New_York".to_owned(),
        queue: "<b>tier2</b>".to_owned(),
        enabled: true,
        created_at: chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time"),
        api_keys: 2,
    }
}

pub(crate) fn fixture_key(id: u128, name: &str, grants: &[(&str, &str, Effect)]) -> ApiKey {
    ApiKey {
        id: ApiKeyId(uuid::Uuid::from_u128(id)),
        name: name.to_owned(),
        owner: Some(ace_service::UserId(uuid::Uuid::from_u128(1))),
        grants: grants
            .iter()
            .enumerate()
            .map(|(at, (major, minor, effect))| Grant {
                id: at as i64,
                major: (*major).to_owned(),
                minor: (*minor).to_owned(),
                effect: *effect,
            })
            .collect(),
        // 2026-10-26 12:53:20 UTC, 08:53 in New York
        created_at: chrono::DateTime::from_timestamp(1_793_019_200, 0).expect("a time"),
        created_by: RecordedActor {
            kind: "user".to_owned(),
            id: "1".to_owned(),
            name: Some("alice".to_owned()),
        },
    }
}

pub(crate) async fn grant_to(stack: &Stack, actor: &Actor, major: &str, minor: &str) {
    let Actor::User { id, .. } = actor else {
        panic!("a user");
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new(major, minor).expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("grants");
}

pub(crate) async fn last_action(stack: &Stack) -> String {
    sqlx::query_scalar("SELECT action FROM service.audit ORDER BY id DESC LIMIT 1")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("a row")
}

pub(crate) fn fixture_filter(
    id: u128,
    name: &str,
    description: Option<&str>,
    order: Option<i32>,
) -> SavedFilter {
    let at = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .expect("a time")
        .with_timezone(&chrono::Utc);
    SavedFilter {
        id: uuid::Uuid::from_u128(id),
        screen: FilterScreen::Alerts,
        name: name.to_owned(),
        description: description.map(str::to_owned),
        filters: vec![FilterEntry::text("Disposition", false, &["OPEN"])],
        quick_filter_order: order,
        quick_filter_indicator: order == Some(0),
        owner: UserId(uuid::Uuid::from_u128(99)),
        owner_name: "alice".to_owned(),
        created_at: at,
        updated_at: at,
    }
}

pub(crate) const HOSTILE_ESCAPED: &str = "&#34;&#62;&#60;script&#62;alert(&#39;x&#39;)&#60;/script&#62;&#60;img \
                               src=x onerror=alert(1)&#62;&#38;amp;";

/// A drawn page: it holds the hostile text only escaped, and nothing inline.
pub(crate) fn drawn_safely(page: &impl Template) -> String {
    let html = page.render().expect("renders");
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img"), "{html}");
    assert!(inline_free(&html.replace(HOSTILE_ESCAPED, "")), "{html}");
    html
}

/// The password or token a page shows once.
pub(crate) fn shown_secret(page: &str) -> String {
    page.split(r#"id="secret" class="token" type="text" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("a secret: {page}"))
        .to_owned()
}

/// An event made by SQL on a day, with a status, as ace3's defaults make one.
pub(crate) async fn gui_event(stack: &Stack, name: &str, day: &str, status: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO events.events
             (creation_date, name, status_id, remediation_id, type_id, vector_id, risk_level_id,
              prevention_tool_id)
         VALUES ($2::date, $1, (SELECT id FROM events.statuses WHERE value = $3),
                 (SELECT min(id) FROM events.remediations), (SELECT min(id) FROM events.types),
                 (SELECT min(id) FROM events.vectors), (SELECT min(id) FROM events.risk_levels),
                 (SELECT min(id) FROM events.prevention_tools))
         RETURNING id",
    )
    .bind(name)
    .bind(day)
    .bind(status)
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("makes an event")
}

pub(crate) fn set(form: &mut Vec<(String, String)>, name: &str, value: &str) {
    form.retain(|(key, _)| key != name);
    form.push((name.to_owned(), value.to_owned()));
}

/// A module that reads 7.6's `observable_detection` list, so the binary has it. No mode names it.
pub(crate) struct DetectionReader;

pub(crate) async fn detection_stack() -> Stack {
    stack_of(
        Catalog::new(vec![ace_sdk::Manifest::lookup::<DetectionReader>()]),
        |service| Gui::with_limits(service, Transport::Plain, LiveLimits::default()),
    )
    .await
}

pub(crate) static TEST_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::FileCollection,
    "edr",
    "Test EDR",
    "Collects files in tests.",
    "file_location",
);

/// ace3's test remediator and a test collector.
pub(crate) fn test_actions() -> ace_core::actions::ActionCatalog {
    ace_core::actions::ActionCatalog::new(&[&ace_sdk::actions::TEST_REMEDIATOR, &TEST_COLLECTOR])
        .expect("a catalog")
}

/// An alert whose email ACE removed, so its Remediation cell has a badge for whoever reads it.
pub(crate) async fn remediated_alert(stack: &Stack, title: &str) -> uuid::Uuid {
    let alert = list_alert(stack, title, "2026-11-01T10:00:00Z", None).await;
    let db = stack.test_db.db();
    let value = format!("<{alert}@x>|alice@example.com");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::upsert_observable(
        &mut tx,
        alert,
        &ace_results::NewObservable::new(ace_results::ObservableKind::EmailDelivery, &value),
    )
    .await
    .expect("adds");
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', $1, 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .bind(&value)
    .execute(db.pool())
    .await
    .expect("a removal");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[alert])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    alert
}

/// A catalog test and a run of it in the GUI's database, with hostile text where a launcher and a
/// repository put theirs, ended, with a result of one candidate and one hit.
pub(crate) async fn gui_run(stack: &Stack, registrar: &Actor) -> uuid::Uuid {
    let db = stack.test_db.db();
    let guid = uuid::Uuid::from_u128(0x7e57);
    sqlx::query(
        "INSERT INTO svs.catalog_tests
             (guid, repository, technique, name, platforms, test, content_hash, commit, path)
         VALUES ($1, 'atomic-red-team', 'T1059.001', $2, '{windows}', '{}', repeat('0', 64),
                 repeat('a', 40), 'atomics/T1059.001/T1059.001.yaml')",
    )
    .bind(guid)
    .bind(HOSTILE)
    .execute(db.pool())
    .await
    .expect("a catalog test");
    stack
        .service
        .create_test_host(registrar, &ace_service::HostFields::new("gui-host-01"))
        .await
        .expect("a test host");
    let run = stack
        .service
        .register_svs_run(
            registrar,
            &ace_service::Registration {
                test_guid: guid.to_string(),
                targets: vec![ace_service::TargetSpec::new("gui-host-01", None)],
                launcher: HOSTILE.to_owned(),
                batch_id: Some("nightly".to_owned()),
                extra: serde_json::json!({}),
            },
            chrono::Utc::now(),
        )
        .await
        .expect("registers");
    stack
        .service
        .start_svs_run(registrar, run.uuid, chrono::Utc::now())
        .await
        .expect("starts");
    sqlx::query("UPDATE svs.runs SET state = 'ended', ended_at = now() WHERE uuid = $1")
        .bind(run.uuid)
        .execute(db.pool())
        .await
        .expect("ends");
    for (signature, status) in [
        ("11111111-aaaa-4aaa-8aaa-111111111111", "candidate"),
        ("22222222-bbbb-4bbb-8bbb-222222222222", "hit"),
    ] {
        sqlx::query(
            "INSERT INTO svs.run_results
                 (run_id, signature_uuid, signature_family, signature_name, status, alert_count)
             VALUES ((SELECT id FROM svs.runs WHERE uuid = $1), $2, 'yara', $3, $4, 1)",
        )
        .bind(run.uuid)
        .bind(signature)
        .bind(HOSTILE)
        .bind(status)
        .execute(db.pool())
        .await
        .expect("a result row");
    }
    run.uuid
}

/// The value of `name="..."` in a tag the renderer wrote, with its entities read back.
pub(crate) fn attribute(tag: &str, name: &str) -> Option<String> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    let end = start + tag[start..].find('"')?;
    Some(
        tag[start..end]
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#39;", "'")
            .replace("&#38;", "&")
            .replace("&amp;", "&"),
    )
}

pub(crate) fn hostile_owner(id: u128) -> AlertOwner {
    AlertOwner {
        id: UserId(uuid::Uuid::from_u128(id)),
        name: HOSTILE.to_owned(),
        username: "jane".to_owned(),
        enabled: true,
    }
}

/// The smallest PNG the icon check takes: its signature and an IHDR.
pub(crate) const ICON_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89";

pub(crate) fn icons() -> ace_gui::PivotIcons {
    ace_gui::PivotIcons::builtin()
        .with(ace_gui::PivotIcon::new("example_portal", ICON_PNG).expect("an icon"))
}

impl Stack {
    pub(crate) async fn disposition_post(
        &self,
        session: &str,
        form: &[(impl serde::Serialize, String)],
    ) -> reqwest::Response {
        self.post_review(session, form, "/alerts/disposition/review")
            .await
    }

    pub(crate) async fn post_review(
        &self,
        session: &str,
        form: &[(impl serde::Serialize, String)],
        path: &str,
    ) -> reqwest::Response {
        self.http
            .post(format!("{}{path}", self.url))
            .header("origin", &self.url)
            .header("cookie", cookie(session))
            .form(form)
            .send()
            .await
            .expect("answered")
    }

    /// Submit the review form as a browser without scripts would. Keep the submitted comment and tuning choices.
    pub(crate) async fn confirm_disposition(
        &self,
        session: &str,
        form: Vec<(&str, String)>,
    ) -> reqwest::Response {
        let review = self.disposition_post(session, &form).await;
        if !review.status().is_success() {
            return review;
        }
        let html = review.text().await.expect("review page");
        let form = confirmation(&html);
        self.disposition_post(session, &form).await
    }
}

/// Read the rendered controls, including the named submitter when the test activates one.
pub(crate) fn drawn_form(
    page: &str,
    marker: &str,
    submitter: Option<&str>,
) -> Vec<(String, String)> {
    let unescape = |text: &str| {
        text.replace("&#34;", "\"")
            .replace("&#39;", "'")
            .replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&#38;", "&")
    };
    let attr = |tag: &str, name: &str| {
        let key = format!(" {name}=\"");
        tag.find(&key).map(|at| {
            let rest = &tag[at + key.len()..];
            unescape(&rest[..rest.find('"').expect("closes")])
        })
    };
    let form = page
        .split(marker)
        .nth(1)
        .and_then(|rest| rest.split("</form>").next())
        .expect("form");
    let mut fields = Vec::new();
    let mut select: Option<String> = None;
    for piece in form.split('<').skip(1) {
        let tag = piece.split('>').next().unwrap_or("");
        if tag.starts_with("select ") {
            select = attr(tag, "name");
        } else if tag.starts_with("/select") {
            select = None;
        } else if tag.starts_with("option ") && tag.ends_with(" selected") {
            if let (Some(name), Some(value)) = (&select, attr(tag, "value")) {
                fields.push((name.clone(), value));
            }
        } else if tag.starts_with("input ")
            || (tag.starts_with("button ") && attr(tag, "name").as_deref() == submitter)
        {
            let checkbox = tag.contains(r#"type="checkbox""#);
            if tag.contains(" disabled") || (checkbox && !tag.ends_with(" checked")) {
                continue;
            }
            if let (Some(name), Some(value)) = (attr(tag, "name"), attr(tag, "value")) {
                fields.push((name, value));
            }
        } else if tag.starts_with("textarea ") {
            let text = piece.split_once('>').map_or("", |(_, text)| text);
            if let Some(name) = attr(tag, "name") {
                fields.push((name, unescape(text)));
            }
        }
    }
    fields
}

pub(crate) fn confirmation(page: &str) -> Vec<(String, String)> {
    drawn_form(
        page,
        r#"id="disposition-review" method="post" action="/alerts/disposition/review">"#,
        Some("confirm"),
    )
}
