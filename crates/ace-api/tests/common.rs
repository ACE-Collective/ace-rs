//! Shared server harness, HTTP client, and fixture helpers for the `ace-api` integration tests.

pub(crate) use ace_core::bucket::{Bucket, BucketSettings};
pub(crate) use ace_core::eligibility::Catalog;
pub(crate) use ace_core::modes::Modes;
pub(crate) use ace_core::orchestrator::Orchestrator;
pub(crate) use ace_core::submit::{Submission, SubmittedObservable};
pub(crate) use ace_core::testing::TestDb;
pub(crate) use ace_core::tree::{self, NewRoot};
pub(crate) use ace_results::{AnalysisType, NewObservable, ObservableKind};
pub(crate) use ace_sdk::lists::{ListSpec, WireList};
pub(crate) use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, TaskContext};
pub(crate) use ace_service::{
    Actor, Component, Effect, Holder, Password, PermissionPattern, Profile, Service, Username,
};
pub(crate) use ace_store::{BucketConfig, NodeCache, Store};
pub(crate) use reqwest::{Method, StatusCode};
pub(crate) use serde_json::{Value, json};
pub(crate) use std::collections::BTreeSet;
pub(crate) use std::io::{Cursor, Read};
pub(crate) use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct StubOutput {
    pub(crate) note: String,
}

impl AnalysisType for StubOutput {
    const NAME: &'static str = "test_stub";
    const VERSION: u32 = 1;
    const MODULE: &'static str = "rdap_analyzer";
}

/// Named for one of ace3's modules, so ace3's modes choose it.
pub(crate) struct Rdap;

impl Module for Rdap {
    const NAME: &'static str = "rdap_analyzer";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Rdap)
    }
}

impl Lookup for Rdap {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

/// A list, as a module declares one (PLAN.md 5.14).
pub(crate) const TEST_LIST: ListSpec = ListSpec {
    name: "test_whitelist",
    description: "a list for the tests",
    typed: false,
};

/// The list 7.6's `observable_detection` module reads, which the `detection` router keeps.
pub(crate) const DETECTION_SPEC: ListSpec = ListSpec {
    name: "observable_detection",
    description: "the observables ACE detects",
    typed: true,
};

/// A module that reads the lists. No mode names it, so a test queues its tasks itself.
pub(crate) struct ListReader;

impl Module for ListReader {
    const NAME: &'static str = "test_list_reader";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const LISTS: &'static [ListSpec] = &[TEST_LIST, DETECTION_SPEC];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(ListReader)
    }
}

impl Lookup for ListReader {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

pub(crate) const BOUNDARY: &str = "ace-rs-api-test-boundary";

pub(crate) const PASSWORD: &str = "correct horse battery staple";

/// Small, so the limits are cheap to cross.
pub(crate) const MAX_JSON: usize = 64 << 10;

pub(crate) const MAX_SUBMISSION: usize = 1 << 20;

pub(crate) struct Stack {
    pub(crate) test_db: TestDb,
    pub(crate) service: Service,
    pub(crate) bucket: Bucket,
    pub(crate) archive: ace_core::email_archive::EmailArchive,
    pub(crate) orchestrator: Orchestrator,
    pub(crate) url: String,
    /// The AI investigation API's own listener (PLAN.md 7.15), as `ace serve-ai` serves it: its
    /// service is connected as the database role `ace_rs_ai`, so every AI route in these tests runs
    /// with what migration 0064 grants and nothing more.
    pub(crate) ai_url: String,
    pub(crate) http: reqwest::Client,
    pub(crate) task: tokio::task::JoinHandle<()>,
    pub(crate) ai_task: tokio::task::JoinHandle<()>,
    pub(crate) _cache: tempfile::TempDir,
}

impl Stack {
    /// Where a route is served: the AI routes on their own listener, the rest on the main one.
    pub(crate) fn base(&self, route: &str) -> &str {
        if route.starts_with("/api/ai/") {
            &self.ai_url
        } else {
            &self.url
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.task.abort();
        self.ai_task.abort();
    }
}

/// The test-only key the reference dumps' archive was sealed with.
pub(crate) fn archive_key() -> ace_core::email_archive::ArchiveKey {
    ace_core::email_archive::ArchiveKey::new(*b"ace4 test-only email archive key")
}

/// A search index for the router's tests: an alert matches a text its title contains, every match as
/// near as the next, and alerts like one are those that share its title's first word.
#[derive(Debug)]
pub(crate) struct TitleIndex(ace_core::Db);

impl TitleIndex {
    pub(crate) async fn titled(
        &self,
        pattern: String,
        scope: &ace_service::search::Scoped,
    ) -> ace_service::search::LaneResult {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, description FROM analysis.roots
             WHERE alerted_at IS NOT NULL AND description ILIKE $1
               AND ($2::text[] IS NULL OR NOT queue = ANY ($2)) AND ($3::text[] IS NULL OR queue = ANY ($3))
               AND ($4::uuid[] IS NULL OR NOT id = ANY ($4))
             ORDER BY alerted_at, id",
        )
        .bind(pattern)
        .bind(&scope.not_queues)
        .bind(&scope.queues)
        .bind(&scope.except)
        .fetch_all(self.0.pool())
        .await
        .expect("reads");
        rows.into_iter()
            .map(|(alert, title)| {
                (
                    alert,
                    vec![ace_service::search::SearchHit {
                        lane: ace_service::search::SearchLane::Semantic,
                        kind: "alert".to_owned(),
                        key: "alert:header:0".to_owned(),
                        title: Some(title.clone()),
                        text: title,
                        score: 0.9,
                        result_id: None,
                        observable_id: None,
                    }],
                )
            })
            .collect()
    }
}

impl ace_service::search::SearchIndex for TitleIndex {
    fn dense<'a>(
        &'a self,
        text: &'a str,
        scope: &'a ace_service::search::Scoped,
        _: usize,
        _: usize,
        _: f64,
    ) -> ace_service::search::IndexFuture<'a, ace_service::search::LaneResult> {
        Box::pin(async move {
            // a search the AI routes' tests leave running past their limit
            if text.contains("slowly") {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Ok(self.titled(format!("%{text}%"), scope).await)
        })
    }

    fn sparse<'a>(
        &'a self,
        _: &'a str,
        _: &'a ace_service::search::Scoped,
        _: usize,
        _: usize,
    ) -> ace_service::search::IndexFuture<'a, Option<ace_service::search::LaneResult>> {
        Box::pin(async { Ok(None) })
    }

    fn similar<'a>(
        &'a self,
        root: Uuid,
        scope: &'a ace_service::search::Scoped,
        _: usize,
        _: usize,
        _: f64,
    ) -> ace_service::search::IndexFuture<'a, ace_service::search::LaneResult> {
        Box::pin(async move {
            let title: String =
                sqlx::query_scalar("SELECT description FROM analysis.roots WHERE id = $1")
                    .bind(root)
                    .fetch_one(self.0.pool())
                    .await
                    .expect("reads");
            let first = title.split(' ').next().unwrap_or_default();
            if first == "slowly" {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Ok(self.titled(format!("{first}%"), scope).await)
        })
    }

    fn index_next(
        &self,
    ) -> ace_service::search::IndexFuture<'_, Option<ace_service::search::Indexed>> {
        Box::pin(async { Ok(None) })
    }
}

pub(crate) async fn stack() -> Stack {
    stack_with(ace_core::email_archive::ArchiveConfig::default().with_key(archive_key())).await
}

/// A stack whose email archive has `archive`'s key and retention.
pub(crate) async fn stack_with(archive: ace_core::email_archive::ArchiveConfig) -> Stack {
    stack_of(
        archive,
        Catalog::new(vec![
            Manifest::lookup::<Rdap>(),
            Manifest::lookup::<ListReader>(),
        ]),
    )
    .await
}

/// A stack whose modules are `catalog`'s.
pub(crate) async fn stack_of(
    archive: ace_core::email_archive::ArchiveConfig,
    catalog: Catalog,
) -> Stack {
    stack_built(archive, catalog, Ai::On).await
}

/// How a stack has the AI investigation API (PLAN.md 7.15).
pub(crate) enum Ai {
    /// Not at all, as a site that didn't turn it on.
    Off,
    /// On, with the limiter on the stack's database.
    On,
    /// On, with this limiter.
    Limited(std::sync::Arc<dyn ace_service::ai::AiLimiter>),
}

/// A stack with the AI investigation API as `ai` says, and none of the first stack's alerts.
pub(crate) async fn stack_ai(ai: Ai) -> Stack {
    stack_built(
        ace_core::email_archive::ArchiveConfig::default(),
        Catalog::new(vec![Manifest::lookup::<Rdap>()]),
        ai,
    )
    .await
}

/// The AI API's surface in these tests: ace3's two testing backends, a third under ace3's `splunk`
/// name for a key that doesn't reach it, limits no test runs into, and no grace, so a search or an
/// export page gives up a second after it starts.
pub(crate) fn ai_surface(
    limiter: std::sync::Arc<dyn ace_service::ai::AiLimiter>,
) -> ace_service::ai::AiSurface {
    use ace_service::ai::testing::FakeBackend;
    use ace_service::ai::{AiLimits, AiSurface};
    let roomy = || AiLimits {
        max_concurrency: 64,
        requests_per_minute: 100_000,
        hourly_budget: 1_000_000,
        ..AiLimits::default()
    };
    let quick = || AiLimits {
        default_query_timeout: 1,
        max_query_timeout: 1,
        ..roomy()
    };
    AiSurface::new(limiter)
        .with_backend("fake", std::sync::Arc::new(FakeBackend::new()), roomy())
        .expect("a backend")
        .with_backend(
            "fake_unwindowed",
            std::sync::Arc::new(FakeBackend::unwindowed()),
            roomy(),
        )
        .expect("a backend")
        .with_backend("splunk", std::sync::Arc::new(FakeBackend::new()), roomy())
        .expect("a backend")
        .with_search_limits(quick())
        .expect("limits")
        .with_export_limits(quick())
        .expect("limits")
        .with_grace(std::time::Duration::ZERO, std::time::Duration::ZERO)
}

pub(crate) async fn stack_built(
    archive: ace_core::email_archive::ArchiveConfig,
    catalog: Catalog,
    ai: Ai,
) -> Stack {
    let test_db = TestDb::new().await;
    let cache = tempfile::tempdir().expect("a cache directory");
    let store = Store::new(
        &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
    )
    .await;
    let bucket = Bucket::new(test_db.db().clone(), store, BucketSettings::default());
    let orchestrator = Orchestrator::new(catalog, Modes::ace3());
    // the site's dispositions are ace3's with two of its own, one of which only ACE sets
    let overlay = ace_sdk::Overlay::from_yaml(
        "dispositions:\n  SITE_CHECKED: {rank: 45, css: site-checked, show_save_to_event: true}\n  \
         SITE_SWEEP: {rank: 5, css: dark, analyst_selectable: false}\n\
         disposition_classification: {SITE_CHECKED: fp}\n",
    )
    .expect("the overlay parses");
    let service = Service::new(test_db.db().clone(), orchestrator.clone())
        .with_actions(test_actions())
        // what a refused SVS registration submits its alert with (PLAN.md 7.10 batch 5)
        .with_bucket(bucket.clone())
        // a changed-since page here holds nothing back: `ace-service`'s tests cover the wait
        .with_feed_settle(chrono::TimeDelta::zero())
        // coverage is computed against ace3's small test release, v99.0 (PLAN.md 7.10 batch 8)
        .with_attack_catalog(std::sync::Arc::new(ace_core::testing::attack_catalog()))
        .with_dispositions(ace_service::Dispositions::configured(&overlay).expect("good sections"))
        // a search index that finds a text in the alerts' titles (PLAN.md 7.11): the real one, with its
        // model, is `ace-search`'s to test
        .with_search(
            std::sync::Arc::new(TitleIndex(test_db.db().clone())),
            ace_service::search::SearchConfig::default(),
        )
        // a repository the validations' requests may name; requesting doesn't fetch it (PLAN.md 7.10)
        .with_validation(
            ace_core::svs::yara::ValidationConfig::from_section(
                &ace_sdk::Overlay::from_yaml(
                    "svs: {yara: {repositories: {svs_rules: {url: /nowhere, branch: main}}}}",
                )
                .expect("the overlay parses")
                .svs
                .yara,
            )
            .expect("valid settings"),
        )
        // the catalog's repositories, which the API lists and never fetches (PLAN.md 7.10 batch 4)
        .with_catalog(
            ace_core::svs::catalog::CatalogConfig::from_section(
                &ace_sdk::Overlay::from_yaml(
                    "svs: {catalog: {repositories: {\n\
                       art: {url: 'https://ghp_secret@git.invalid/redcanaryco/atomic-red-team.git', \
                             branch: master},\n\
                       unread: {url: /nowhere, branch: main}}}}",
                )
                .expect("the overlay parses")
                .svs
                .catalog,
            )
            .expect("valid settings"),
        );
    // the AI investigation API's process (PLAN.md 7.15): its own pool, as the role `ace_rs_ai`, and a
    // service with what `ace serve-ai` gives it and no more. The main service has no AI surface.
    let mut ai_config = test_db.config().clone().role(ace_service::ai::role::ROLE);
    ai_config.component = "ace-ai-test".to_owned();
    let ai_db = ace_core::db::Db::connect(&ai_config)
        .await
        .expect("connects as the AI role");
    let ai_service = Service::new(ai_db.clone(), orchestrator.clone())
        .with_dispositions(ace_service::Dispositions::configured(&overlay).expect("good sections"))
        .with_search(
            std::sync::Arc::new(TitleIndex(ai_db.clone())),
            ace_service::search::SearchConfig::default(),
        );
    let ai_service = match ai {
        Ai::Off => ai_service,
        Ai::On => ai_service.with_ai(ai_surface(std::sync::Arc::new(
            ace_service::ai::PgLimiter::new(ai_db.clone()),
        ))),
        Ai::Limited(limiter) => ai_service.with_ai(ai_surface(limiter)),
    };
    let config = ace_api::WebConfig {
        max_json_bytes: MAX_JSON,
        max_submission_bytes: MAX_SUBMISSION,
        max_submitted_files: 3,
        // small, so an export past it is cheap to make
        max_export_rows: 2,
        ..ace_api::WebConfig::default()
    };
    let archive =
        ace_core::email_archive::EmailArchive::new(test_db.db().clone(), bucket.clone(), archive);
    let router = ace_api::Web::new(service.clone(), bucket.clone(), config)
        .with_email_archive(archive.clone())
        .router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let task = tokio::spawn(async move {
        if let Err(e) = ace_api::serve(listener, router, std::future::pending()).await {
            eprintln!("the API stopped: {e}");
        }
    });
    let ai_config = ace_api::WebConfig {
        max_json_bytes: MAX_JSON,
        ..ace_api::WebConfig::default()
    };
    let ai_router = ace_api::AiWeb::new(ai_service, &ai_config).router();
    let ai_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let ai_url = format!("http://{}", ai_listener.local_addr().expect("an address"));
    let ai_task = tokio::spawn(async move {
        if let Err(e) = ace_api::serve(ai_listener, ai_router, std::future::pending()).await {
            eprintln!("the AI API stopped: {e}");
        }
    });
    Stack {
        test_db,
        service,
        bucket,
        archive,
        orchestrator,
        url,
        ai_url,
        http: reqwest::Client::new(),
        task,
        ai_task,
        _cache: cache,
    }
}

/// A file collector that collects nothing, for the file collections' routes (PLAN.md 7.9).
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

pub(crate) fn bootstrap() -> Actor {
    Actor::Internal {
        id: Component::new("bootstrap").expect("a valid name"),
    }
}

/// A key with no owner holding these grants, as `ace user create-key` makes one.
pub(crate) async fn key(stack: &Stack, grants: &[&str]) -> String {
    let made = stack
        .service
        .create_api_key(&bootstrap(), "test", None, &[])
        .await
        .expect("makes a key");
    for grant in grants {
        let (major, minor) = grant.split_once(':').expect("major:minor");
        stack
            .service
            .grant(
                &bootstrap(),
                &Holder::ApiKey(made.id),
                &PermissionPattern::new(major, minor).expect("a pattern"),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
    made.token.expose().to_owned()
}

/// A root a detection made an alert, with these observables. Each gets a later alerted time.
pub(crate) async fn alert(
    stack: &Stack,
    title: &str,
    observables: &[(ObservableKind, &str)],
) -> Uuid {
    let root = NewRoot {
        description: title.to_owned(),
        ..NewRoot::new("correlation")
    };
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    for (kind, value) in observables {
        tree::upsert_observable(&mut tx, root.id, &NewObservable::new(*kind, *value))
            .await
            .expect("adds");
    }
    tx.commit().await.expect("commits");
    alerted(stack, root.id).await;
    root.id
}

pub(crate) async fn alerted(stack: &Stack, root: Uuid) {
    sqlx::query("UPDATE analysis.roots SET alerted_at = clock_timestamp() WHERE id = $1")
        .bind(root)
        .execute(stack.test_db.db().pool())
        .await
        .expect("makes it an alert");
}

/// A multipart form with the `analysis` field and one `file` field per (name, bytes).
pub(crate) fn form(analysis: &Value, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"analysis\"\r\n\r\n{analysis}\r\n"
    )
    .into_bytes();
    for (name, bytes) in files {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// What a request sends.
pub(crate) enum Send {
    Nothing,
    Json(Value),
    Bytes(Vec<u8>),
    Form(Vec<u8>),
}

/// A client that records each (method, route, status) it sees.
pub(crate) struct Client<'s> {
    pub(crate) stack: &'s Stack,
    pub(crate) seen: BTreeSet<(String, String, u16)>,
}

impl<'s> Client<'s> {
    pub(crate) fn new(stack: &'s Stack) -> Self {
        Client {
            stack,
            seen: BTreeSet::new(),
        }
    }

    /// Calls `route` with its `{...}` filled from `path`, with `token` as the bearer if there is one.
    pub(crate) async fn call(
        &mut self,
        method: Method,
        route: &str,
        path: &str,
        token: Option<&str>,
        send: Send,
    ) -> reqwest::Response {
        let base = self.stack.base(route);
        let mut request = self
            .stack
            .http
            .request(method.clone(), format!("{base}{path}"));
        // a session's token goes as its cookie, from this server's own origin
        match token {
            Some(token) if token.starts_with("ace-rs-s_") => {
                request = request
                    .header("cookie", format!("ace_rs_session={token}"))
                    .header("origin", base);
            }
            Some(token) => request = request.bearer_auth(token),
            None => {}
        }
        request = match send {
            Send::Nothing => request,
            Send::Json(value) => request.json(&value),
            Send::Bytes(bytes) => request
                .header("content-type", "application/json")
                .body(bytes),
            Send::Form(body) => request
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .body(body),
        };
        let response = request.send().await.expect("answered");
        self.seen.insert((
            method.as_str().to_lowercase(),
            route.to_owned(),
            response.status().as_u16(),
        ));
        response
    }

    pub(crate) async fn json(
        &mut self,
        method: Method,
        route: &str,
        path: &str,
        token: Option<&str>,
        send: Send,
        status: StatusCode,
    ) -> Value {
        let response = self.call(method, route, path, token, send).await;
        let got = response.status();
        let text = response.text().await.expect("a body");
        assert_eq!(got, status, "{route}: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{route}: {e}: {text}"))
    }
}

/// The two documents: the main API's and the AI investigation API's, each its own listener's.
pub(crate) fn documents() -> [Value; 2] {
    [
        serde_json::from_str(&ace_api::openapi_json()).expect("JSON"),
        serde_json::from_str(&ace_api::ai_openapi_json()).expect("JSON"),
    ]
}

/// The documents' (method, route, status) for every operation, of both listeners. The ping is in
/// both, and answers the same on each.
pub(crate) fn documented() -> BTreeSet<(String, String, u16)> {
    let mut found = BTreeSet::new();
    for document in documents() {
        found.extend(documented_in(&document));
    }
    found
}

pub(crate) fn documented_in(document: &Value) -> BTreeSet<(String, String, u16)> {
    let mut found = BTreeSet::new();
    for (route, item) in document["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("an item") {
            for status in operation["responses"]
                .as_object()
                .expect("responses")
                .keys()
            {
                found.insert((
                    method.clone(),
                    route.clone(),
                    status.parse().expect("a status"),
                ));
            }
        }
    }
    found
}

/// The (method, route) of each operation a document says takes no credential: `security: [{}]`.
pub(crate) fn public() -> BTreeSet<(String, String)> {
    let mut found = BTreeSet::new();
    for document in documents() {
        for (route, item) in document["paths"].as_object().expect("paths") {
            for (method, operation) in item.as_object().expect("an item") {
                if operation["security"] == json!([{}]) {
                    found.insert((method.clone(), route.clone()));
                }
            }
        }
    }
    found
}

pub(crate) const PING: &str = "/api/health/v1/ping";

pub(crate) const LIST: &str = "/api/alerts/v1/alerts";

pub(crate) const ONE: &str = "/api/alerts/v1/alerts/{id}";

pub(crate) const OBSERVABLES: &str = "/api/alerts/v1/alerts/{id}/observables";

pub(crate) const GRAPH: &str = "/api/alerts/v1/alerts/{id}/graph";

pub(crate) const FILE: &str = "/api/alerts/v1/alerts/{id}/observables/{observable}/file";

pub(crate) const DISPOSITION: &str = "/api/alerts/v1/alerts/{id}/disposition";

pub(crate) const DISPOSITIONS: &str = "/api/alerts/v1/dispositions";

pub(crate) const DIRECTIVES: &str = "/api/alerts/v1/directives";

pub(crate) const ADD_DIRECTIVES: &str =
    "/api/alerts/v1/alerts/{id}/observables/{observable}/directives";

pub(crate) const BULK_OBSERVABLES: &str = "/api/alerts/v1/observables";

pub(crate) const OWNER: &str = "/api/alerts/v1/owner";

pub(crate) const COMMONALITIES: &str = "/api/alerts/v1/commonalities";

pub(crate) const SUBMIT: &str = "/api/analysis/v1/submit";

pub(crate) const LOOKUP: &str = "/api/observables/v1/lookup";

pub(crate) const TYPES: &str = "/api/observables/v1/types";

pub(crate) const USERS: &str = "/api/users/v1/users";

pub(crate) const USER: &str = "/api/users/v1/users/{id}";

pub(crate) const ENABLED: &str = "/api/users/v1/users/{id}/enabled";

pub(crate) const RESET: &str = "/api/users/v1/users/{id}/password";

pub(crate) const GROUPS: &str = "/api/users/v1/groups";

pub(crate) const GROUP: &str = "/api/users/v1/groups/{id}";

pub(crate) const MEMBER: &str = "/api/users/v1/groups/{id}/members/{user}";

pub(crate) const GRANTS: &str = "/api/users/v1/grants";

pub(crate) const REVOKE: &str = "/api/users/v1/grants/revoke";

pub(crate) const CATALOG: &str = "/api/users/v1/catalog";

pub(crate) const KEYS: &str = "/api/users/v1/keys";

pub(crate) const KEY: &str = "/api/users/v1/keys/{id}";

pub(crate) const ME: &str = "/api/users/v1/me";

pub(crate) const MY_PASSWORD: &str = "/api/users/v1/me/password";

pub(crate) const MY_KEYS: &str = "/api/users/v1/me/keys";

pub(crate) const MY_KEY: &str = "/api/users/v1/me/keys/{id}";

pub(crate) const COMMANDS: &str = "/api/cli/v1/commands";

pub(crate) const COMMAND: &str = "/api/cli/v1/commands/{id}";

pub(crate) const CANCEL_COMMAND: &str = "/api/cli/v1/commands/{id}/cancel";

pub(crate) const CRASHES: &str = "/api/crashes/v1/crashes";

pub(crate) const EMAIL_ARCHIVE: &str = "/api/email/v1/archive";

pub(crate) const EMAIL_LOOKUP: &str = "/api/email/v1/archive/lookup";

pub(crate) const EMAIL_COPY: &str = "/api/email/v1/archive/{sha256}";

pub(crate) const EMAIL_DOWNLOAD: &str = "/api/email/v1/archive/download";

pub(crate) const CRASH: &str = "/api/crashes/v1/crashes/{id}";

pub(crate) const CRASH_DOWNLOAD: &str = "/api/crashes/v1/crashes/{id}/download";

pub(crate) const QA_RULES: &str = "/api/yara-qa/v1/rules";

pub(crate) const QA_RULE: &str = "/api/yara-qa/v1/rules/{uuid}";

pub(crate) const QA_RULE_MATCHES: &str = "/api/yara-qa/v1/rules/{uuid}/matches";

pub(crate) const QA_RULE_DOWNLOAD: &str = "/api/yara-qa/v1/rules/{uuid}/download";

pub(crate) const QA_PURGE: &str = "/api/yara-qa/v1/rules/{uuid}/purge";

pub(crate) const QA_MATCH: &str = "/api/yara-qa/v1/matches/{id}";

pub(crate) const QA_RECORD: &str = "/api/yara-qa/v1/matches/{id}/record";

pub(crate) const QA_MATCH_DOWNLOAD: &str = "/api/yara-qa/v1/matches/{id}/download";

pub(crate) const COMMENTS: &str = "/api/observables/v1/comments";

pub(crate) const COMMENT: &str = "/api/observables/v1/comments/{id}";

pub(crate) const ALERT_COMMENT: &str = "/api/alerts/v1/alerts/{id}/comments/{comment}";

pub(crate) const DETECTIONS: &str = "/api/alerts/v1/detections";

pub(crate) const VERDICT: &str = "/api/alerts/v1/alerts/{id}/detections/{detection}/verdict";

pub(crate) const CONFIRM: &str = "/api/alerts/v1/alerts/{id}/detections/confirm";

pub(crate) const PREFERENCES: &str = "/api/users/v1/me/preferences";

pub(crate) const PREFERENCE: &str = "/api/users/v1/me/preferences/{key}";

pub(crate) const ALERT_CSV: &str = "/api/alerts/v1/alerts/export/csv";

pub(crate) const ALERT_NDJSON: &str = "/api/alerts/v1/alerts/export/ndjson";

pub(crate) const DETECTION_CSV: &str = "/api/alerts/v1/detections/export/csv";

pub(crate) const DETECTION_NDJSON: &str = "/api/alerts/v1/detections/export/ndjson";

pub(crate) const SCREEN: &str = "/api/filters/v1/screens/{screen}";

pub(crate) const ENCODE: &str = "/api/filters/v1/screens/{screen}/encode";

pub(crate) const DECODE: &str = "/api/filters/v1/screens/{screen}/decode";

pub(crate) const SAVED: &str = "/api/filters/v1/saved";

pub(crate) const SAVED_ONE: &str = "/api/filters/v1/saved/{id}";

pub(crate) const QUICK: &str = "/api/filters/v1/saved/quick";

pub(crate) const OPEN_EVENTS: &str = "/api/events/v1/events/open";

pub(crate) const EVENT: &str = "/api/events/v1/events/{event}";

pub(crate) const EVENT_STATUS: &str = "/api/events/v1/events/{event}/status";

pub(crate) const EVENT_CSV: &str = "/api/events/v1/events/export/csv";

pub(crate) const THREAT_TYPES: &str = "/api/events/v1/threat-types";

pub(crate) const THREAT_TYPE: &str = "/api/events/v1/threat-types/{id}";

pub(crate) const THREATS: &str = "/api/events/v1/threats";

pub(crate) const THREAT: &str = "/api/events/v1/threats/{malware}/{threat_type}";

pub(crate) const LISTS: &str = "/api/lists/v1/lists";

pub(crate) const LIST_ONE: &str = "/api/lists/v1/lists/{list}";

pub(crate) const ENTRIES: &str = "/api/lists/v1/lists/{list}/entries";

pub(crate) const ENTRY: &str = "/api/lists/v1/lists/{list}/entries/{id}";

pub(crate) const OBSERVED: &str = "/api/observables/v1/detections";

pub(crate) const OBSERVED_TYPES: &str = "/api/observables/v1/detections/types";

pub(crate) const OBSERVED_EXPORT: &str = "/api/observables/v1/detections/yara-export";

pub(crate) const MONITORING: &str = "/api/monitoring/v1/state";

pub(crate) const AI_BACKENDS: &str = "/api/ai/v1/backends";

pub(crate) const AI_QUERY: &str = "/api/ai/v1/query/{backend}";

pub(crate) const AI_ALERT: &str = "/api/ai/v1/alerts/{id}";

pub(crate) const AI_OBSERVABLES: &str = "/api/ai/v1/alerts/{id}/observables";

pub(crate) const AI_EVENT: &str = "/api/ai/v1/events/{event}";

pub(crate) const AI_SEARCH: &str = "/api/ai/v1/search/alerts";

pub(crate) const AI_SIMILAR: &str = "/api/ai/v1/search/similar";

pub(crate) const AI_EXPORT: &str = "/api/ai/v1/export/alerts";

pub(crate) const SEARCH_ALERTS: &str = "/api/search/v1/alerts";

pub(crate) const SEARCH_SIMILAR: &str = "/api/search/v1/similar";

pub(crate) const OBSERVED_ONE: &str = "/api/observables/v1/detections/{id}";

pub(crate) const OBSERVED_EXPIRY: &str = "/api/observables/v1/detections/{id}/expiration";

pub(crate) const TARGETS: &str = "/api/remediation/v1/targets";

pub(crate) const REMEDIATIONS: &str = "/api/remediation/v1/remediations";

pub(crate) const REMEDIATIONS_CSV: &str = "/api/remediation/v1/remediations/export/csv";

pub(crate) const REMEDIATIONS_NDJSON: &str = "/api/remediation/v1/remediations/export/ndjson";

pub(crate) const REMEDIATION: &str = "/api/remediation/v1/remediations/{id}";

pub(crate) const REMEDIATION_HISTORY: &str = "/api/remediation/v1/remediations/{id}/history";

pub(crate) const REMEDIATION_CANCEL: &str = "/api/remediation/v1/remediations/{id}/cancel";

pub(crate) const REMEDIATION_RETRY: &str = "/api/remediation/v1/remediations/{id}/retry";

pub(crate) const REMEDIATION_RESTORE: &str = "/api/remediation/v1/remediations/{id}/restore";

pub(crate) const COLLECTIONS: &str = "/api/file-collections/v1/collections";

pub(crate) const SAMPLES: &str = "/api/svs/v1/samples";

pub(crate) const SAMPLES_CSV: &str = "/api/svs/v1/samples/export/csv";

pub(crate) const SAMPLES_NDJSON: &str = "/api/svs/v1/samples/export/ndjson";

pub(crate) const SAMPLES_MISSING: &str = "/api/svs/v1/samples/missing";

pub(crate) const SAMPLE_RECORD: &str = "/api/svs/v1/samples/captures/{id}/record";

pub(crate) const SAMPLE_DELETIONS: &str = "/api/svs/v1/samples/deletions";

pub(crate) const SAMPLES_DOWNLOAD: &str = "/api/svs/v1/samples/download";

pub(crate) const SAMPLE_FILE: &str = "/api/svs/v1/samples/{sha256}";

pub(crate) const SAMPLE: &str = "/api/svs/v1/samples/{sha256}/{rule_uuid}";

pub(crate) const SAMPLE_DOWNLOAD: &str = "/api/svs/v1/samples/{sha256}/{rule_uuid}/download";

pub(crate) const SAMPLE_LABEL: &str = "/api/svs/v1/samples/{sha256}/{rule_uuid}/label";

pub(crate) const SAMPLE_CONFIRM: &str = "/api/svs/v1/samples/{sha256}/{rule_uuid}/confirm";

pub(crate) const SAMPLE_RETIREMENT: &str = "/api/svs/v1/samples/{sha256}/{rule_uuid}/retirement";

pub(crate) const VALIDATIONS: &str = "/api/svs/v1/yara/validations";

pub(crate) const VALIDATIONS_CSV: &str = "/api/svs/v1/yara/validations/export/csv";

pub(crate) const VALIDATIONS_NDJSON: &str = "/api/svs/v1/yara/validations/export/ndjson";

pub(crate) const VALIDATION: &str = "/api/svs/v1/yara/validations/{uuid}";

pub(crate) const VALIDATION_STATUS: &str = "/api/svs/v1/yara/validations/{uuid}/status";

pub(crate) const VALIDATION_RESULTS: &str = "/api/svs/v1/yara/validations/{uuid}/results";

pub(crate) const VALIDATION_RESULTS_CSV: &str =
    "/api/svs/v1/yara/validations/{uuid}/results/export/csv";

pub(crate) const VALIDATION_RESULTS_NDJSON: &str =
    "/api/svs/v1/yara/validations/{uuid}/results/export/ndjson";

pub(crate) const VALIDATION_DOWNLOAD: &str = "/api/svs/v1/yara/validations/{uuid}/download";

pub(crate) const CATALOG_TESTS: &str = "/api/svs/v1/tests";

pub(crate) const CATALOG_TESTS_CSV: &str = "/api/svs/v1/tests/export/csv";

pub(crate) const CATALOG_TESTS_NDJSON: &str = "/api/svs/v1/tests/export/ndjson";

pub(crate) const CATALOG_TEST: &str = "/api/svs/v1/tests/{guid}";

pub(crate) const CATALOG_REPOSITORIES: &str = "/api/svs/v1/catalog/repositories";

pub(crate) const COVERAGE: &str = "/api/svs/v1/coverage";

pub(crate) const COVERAGE_EXPORT: &str = "/api/svs/v1/coverage/export/{format}";

pub(crate) const COVERAGE_SUMMARY: &str = "/api/svs/v1/coverage/summary";

pub(crate) const COVERAGE_HISTORY: &str = "/api/svs/v1/coverage/history";

pub(crate) const COVERAGE_HISTORY_EXPORT: &str = "/api/svs/v1/coverage/history/export/{format}";

pub(crate) const COVERAGE_HISTORY_COUNTS: &str = "/api/svs/v1/coverage/history/counts";

pub(crate) const COVERAGE_TECHNIQUE: &str = "/api/svs/v1/coverage/{technique}";

pub(crate) const WORKLIST: &str = "/api/svs/v1/worklist";

pub(crate) const WORKLIST_EXPORT: &str = "/api/svs/v1/worklist/export/{format}";

pub(crate) const WORKLIST_BULK: &str = "/api/svs/v1/worklist/bulk/resolve";

pub(crate) const WORKLIST_SIGNATURE: &str = "/api/svs/v1/worklist/{signature_uuid}";

pub(crate) const WORKLIST_RESOLUTION: &str =
    "/api/svs/v1/worklist/{signature_uuid}/{technique}/resolution";

pub(crate) const RUNS: &str = "/api/svs/v1/runs";

pub(crate) const RUNS_VALIDATE: &str = "/api/svs/v1/runs/validate";

pub(crate) const RUN: &str = "/api/svs/v1/runs/{run_id}";

pub(crate) const RUN_EVENTS: &str = "/api/svs/v1/runs/{run_id}/events";

pub(crate) const RUN_START: &str = "/api/svs/v1/runs/{run_id}/start";

pub(crate) const RUN_EXECUTED: &str = "/api/svs/v1/runs/{run_id}/executed";

pub(crate) const RUN_CLEANUP: &str = "/api/svs/v1/runs/{run_id}/cleanup";

pub(crate) const RUN_CANCEL: &str = "/api/svs/v1/runs/{run_id}/cancel";

pub(crate) const TEST_HOSTS: &str = "/api/svs/v1/test-hosts";

pub(crate) const TEST_HOST: &str = "/api/svs/v1/test-hosts/{host}";

pub(crate) const MAINTENANCE: &str = "/api/svs/v1/test-hosts/{host}/maintenance";

pub(crate) const RUNS_EXPORT: &str = "/api/svs/v1/runs/export/{format}";

pub(crate) const RUN_COUNT: &str = "/api/svs/v1/runs/count";

pub(crate) const RUN_SUPPRESSION: &str = "/api/svs/v1/runs/suppression-share";

pub(crate) const RUN_BATCHES: &str = "/api/svs/v1/runs/batches";

pub(crate) const RUN_BATCHES_EXPORT: &str = "/api/svs/v1/runs/batches/export/{format}";

pub(crate) const RUN_EVENT_FEED: &str = "/api/svs/v1/runs/events";

pub(crate) const RUN_EVENT_FEED_EXPORT: &str = "/api/svs/v1/runs/events/export/{format}";

pub(crate) const RUN_RESULT_FEED: &str = "/api/svs/v1/runs/results";

pub(crate) const RUN_RESULT_FEED_EXPORT: &str = "/api/svs/v1/runs/results/export/{format}";

pub(crate) const RUN_EVENTS_EXPORT: &str = "/api/svs/v1/runs/{run_id}/events/export/{format}";

pub(crate) const RUN_ATTRIBUTION_FEED: &str = "/api/svs/v1/runs/attributions";

pub(crate) const RUN_ATTRIBUTION_FEED_EXPORT: &str =
    "/api/svs/v1/runs/attributions/export/{format}";

pub(crate) const RUN_ATTRIBUTIONS: &str = "/api/svs/v1/runs/{run_id}/attributions";

pub(crate) const RUN_ATTRIBUTIONS_EXPORT: &str =
    "/api/svs/v1/runs/{run_id}/attributions/export/{format}";

pub(crate) const ALERT_SVS: &str = "/api/alerts/v1/alerts/{id}/svs";

pub(crate) const ALERT_RELEASE: &str = "/api/alerts/v1/alerts/{id}/svs/disassociate";

pub(crate) const ALERT_NOT_A_TEST: &str = "/api/alerts/v1/alerts/{id}/svs/not-a-test";

pub(crate) const RUN_ASSOCIATE: &str = "/api/svs/v1/runs/{run_id}/alerts/{uuid}/associate";

pub(crate) const RUN_DISASSOCIATE: &str = "/api/svs/v1/runs/{run_id}/alerts/{uuid}/disassociate";

pub(crate) const RUN_NOT_A_TEST: &str = "/api/svs/v1/runs/{run_id}/alerts/{uuid}/not-a-test";

pub(crate) const RUN_KEEP: &str = "/api/svs/v1/runs/{run_id}/alerts/{uuid}/keep";

pub(crate) const RUN_ALERTS: &str = "/api/svs/v1/runs/{run_id}/alerts";

pub(crate) const RUN_ALERTS_EXPORT: &str = "/api/svs/v1/runs/{run_id}/alerts/export/{format}";

pub(crate) const RUN_REVIEW: &str = "/api/svs/v1/runs/{run_id}/review";

pub(crate) const RUN_BULK_TAKE: &str = "/api/svs/v1/runs/bulk/take-ownership";

pub(crate) const RUN_BULK_CANCEL: &str = "/api/svs/v1/runs/bulk/cancel";

pub(crate) const RUN_BULK_END: &str = "/api/svs/v1/runs/bulk/end";

pub(crate) const RUN_BULK_CLOSE: &str = "/api/svs/v1/runs/bulk/close";

pub(crate) const RUN_RESULTS: &str = "/api/svs/v1/runs/{run_id}/results";

pub(crate) const RUN_RESULTS_EXPORT: &str = "/api/svs/v1/runs/{run_id}/results/export/{format}";

pub(crate) const RUN_HISTORY: &str = "/api/svs/v1/runs/{run_id}/history";

pub(crate) const RUN_COMMENTS: &str = "/api/svs/v1/runs/{run_id}/comments";

pub(crate) const RUN_COMMENT: &str = "/api/svs/v1/runs/{run_id}/comments/{id}";

pub(crate) const EXPECTATIONS: &str = "/api/svs/v1/expectations";

pub(crate) const EXPECTATIONS_EXPORT: &str = "/api/svs/v1/expectations/export/{format}";

pub(crate) const IGNORES: &str = "/api/svs/v1/ignores";

pub(crate) const IGNORES_EXPORT: &str = "/api/svs/v1/ignores/export/{format}";

pub(crate) const GLOBAL_IGNORE: &str = "/api/svs/v1/ignores/global/{signature_uuid}";

pub(crate) const EXPECTATION: &str =
    "/api/svs/v1/tests/{guid}/expectations/{platform}/{signature_uuid}";

pub(crate) const TEST_IGNORE: &str = "/api/svs/v1/tests/{guid}/ignores/{signature_uuid}";

pub(crate) const TEST_SETTINGS: &str = "/api/svs/v1/tests/{guid}/settings";

pub(crate) const TEST_EXCLUSION: &str = "/api/svs/v1/tests/{guid}/exclusion";

pub(crate) const TEST_HOSTS_EXPORT: &str = "/api/svs/v1/test-hosts/export/{format}";

pub(crate) const COLLECTIONS_CSV: &str = "/api/file-collections/v1/collections/export/csv";

pub(crate) const COLLECTIONS_NDJSON: &str = "/api/file-collections/v1/collections/export/ndjson";

pub(crate) const COLLECTION: &str = "/api/file-collections/v1/collections/{id}";

pub(crate) const COLLECTION_HISTORY: &str = "/api/file-collections/v1/collections/{id}/history";

pub(crate) const COLLECTION_CANCEL: &str = "/api/file-collections/v1/collections/{id}/cancel";

pub(crate) const COLLECTION_RETRY: &str = "/api/file-collections/v1/collections/{id}/retry";

pub(crate) const COLLECTION_FILE: &str = "/api/file-collections/v1/collections/{id}/file";

pub(crate) const HUNTS: &str = "/api/hunts/v1/hunts";

pub(crate) const HUNT: &str = "/api/hunts/v1/hunts/{uuid}";

pub(crate) const SUPPRESSIONS: &str = "/api/hunts/v1/hunts/{uuid}/suppressions";

pub(crate) const VALIDATE: &str = "/api/hunts/v1/validate";

pub(crate) const TUNING_ITEMS: &str = "/api/signature-tuning/v1/items";

pub(crate) const TUNING_CSV: &str = "/api/signature-tuning/v1/items/export/csv";

pub(crate) const TUNING_NDJSON: &str = "/api/signature-tuning/v1/items/export/ndjson";

pub(crate) const TUNING_ITEM: &str = "/api/signature-tuning/v1/items/{id}";

pub(crate) const TUNING_REQUESTS: &str = "/api/signature-tuning/v1/items/{id}/requests";

pub(crate) const TUNING_STATE: &str = "/api/signature-tuning/v1/items/{id}/state";

pub(crate) const TUNING_WITHDRAW: &str = "/api/signature-tuning/v1/requests/{id}";

pub(crate) const DH_DASHBOARD: &str = "/api/data-health/v1/dashboard";
pub(crate) const DH_SOURCES: &str = "/api/data-health/v1/sources";
pub(crate) const DH_SENDERS: &str = "/api/data-health/v1/senders";
pub(crate) const DH_HISTORY: &str = "/api/data-health/v1/history";
pub(crate) const DH_DIFF: &str = "/api/data-health/v1/parsers/changes/{id}/diff";
pub(crate) const DH_VERIFICATIONS: &str = "/api/data-health/v1/verifications";
pub(crate) const DH_VERIFICATION: &str = "/api/data-health/v1/verifications/{id}";
pub(crate) const DH_TUNING: &str = "/api/data-health/v1/tuning-requests";
pub(crate) const DH_TELEMETRY: &str = "/api/data-health/v1/telemetry/sources";
pub(crate) const DH_SOURCE: &str = "/api/data-health/v1/telemetry/source";
pub(crate) const DH_FIELD_HISTORY: &str = "/api/data-health/v1/telemetry/field-history";
pub(crate) const DH_FIELDS: &str = "/api/data-health/v1/telemetry/fields";
pub(crate) const AI_DH_SOURCES: &str = "/api/ai/v1/integrations/data_health/telemetry/sources";
pub(crate) const AI_DH_SOURCE: &str = "/api/ai/v1/integrations/data_health/telemetry/source";
pub(crate) const AI_DH_FIELD_HISTORY: &str =
    "/api/ai/v1/integrations/data_health/telemetry/field-history";
pub(crate) const AI_DH_FIELDS: &str = "/api/ai/v1/integrations/data_health/telemetry/fields";

pub(crate) const OTHER_PASSWORD: &str = "a different long passphrase";

/// A route with its `{...}` filled: a crash's `{id}` is a task's, which `observable` stands in for, since a
/// refusal comes before the id is looked up.
pub(crate) fn fill(route: &str, id: Uuid, observable: i64) -> String {
    if route == EMAIL_ARCHIVE {
        return format!("{EMAIL_ARCHIVE}?message_id=%3Ca%40example.com%3E");
    }
    if route == EMAIL_COPY {
        return EMAIL_COPY.replace("{sha256}", &"0".repeat(64));
    }
    if route == COMMENTS {
        return format!("{COMMENTS}?type=fqdn&value=a.example");
    }
    if route == DH_SOURCE || route == AI_DH_SOURCE {
        return format!("{route}?source_id=x");
    }
    if route == DH_FIELD_HISTORY || route == AI_DH_FIELD_HISTORY {
        return format!("{route}?source_id=x&name=y");
    }
    if route == DH_FIELDS || route == AI_DH_FIELDS {
        return format!("{route}?q=xy");
    }
    if route == EVENT_CSV {
        return format!("{EVENT_CSV}?ids=1");
    }
    if route == THREAT_TYPE || route == THREAT {
        return route
            .replace("{id}", "1")
            .replace("{malware}", "1")
            .replace("{threat_type}", "1");
    }
    if route.starts_with("/api/svs/") {
        return route
            .replace("{sha256}", &"ab".repeat(32))
            .replace("{rule_uuid}", "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f")
            .replace("{id}", &observable.to_string())
            .replace("{uuid}", &id.to_string())
            .replace("{guid}", &id.to_string())
            .replace("{run_id}", &id.to_string())
            .replace("{host}", "1")
            .replace("{format}", "csv")
            .replace("{platform}", "windows")
            .replace("{technique}", "T1059")
            .replace("{signature_uuid}", "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f");
    }
    if route.starts_with("/api/lists/") {
        return route
            .replace("{list}", TEST_LIST.name)
            .replace("{id}", &observable.to_string());
    }
    if route.starts_with("/api/crashes/")
        || route.starts_with("/api/remediation/")
        || route.starts_with("/api/file-collections/")
        || route.starts_with("/api/yara-qa/")
        || route.starts_with("/api/signature-tuning/")
        || route.starts_with("/api/cli/")
        || route == COMMENT
        || route == OBSERVED_ONE
        || route == OBSERVED_EXPIRY
    {
        return route
            .replace("{id}", &observable.to_string())
            .replace("{uuid}", &id.to_string());
    }
    route
        .replace("{id}", &id.to_string())
        .replace("{observable}", &observable.to_string())
        .replace("{detection}", &observable.to_string())
        .replace("{user}", &id.to_string())
        .replace("{key}", "theme")
        .replace("{screen}", "alerts")
        .replace("{event}", &id.to_string())
        .replace("{backend}", "fake")
        .replace("{comment}", &observable.to_string())
        .replace("{task}", "bucket_gc")
}

/// A route with `{id}` and `{user}` filled.
pub(crate) fn at(route: &str, id: impl std::fmt::Display, user: impl std::fmt::Display) -> String {
    route
        .replace("{id}", &id.to_string())
        .replace("{user}", &user.to_string())
}

/// A JSON body over the limit.
pub(crate) fn too_large() -> Send {
    Send::Bytes(format!("{{\"name\": \"{}\"}}", "x".repeat(MAX_JSON)).into_bytes())
}

pub(crate) fn scope_body(name: &str, scope: &[(&str, &str)]) -> Value {
    let scope: Vec<Value> = scope
        .iter()
        .map(|(major, minor)| json!({"major": major, "minor": minor}))
        .collect();
    json!({"name": name, "scope": scope})
}

/// A body each route would take, so a 401 or 403 is about the credential and nothing else.
pub(crate) fn good_body(route: &str) -> Send {
    match route {
        DISPOSITION => Send::Json(json!({"disposition": "FALSE_POSITIVE"})),
        ADD_DIRECTIVES => Send::Json(json!({"directives": ["crawl"]})),
        OBSERVABLES => Send::Json(json!({"type": "ipv4", "value": "198.51.100.1"})),
        BULK_OBSERVABLES => {
            Send::Json(json!({"alerts": [Uuid::nil()], "type": "ipv4", "value": "198.51.100.1"}))
        }
        OWNER => Send::Json(json!({"alerts": [Uuid::nil()], "owner": null})),
        COMMONALITIES => Send::Json(json!({"alerts": [Uuid::nil()]})),
        VERDICT => Send::Json(json!({"verdict": "fp"})),
        SUBMIT => Send::Form(form(&json!({"description": "x"}), &[])),
        LOOKUP => Send::Json(json!({"observables": [{"type": "fqdn", "value": "a.example"}]})),
        EMAIL_LOOKUP | EMAIL_DOWNLOAD => Send::Json(json!({"message_ids": ["<a@example.com>"]})),
        USERS => Send::Json(json!({"username": "refused", "password": PASSWORD})),
        USER | ME => Send::Json(json!({"display_name": "x"})),
        ENABLED => Send::Json(json!({"enabled": true})),
        RESET => Send::Json(json!({"password": PASSWORD})),
        GROUPS => Send::Json(json!({"name": "refused"})),
        GRANTS | REVOKE => Send::Json(json!({
            "holder": {"kind": "user", "id": Uuid::nil()},
            "major": "alert",
            "minor": "read",
            "effect": "allow",
        })),
        KEYS | KEY | MY_KEYS | MY_KEY => Send::Json(scope_body("refused", &[("alert", "read")])),
        MY_PASSWORD => Send::Json(json!({"current": PASSWORD, "new": OTHER_PASSWORD})),
        QA_PURGE => Send::Json(json!({"match_ids": [1]})),
        TUNING_STATE => Send::Json(json!({"state": "in_progress"})),
        COMMENTS => Send::Json(json!({"type": "fqdn", "value": "a.example", "comment": "x"})),
        COMMENT | ALERT_COMMENT => Send::Json(json!({"comment": "x"})),
        PREFERENCE => Send::Json(json!({"mode": "dark"})),
        ENCODE => Send::Json(json!({"filters": []})),
        SEARCH_ALERTS | AI_SEARCH => Send::Json(json!({"query": "docusign"})),
        SEARCH_SIMILAR | AI_SIMILAR => Send::Json(json!({"alert_uuid": Uuid::nil()})),
        AI_QUERY => Send::Json(ai_query_body(json!({}))),
        SAVED => Send::Json(json!({
            "name": "refused",
            "filters": [{"name": "Disposition", "values": ["OPEN"]}],
        })),
        SAVED_ONE => Send::Json(json!({"name": "refused"})),
        QUICK => Send::Json(json!({"ids": []})),
        EVENT_STATUS => Send::Json(json!({"status": "OPEN"})),
        THREAT_TYPES | THREAT_TYPE => Send::Json(json!({"name": "refused"})),
        THREATS => Send::Json(json!({"malware_id": 1, "threat_type_id": 1})),
        "/api/cache/v1/invalidate" => {
            Send::Json(json!({"scope": "module", "module": "rdap_analyzer"}))
        }
        COMMANDS => Send::Json(json!({"command": "--help"})),
        ENTRIES | ENTRY => Send::Json(json!({"match": "exact", "value": "refused"})),
        OBSERVED => Send::Json(json!({"type": "fqdn", "value": "refused.example"})),
        OBSERVED_EXPIRY => Send::Json(json!({"expires_on": null})),
        VALIDATE => Send::Json(json!({"compiled_hunt": {"target": "x.yaml", "assets": []}})),
        RUNS | RUNS_VALIDATE => Send::Json(json!({
            "test_guid": Uuid::nil(), "targets": [{"hostname": "refused"}], "launcher": "refused",
        })),
        RUN_EXECUTED => Send::Json(json!({"exit_code": 0})),
        RUN_COMMENTS | RUN_COMMENT => Send::Json(json!({"comment": "refused"})),
        ALERT_RELEASE | RUN_ASSOCIATE | RUN_DISASSOCIATE | RUN_REVIEW => Send::Json(json!({})),
        RUN_BULK_TAKE | RUN_BULK_CANCEL | RUN_BULK_END | RUN_BULK_CLOSE => {
            Send::Json(json!({"run_ids": [Uuid::nil()], "reason": "refused"}))
        }
        EXPECTATION => Send::Json(json!({"state": "expected"})),
        WORKLIST_RESOLUTION => Send::Json(json!({"resolution": "keep", "reason": "refused"})),
        WORKLIST_BULK => Send::Json(json!({
            "resolution": "keep", "reason": "refused",
            "rows": [{"signature_uuid": "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f", "technique": "T1059"}],
        })),
        TEST_IGNORE | GLOBAL_IGNORE | TEST_SETTINGS => Send::Json(json!({})),
        TEST_EXCLUSION => Send::Json(json!({"reason": "refused"})),
        TEST_HOSTS | TEST_HOST => Send::Json(json!({"hostname": "refused"})),
        MAINTENANCE => Send::Json(json!({"minutes": 30, "reason": "refused"})),
        TARGETS => Send::Json(json!({"observables": [{"type": "test", "value": "SUCCESS"}]})),
        REMEDIATIONS => Send::Json(json!({"action": "remove", "targets": [
            {"remediator": "test", "observable_type": "test", "observable_value": "SUCCESS"},
        ]})),
        SAMPLE_LABEL => Send::Json(json!({"verdict": "fp"})),
        DH_VERIFICATIONS => Send::Json(json!({"kind": "source", "target": "refused"})),
        DH_TUNING => Send::Json(json!({"kind": "finding", "problem_id": "x", "hunt_uuid": "x"})),
        SAMPLE_RETIREMENT | SAMPLE_FILE => Send::Json(json!({"reason": "refused"})),
        VALIDATIONS => Send::Json(validation_body(&"b".repeat(40))),
        COLLECTIONS => Send::Json(json!({
            "collector": "edr", "observable_type": "file_location", "observable_value": "h@C:\\x.exe",
        })),
        _ => Send::Nothing,
    }
}

/// Every route in the document refuses a request with no credential, a wrong one or one in another
/// scheme, and a key holding nothing, and writes nothing for any of them.
pub(crate) async fn refuses_without_a_credential_or_a_permission(
    client: &mut Client<'_>,
    id: Uuid,
    file: i64,
) {
    let nothing = key(client.stack, &[]).await;
    let before = audit_count(client.stack).await;
    let roots = root_count(client.stack).await;
    let public = public();
    assert_eq!(
        public,
        BTreeSet::from([("get".to_owned(), PING.to_owned())]),
        "only the ping takes no credential"
    );
    let routes: BTreeSet<(String, String)> = documented()
        .into_iter()
        .map(|(method, route, _)| (method, route))
        .filter(|route| !public.contains(route))
        .collect();
    assert_eq!(routes.len(), 284, "{routes:?}");
    for (method, route) in routes {
        let method: Method = method.to_uppercase().parse().expect("a method");
        let path = fill(&route, id, file);
        // a GET's body is nothing
        let send_for = |route: &str| {
            if method == Method::GET {
                Send::Nothing
            } else {
                good_body(route)
            }
        };
        let response = client
            .call(method.clone(), &route, &path, None, send_for(&route))
            .await;
        assert_eq!(response.status(), 401, "{route} without a credential");
        assert_eq!(
            response.headers()["www-authenticate"],
            "Bearer",
            "{route} says how to authenticate"
        );
        let body: Value = response.json().await.expect("an error body");
        assert_eq!(body, json!({"error": "not authenticated"}));
        for wrong in ["ace-rs-k_00000000-0000-0000-0000-000000000000_x", "x"] {
            let response = client
                .call(method.clone(), &route, &path, Some(wrong), send_for(&route))
                .await;
            assert_eq!(response.status(), 401, "{route} with {wrong}");
        }
        let response = client
            .stack
            .http
            .request(
                method.clone(),
                format!("{}{path}", client.stack.base(&route)),
            )
            .basic_auth("admin", Some("admin"))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), 401, "{route} with basic auth");
        let response = client
            .call(
                method.clone(),
                &route,
                &path,
                Some(&nothing),
                send_for(&route),
            )
            .await;
        assert_eq!(response.status(), 403, "{route} with a key holding nothing");
        let body: Value = response.json().await.expect("an error body");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("this needs ")),
            "{route}: {body}"
        );
    }
    assert_eq!(
        audit_count(client.stack).await,
        before,
        "no refusal has a row"
    );
    assert_eq!(
        root_count(client.stack).await,
        roots,
        "no refusal submitted"
    );
}

pub(crate) async fn audit_count(stack: &Stack) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("counts")
}

pub(crate) async fn root_count(stack: &Stack) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("counts")
}

/// The id of the file observable a submission made. It submits in correlation mode, which makes its
/// root an alert at once, as ace3's API does (PLAN.md decision 54).
pub(crate) async fn submitted_file(
    client: &mut Client<'_>,
    token: &str,
    bytes: &[u8],
) -> (Uuid, i64) {
    let analysis = json!({
        "description": "a file to download",
        "analysis_mode": "correlation",
        "observables": [{"type": "fqdn", "value": "evil.example.com"}],
    });
    let submitted = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(form(&analysis, &[("mail/invoice.zip", bytes)])),
            StatusCode::CREATED,
        )
        .await;
    let root: Uuid = submitted["id"]
        .as_str()
        .expect("an id")
        .parse()
        .expect("a uuid");
    let alert: bool =
        sqlx::query_scalar("SELECT alerted_at IS NOT NULL FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(client.stack.test_db.db().pool())
            .await
            .expect("the root");
    assert!(alert, "a correlation root is an alert at once");
    let observable: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'file'",
    )
    .bind(root)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the file");
    (root, observable)
}

/// A detection on a root and the result that raised it, as the orchestrator writes one.
pub(crate) async fn detection(
    stack: &Stack,
    root: Uuid,
    description: &str,
    details: Option<Value>,
) -> i64 {
    let db = stack.test_db.db().pool();
    let observable: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 ORDER BY id LIMIT 1",
    )
    .bind(root)
    .fetch_one(db)
    .await
    .expect("an observable");
    let result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'rdap_analyzer', 'test_stub', 1, '{}')
         ON CONFLICT ON CONSTRAINT results_one_per_module DO UPDATE SET details = excluded.details
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .fetch_one(db)
    .await
    .expect("a result");
    sqlx::query_scalar(
        "INSERT INTO analysis.detections
           (root_id, observable_id, result_id, description, details, queue, signature_uuid,
            signature_version, signature_family)
         VALUES ($1, $2, $3, $4, $5, 'external', 'b5a1d3f2-0000-4000-8000-000000000001', 'abc123', 'yara')
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(result)
    .bind(description)
    .bind(details)
    .fetch_one(db)
    .await
    .expect("a detection")
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

pub(crate) fn id_of(value: &Value) -> Uuid {
    value["id"]
        .as_str()
        .expect("an id")
        .parse()
        .expect("a uuid")
}

/// The names in a zip, and a function that reads one with ace3's password.
pub(crate) fn unzip(zipped: &[u8]) -> (BTreeSet<String>, impl FnMut(&str) -> Vec<u8>) {
    let mut archive = zip::ZipArchive::new(Cursor::new(zipped.to_vec())).expect("a zip");
    let names: BTreeSet<String> = archive
        .file_names()
        .map(|name| name.expect("a name").into_owned())
        .collect();
    assert!(archive.by_index(0).is_err(), "it needs the password");
    let read = move |name: &str| {
        let at = archive.index_for_name(name).expect("an entry");
        let mut entry = archive.by_index_decrypt(at, b"infected").expect("opens");
        let mut unzipped = Vec::new();
        entry.read_to_end(&mut unzipped).expect("reads");
        unzipped
    };
    (names, read)
}

/// A user holding these, with a session's token.
pub(crate) async fn session_of(stack: &Stack, name: &str, grants: &[&str]) -> (Uuid, String) {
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
    for grant in grants {
        let (major, minor) = grant.split_once(':').expect("a grant");
        stack
            .service
            .grant(
                &bootstrap(),
                &Holder::User(id),
                &PermissionPattern::new(major, minor).expect("a pattern"),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
    let session = stack
        .service
        .login(name, Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    (id.0, session.token.expose().to_owned())
}

/// A component that may read alerts, for a service call the API has no route for yet.
pub(crate) async fn bootstrap_reader(stack: &Stack) -> Actor {
    let reader = Actor::Internal {
        id: Component::new("comment-reader").expect("a valid name"),
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::Component(Component::new("comment-reader").expect("a valid name")),
            &PermissionPattern::new("alert", "read").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    reader
}

impl Client<'_> {
    /// Calls `route` and gives the status, the content type and the body as text.
    pub(crate) async fn text(
        &mut self,
        route: &str,
        path: &str,
        token: &str,
    ) -> (StatusCode, String, String) {
        let response = self
            .call(Method::GET, route, path, Some(token), Send::Nothing)
            .await;
        let status = response.status();
        let kind = response
            .headers()
            .get("content-type")
            .and_then(|kind| kind.to_str().ok())
            .unwrap_or("")
            .to_owned();
        (status, kind, response.text().await.expect("a body"))
    }
}

/// An event route with `{event}` filled.
pub(crate) fn on_event(route: &str, event: impl std::fmt::Display) -> String {
    route.replace("{event}", &event.to_string())
}

/// An event on today's date with ace3's defaults and these alerts, as `ace-service`'s tests make one.
pub(crate) async fn event_of(stack: &Stack, name: &str, alerts: &[Uuid]) -> (i64, Uuid) {
    let pool = stack.test_db.db().pool();
    let (id, uuid): (i64, Uuid) = sqlx::query_as(
        "INSERT INTO events.events
             (creation_date, name, status_id, remediation_id, type_id, vector_id, risk_level_id,
              prevention_tool_id, comment, alert_time)
         VALUES (current_date, $1, (SELECT min(id) FROM events.statuses),
                 (SELECT min(id) FROM events.remediations), (SELECT min(id) FROM events.types),
                 (SELECT min(id) FROM events.vectors),
                 (SELECT id FROM events.risk_levels ORDER BY value LIMIT 1),
                 (SELECT min(id) FROM events.prevention_tools), $1, '2026-03-04T05:06:07Z')
         RETURNING id, uuid",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("makes an event");
    for alert in alerts {
        sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
            .bind(id)
            .bind(alert)
            .execute(pool)
            .await
            .expect("adds an alert");
    }
    (id, uuid)
}

/// `good_body`'s JSON, for a route that takes one.
pub(crate) fn good_body_json(route: &str) -> Send {
    match good_body(route) {
        Send::Json(value) => Send::Json(value),
        _ => panic!("{route} takes no JSON body"),
    }
}

/// A validation request of `base` × 40 against `head`.
pub(crate) fn validation_body(head: &str) -> Value {
    json!({
        "repository": "svs_rules",
        "base_sha": "a".repeat(40),
        "head_sha": head,
        "branch": "feature",
        "pr_url": "https://git.example/pr/7",
    })
}

/// ace3's `tests/aceapi_v2/svs/test_validations.py`: a request queued then shared (202, then 200) with
/// its audit rows, bad requests, the status that names rules and never a sample, the CI key that reads only
/// the status, the list's filters, pages and exports, the detail with its report, the rows by category and
/// rule with their exports, and the selection's encrypted download and its limits, with each documented
/// status.
/// A test of the catalog, seeded as ace3's API tests seed theirs: `custom_removed` for one of the
/// repository `custom` that was removed.
pub(crate) async fn catalog_test(
    stack: &Stack,
    n: u128,
    technique: &str,
    name: &str,
    platforms: &[&str],
    executor: &str,
    custom_removed: bool,
) {
    let (repository, removed) = if custom_removed {
        ("custom", true)
    } else {
        ("atomic-red-team", false)
    };
    sqlx::query(
        "INSERT INTO svs.catalog_tests
             (guid, repository, technique, technique_name, name, description, platforms, executor, test,
              content_hash, commit, path, removed_at)
         VALUES ($1, $2, $3, $3 || ' name', $4, $4 || ' does a thing', $5, $6,
                 jsonb_build_object('name', $4, 'executor',
                                    jsonb_build_object('name', $6, 'command', 'whoami')),
                 repeat('0', 64), repeat('a', 40), 'atomics/' || $3 || '/' || $3 || '.yaml',
                 CASE WHEN $7 THEN now() END)",
    )
    .bind(catalog_guid(n))
    .bind(repository)
    .bind(technique)
    .bind(name)
    .bind(platforms.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>())
    .bind(executor)
    .bind(removed)
    .execute(stack.test_db.db().pool())
    .await
    .expect("seeds a test");
}

pub(crate) fn catalog_guid(n: u128) -> Uuid {
    Uuid::from_u128((n << 96) | 0x0000_4000_8000_0000_0000_0000)
}

/// A request with headers, which `Client::call` doesn't send; seen as its calls are.
pub(crate) async fn with_headers(
    client: &mut Client<'_>,
    method: Method,
    route: &str,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut request = client
        .stack
        .http
        .request(method.clone(), format!("{}{path}", client.stack.url))
        .bearer_auth(token)
        .json(&body);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.expect("answered");
    let status = response.status();
    client.seen.insert((
        method.as_str().to_lowercase(),
        route.to_owned(),
        status.as_u16(),
    ));
    let text = response.text().await.expect("a body");
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// A query's body for a windowed backend, the last hour, with `more` over it.
pub(crate) fn ai_query_body(more: Value) -> Value {
    let end = chrono::Utc::now();
    let mut body = json!({
        "query": "search something",
        "start_time": (end - chrono::TimeDelta::hours(1)).to_rfc3339(),
        "end_time": end.to_rfc3339(),
    });
    for (key, value) in more.as_object().expect("an object") {
        body[key] = value.clone();
    }
    body
}
