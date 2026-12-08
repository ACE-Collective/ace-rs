//! End-to-end integration tests for PLAN.md 8.9: every Lambda handler entry point (parsers,
//! lookups, sandbox tools, phishkit, YARA, and remediation actions + GUI/RTR commands) run against
//! a simulated AWS Lambda Runtime API (`2018-06-01`), verifying partial batch failure reporting in
//! `batchItemFailures` and duplicate SQS delivery idempotency.

use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ace_core::actions::{ActionCatalog, NewRemediation};
use ace_core::bucket::{ALERT_FILES, Hold};
use ace_core::commands::{self, NewCommand};
use ace_core::eligibility::Catalog;
use ace_core::modes::Modes;
use ace_core::queue;
use ace_core::rulesets::{SignatureRepo, build_new};
use ace_core::scans::ScanRowState;
use ace_core::task_token::TaskTokenKey;
use ace_core::tree::{self, NewRoot, upsert_observable};
use ace_mod_scanners::PhishkitAnalyzer;
use ace_pool::ContainmentMode;
use ace_pool::actions::{Handler, Handlers};
use ace_pool::client::LeaseClient;
use ace_pool::commands::CommandConfig;
use ace_pool::lambda::{
    ActionLambdaHandler, LambdaRuntimeClient, LookupLambdaHandler, ParserLambdaHandler,
    ScannerLambdaHandler, SqsBatchResponse, SqsEvent, SqsRecord, run_sqs_loop,
};
use ace_pool::modules::{Entry, Modules, ModulesHandle};
use ace_pool::rulesets::{RulesetWatcher, publish_bytes};
use ace_pool::scanners::{LocalProcessBackend, ScannerPoolConfig};
use ace_pool::supervisor::{SupervisorConfig, user_ids};
use ace_pool::testing;
use ace_pool::tools::ToolTable;
use ace_results::{NewObservable, ObservableKind, Sha256};
use ace_sdk::actions::{ActionKind, ActionSpec, Remediator as _, TestRemediator};
use ace_sdk::scanners::PHISHKIT;
use ace_sdk::wire::{DeliveryInput, DeliveryMessage};
use ace_sdk::{Manifest, Module as _, Secrets};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::common::{self, Core};

const TEST_POOL: &str = env!("CARGO_BIN_EXE_test-pool");

// ---- Simulated AWS Lambda Runtime API (`2018-06-01`) ----

#[derive(Default)]
struct RuntimeState {
    next_queue: VecDeque<QueuedInvocation>,
    responses: Vec<(String, Value)>,
    errors: Vec<(String, String, String)>,
    init_errors: Vec<(String, String)>,
}

struct QueuedInvocation {
    request_id: String,
    payload: Vec<u8>,
    trace_id: Option<String>,
}

struct SimulatedRuntime {
    endpoint: String,
    state: Arc<Mutex<RuntimeState>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for SimulatedRuntime {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl SimulatedRuntime {
    async fn start(invocations: Vec<QueuedInvocation>) -> Self {
        let state = Arc::new(Mutex::new(RuntimeState {
            next_queue: invocations.into(),
            ..Default::default()
        }));
        let router = Router::new()
            .route(
                "/2018-06-01/runtime/invocation/next",
                get(sim_next_invocation),
            )
            .route(
                "/2018-06-01/runtime/invocation/{id}/response",
                post(sim_post_response),
            )
            .route(
                "/2018-06-01/runtime/invocation/{id}/error",
                post(sim_post_error),
            )
            .route("/2018-06-01/runtime/init/error", post(sim_post_init_error))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds simulated Lambda Runtime API");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                eprintln!("simulated Lambda Runtime API ended: {e}");
            }
        });
        Self {
            endpoint: format!("127.0.0.1:{}", addr.port()),
            state,
            server,
        }
    }

    fn client(&self) -> LambdaRuntimeClient {
        LambdaRuntimeClient::new(&self.endpoint).expect("runtime client")
    }

    fn sqs_response(&self, request_id: &str) -> SqsBatchResponse {
        let state = self.state.lock().expect("lock");
        let (_, body) = state
            .responses
            .iter()
            .find(|(id, _)| id == request_id)
            .unwrap_or_else(|| {
                panic!(
                    "no response posted for {request_id}; responses={:?}, errors={:?}",
                    state.responses, state.errors
                )
            });
        serde_json::from_value(body.clone()).expect("SqsBatchResponse JSON")
    }
}

async fn sim_next_invocation(
    State(state): State<Arc<Mutex<RuntimeState>>>,
) -> Result<(HeaderMap, Vec<u8>), StatusCode> {
    let next = state.lock().expect("lock").next_queue.pop_front();
    let Some(inv) = next else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let deadline_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("epoch")
        .as_millis() as u64
        + 60_000;
    let mut headers = HeaderMap::new();
    headers.insert(
        "lambda-runtime-aws-request-id",
        HeaderValue::from_str(&inv.request_id).expect("req id header"),
    );
    headers.insert(
        "lambda-runtime-deadline-ms",
        HeaderValue::from_str(&deadline_ms.to_string()).expect("deadline header"),
    );
    if let Some(trace) = inv.trace_id {
        headers.insert(
            "lambda-runtime-trace-id",
            HeaderValue::from_str(&trace).expect("trace header"),
        );
    }
    Ok((headers, inv.payload))
}

async fn sim_post_response(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> StatusCode {
    state.lock().expect("lock").responses.push((id, body));
    StatusCode::ACCEPTED
}

async fn sim_post_error(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let error_type = headers
        .get("lambda-runtime-function-error-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let error_msg = body["errorMessage"].as_str().unwrap_or("").to_owned();
    state
        .lock()
        .expect("lock")
        .errors
        .push((id, error_type, error_msg));
    StatusCode::ACCEPTED
}

async fn sim_post_init_error(
    State(state): State<Arc<Mutex<RuntimeState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let error_type = headers
        .get("lambda-runtime-function-error-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let error_msg = body["errorMessage"].as_str().unwrap_or("").to_owned();
    state
        .lock()
        .expect("lock")
        .init_errors
        .push((error_type, error_msg));
    StatusCode::ACCEPTED
}

fn sqs_record(message_id: &str, msg: &DeliveryMessage) -> SqsRecord {
    SqsRecord {
        message_id: message_id.to_owned(),
        body: serde_json::to_string(msg).expect("serialize delivery message"),
        attributes: BTreeMap::new(),
        message_attributes: BTreeMap::new(),
    }
}

fn sqs_invocation(request_id: &str, records: Vec<SqsRecord>) -> QueuedInvocation {
    QueuedInvocation {
        request_id: request_id.to_owned(),
        payload: serde_json::to_vec(&SqsEvent { records }).expect("serialize SqsEvent"),
        trace_id: Some(
            "Root=1-67890abc-111111111111111111111111;Parent=2222222222222222;Sampled=1".to_owned(),
        ),
    }
}

fn failed_ids(resp: &SqsBatchResponse) -> Vec<&str> {
    resp.batch_item_failures
        .iter()
        .map(|f| f.item_identifier.as_str())
        .collect()
}

fn assert_dir_empty(dir: &Path) {
    let entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    assert!(
        entries.is_empty(),
        "expected {} to be wiped empty, found {:?}",
        dir.display(),
        entries
    );
}

async fn enqueue_file_task(
    core: &Core,
    module: &str,
    name: &str,
    bytes: &[u8],
) -> (Uuid, i64, Sha256) {
    let spooled = core.bucket.store().spool_bytes(bytes).await.expect("spool");
    let sha256 = spooled.sha256;
    let root = NewRoot::new("analysis");
    let hold = Hold::root(root.id);
    let mut tx = core.test_db.db().begin().await.expect("tx");
    tree::create_root(&mut tx, &root).await.expect("root");
    core.bucket
        .put_in(&mut tx, ALERT_FILES, &spooled, Some(&hold))
        .await
        .expect("put");
    let obs = upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::File, sha256.to_hex()),
    )
    .await
    .expect("obs")
    .id;
    tree::add_file(&mut tx, root.id, obs, name, &[])
        .await
        .expect("add file");
    let task = queue::enqueue(&mut tx, root.id, obs, module)
        .await
        .expect("enqueue")
        .expect("task id");
    tx.commit().await.expect("commit");
    (root.id, task.0, sha256)
}

async fn task_state(core: &Core, id: i64) -> String {
    sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
        .bind(id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads task state")
}

// ---- 1. Parsers Lambda handler ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parsers_lambda_handler_runs_batch_and_reports_only_failed_items() {
    let token_key = TaskTokenKey::new([0x55; 32]);
    let core = Core::start_configured(
        Catalog::new(testing::test_manifests()),
        Modes::ace3(),
        &["test_lambda_probe"],
        Duration::from_secs(30),
        |cfg| {
            cfg.task_token_key(token_key.clone())
                .task_token_ttl(Duration::from_secs(300))
        },
    )
    .await;

    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let user = user_ids("ace-rs-task").expect("ace-rs-task user");

    let bytes1 = b"parser batch item one";
    let (root1, task1, sha1) =
        enqueue_file_task(&core, "test_lambda_probe", "one.bin", bytes1).await;
    let (root2, task2, _) = enqueue_file_task(
        &core,
        "test_lambda_probe",
        "two.bin",
        b"parser batch item two",
    )
    .await;

    let dispatch1 = token_key.issue_dispatch(task1, "test", Duration::from_secs(300));
    let good_msg = DeliveryMessage::Task {
        id: task1,
        root_id: root1,
        module: "test_lambda_probe".to_owned(),
        report_token: Some(dispatch1.clone()),
        input: Some(DeliveryInput::Inline {
            sha256: sha1,
            size: bytes1.len() as u64,
            data_base64: BASE64_STANDARD.encode(bytes1),
        }),
    };
    let bad_token_msg = DeliveryMessage::Task {
        id: task2,
        root_id: root2,
        module: "test_lambda_probe".to_owned(),
        report_token: Some("ace_task_v1.bogus.token".to_owned()),
        input: None,
    };

    let malformed_record = SqsRecord {
        message_id: "msg-malformed".to_owned(),
        body: "{not-json".to_owned(),
        ..Default::default()
    };
    let batch = sqs_invocation(
        "req-parsers-1",
        vec![
            sqs_record("msg-ok-1", &good_msg),
            sqs_record("msg-dup-1", &good_msg),
            sqs_record("msg-bad-token", &bad_token_msg),
            malformed_record,
        ],
    );
    // Also queue a malformed SQS event to verify `/invocation/{id}/error` reporting.
    let bad_event = QueuedInvocation {
        request_id: "req-parsers-bad-event".to_owned(),
        payload: b"not-json".to_vec(),
        trace_id: None,
    };

    let sim = SimulatedRuntime::start(vec![batch, bad_event]).await;
    let modules = ModulesHandle::new(testing::modules(&json!({})).expect("modules"));
    let config = SupervisorConfig {
        program: TEST_POOL.into(),
        args: vec!["task".to_owned()],
        user: Some(user),
        concurrency: 1,
        read_paths: Vec::new(),
        tools: Arc::new(ToolTable::default()),
        tool_args: Vec::new(),
        cache_probes: Arc::new(ace_pool::cache::Probes::default()),
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(tmp.path().to_path_buf()),
    };
    // Empty pool token proves parser Lambda relies exclusively on per-task dispatch/report tokens.
    let client = LeaseClient::new(&core.url, "", "parsers-lambda-1").expect("client");
    let handler = ParserLambdaHandler::new(client, modules, config);

    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(2)).await;
    assert_eq!(stats.invocations, 2);
    assert_eq!(stats.records, 4);
    assert_eq!(stats.failures, 2);
    assert_eq!(stats.runtime_errors, 1);

    let resp = sim.sqs_response("req-parsers-1");
    assert_eq!(failed_ids(&resp), vec!["msg-bad-token", "msg-malformed"]);
    assert_eq!(task_state(&core, task1).await, "done");
    assert_eq!(task_state(&core, task2).await, "queued");
    assert_dir_empty(tmp.path());

    let errors = &sim.state.lock().expect("lock").errors;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, "req-parsers-bad-event");
    assert_eq!(errors[0].1, "InvalidSqsEvent");
}

// ---- 2. Lookups Lambda handler (concurrent batch) ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookups_lambda_handler_runs_batch_concurrently_and_reports_only_failed_items() {
    let core = Core::start(
        testing::test_manifests(),
        &["test_counted"],
        Duration::from_secs(30),
    )
    .await;

    let mut ids = Vec::new();
    for i in 0..3 {
        let root = NewRoot::new("analysis");
        let mut tx = core.test_db.db().begin().await.expect("tx");
        tree::create_root(&mut tx, &root).await.expect("root");
        let obs = upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, format!("host-{i}.example.test")),
        )
        .await
        .expect("obs")
        .id;
        let task = queue::enqueue(&mut tx, root.id, obs, "test_counted")
            .await
            .expect("enqueue")
            .expect("task");
        tx.commit().await.expect("commit");
        ids.push((root.id, task.0));
    }

    let records = vec![
        sqs_record(
            "l-1",
            &DeliveryMessage::Task {
                id: ids[0].1,
                root_id: ids[0].0,
                module: "test_counted".to_owned(),
                report_token: None,
                input: None,
            },
        ),
        sqs_record(
            "l-2",
            &DeliveryMessage::Task {
                id: ids[1].1,
                root_id: ids[1].0,
                module: "test_counted".to_owned(),
                report_token: None,
                input: None,
            },
        ),
        sqs_record(
            "l-3",
            &DeliveryMessage::Task {
                id: ids[2].1,
                root_id: ids[2].0,
                module: "test_counted".to_owned(),
                report_token: None,
                input: None,
            },
        ),
        sqs_record("l-wrong-variant", &DeliveryMessage::Command { id: 999 }),
    ];

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-lookups-1", records)]).await;
    let client = LeaseClient::new(&core.url, common::TOKEN, "lookups-lambda-1").expect("client");
    let modules = ModulesHandle::new(testing::modules(&json!({})).expect("modules"));
    let handler = LookupLambdaHandler::new(client, modules, 10);

    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.invocations, 1);
    assert_eq!(stats.failures, 1);

    let resp = sim.sqs_response("req-lookups-1");
    assert_eq!(failed_ids(&resp), vec!["l-wrong-variant"]);
    for (_, task_id) in ids {
        let (state, err): (String, Option<String>) =
            sqlx::query_as("SELECT state::text, error FROM queue.tasks WHERE id = $1")
                .bind(task_id)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("reads yara task");
        assert_eq!(state, "done", "yara task error: {err:?}");
    }
}

/// Regression test (PLAN.md 8.7 / 8.11): Lookup Lambdas hold their pool token so modules can call
/// core reads (`/api/worker/v1/tasks/{id}/reads/{read}`), which intentionally reject per-task
/// dispatch tokens. Even when `SqsDispatcher` attaches a per-task `report_token` to the SQS
/// message, `LookupLambdaHandler` must keep its pool token so core reads succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_lambda_keeps_pool_token_for_core_reads_when_sqs_carries_task_token() {
    let token_key = TaskTokenKey::new([0x77; 32]);
    let core = Core::start_configured(
        Catalog::new(vec![Manifest::lookup::<ace_mod_tag::UserDefinedTagging>()]),
        Modes::ace3(),
        &[ace_mod_tag::UserDefinedTagging::NAME],
        Duration::from_secs(30),
        |cfg| {
            cfg.task_token_key(token_key.clone())
                .task_token_ttl(Duration::from_secs(300))
        },
    )
    .await;

    sqlx::query("INSERT INTO analysis.observable_tags (type, value, tag) VALUES ($1, $2, $3)")
        .bind("email_address")
        .bind("alice@example.com")
        .bind("vip")
        .execute(core.test_db.db().pool())
        .await
        .expect("seed tag");

    let root = NewRoot::new("analysis");
    let mut tx = core.test_db.db().begin().await.expect("tx");
    tree::create_root(&mut tx, &root).await.expect("root");
    let obs = upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::EmailAddress, "alice@example.com"),
    )
    .await
    .expect("obs")
    .id;
    let task_id = queue::enqueue(&mut tx, root.id, obs, ace_mod_tag::UserDefinedTagging::NAME)
        .await
        .expect("enqueue")
        .expect("task")
        .0;
    tx.commit().await.expect("commit");

    let dispatch = token_key.issue_dispatch(task_id, "test", Duration::from_secs(300));
    let records = vec![sqs_record(
        "read-1",
        &DeliveryMessage::Task {
            id: task_id,
            root_id: root.id,
            module: ace_mod_tag::UserDefinedTagging::NAME.to_owned(),
            report_token: Some(dispatch),
            input: None,
        },
    )];

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-lookups-read", records)]).await;
    let client =
        LeaseClient::new(&core.url, common::TOKEN, "lookups-lambda-reads").expect("client");
    let modules = ModulesHandle::new(Modules::new().with_lookup(
        Entry::<ace_mod_tag::UserDefinedTagging>::lookup(None, &Secrets::new()).expect("build"),
    ));
    let handler = LookupLambdaHandler::new(client, modules, 4);

    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.failures, 0);

    let (state, err): (String, Option<String>) =
        sqlx::query_as("SELECT state::text, error FROM queue.tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads lookup task");
    assert_eq!(state, "done", "lookup read task failed: {err:?}");
    let tags: Vec<String> =
        sqlx::query_scalar("SELECT tags FROM analysis.observables WHERE root_id = $1 AND id = $2")
            .bind(root.id)
            .bind(obs.0)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("observable tags");
    assert_eq!(tags, vec!["vip".to_owned()]);
}

// ---- 3. Sandbox tools Lambda handler (ContainmentMode::Lambda, no Landlock/seccomp) ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sandbox_lambda_handler_runs_tool_under_lambda_mode_and_reports_only_failed_items() {
    let core = Core::start(
        testing::test_manifests(),
        &["test_runs_tool"],
        Duration::from_secs(30),
    )
    .await;

    let tmp = tempfile::tempdir().expect("sandbox tmp");
    let tool_dir = tempfile::tempdir().expect("tool script dir");
    let tool_script = tool_dir.path().join("echo-tool.sh");
    std::fs::write(
        &tool_script,
        "#!/bin/sh\necho \"lambda-tool-ran:$1\"\nprintf 'artifact' > out\n",
    )
    .expect("write tool");
    std::fs::set_permissions(&tool_script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let (root, task_id, _) =
        enqueue_file_task(&core, "test_runs_tool", "args.txt", b"hello-sandbox\n").await;

    let records = vec![
        sqs_record(
            "sb-ok",
            &DeliveryMessage::Task {
                id: task_id,
                root_id: root,
                module: "test_runs_tool".to_owned(),
                report_token: None,
                input: None,
            },
        ),
        sqs_record("sb-bad-variant", &DeliveryMessage::Command { id: 42 }),
    ];

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-sandbox-1", records)]).await;
    let tool_spec = testing::test_tool("test-tool".to_owned(), tool_script.display().to_string());
    let tools =
        Arc::new(ToolTable::resolve(std::slice::from_ref(&tool_spec)).expect("resolve tool"));
    let modules = ModulesHandle::new(
        testing::modules(&json!({}))
            .expect("modules")
            .with_tools(std::slice::from_ref(&tool_spec)),
    );
    let config = SupervisorConfig {
        program: TEST_POOL.into(),
        args: vec!["task".to_owned()],
        user: None,
        concurrency: 1,
        read_paths: Vec::new(),
        tools,
        tool_args: Vec::new(),
        cache_probes: Arc::new(ace_pool::cache::Probes::default()),
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(tmp.path().to_path_buf()),
    };
    let client = LeaseClient::new(&core.url, common::TOKEN, "sandbox-lambda-1").expect("client");
    let handler = ParserLambdaHandler::new(client, modules, config);

    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.failures, 1);

    let resp = sim.sqs_response("req-sandbox-1");
    assert_eq!(failed_ids(&resp), vec!["sb-bad-variant"]);
    let (state, err): (String, Option<String>) =
        sqlx::query_as("SELECT state::text, error FROM queue.tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads yara task");
    assert_eq!(state, "done", "yara task error: {err:?}");
    let details: Value = sqlx::query_scalar(
        "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'test_runs_tool'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("sandbox result");
    let note = details["note"].as_str().unwrap_or("");
    assert!(
        note.contains("exited 0")
            && note.contains("lambda-tool-ran:hello-sandbox")
            && note.contains("\"out\""),
        "unexpected sandbox tool note: {note}"
    );
    assert_dir_empty(tmp.path());
}

// ---- 4. Phishkit scanner Lambda handler (Docker-free LocalProcessBackend) ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phishkit_lambda_handler_runs_scan_without_docker_and_reports_only_failed_items() {
    let core = Core::start(
        vec![Manifest::parser::<PhishkitAnalyzer>()],
        &[PhishkitAnalyzer::NAME, "@scan/phishkit"],
        Duration::from_secs(30),
    )
    .await;

    // Submit a URL observable with crawl directive and run PhishkitAnalyzer's first pass to queue the scan.
    let db = core.test_db.db();
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("tx");
    tree::create_root(&mut tx, &root).await.expect("root");
    let mut obs = NewObservable::new(ObservableKind::Url, "https://phish-lambda.example/login");
    obs.directives.push("crawl".to_owned());
    upsert_observable(&mut tx, root.id, &obs)
        .await
        .expect("url obs");
    core.orchestrator
        .start(&mut tx, root.id)
        .await
        .expect("start");
    tx.commit().await.expect("commit");

    let parser_client = LeaseClient::new(&core.url, common::TOKEN, "parser").expect("client");
    let first_task = parser_client
        .lease(&[PhishkitAnalyzer::NAME.to_owned()], common::LEASE_WAIT)
        .await
        .expect("lease")
        .expect("phishkit task");
    let phishkit_mods = Arc::new(
        Modules::new().with_parser(
            Entry::<PhishkitAnalyzer>::parser(Some(&json!({"proxy": false})), &Secrets::new())
                .expect("build phishkit"),
        ),
    );
    let _ = ace_pool::run::run_in_process(
        &parser_client,
        &phishkit_mods,
        first_task,
        &CancellationToken::new(),
    )
    .await
    .expect("first pass queues scan");

    let scan_id: i64 = sqlx::query_scalar("SELECT id FROM queue.scans WHERE root_id = $1")
        .bind(root.id)
        .fetch_one(db.pool())
        .await
        .expect("scan row");

    let scan_msg = DeliveryMessage::Scan {
        id: scan_id,
        root_id: root.id,
        scanner: PHISHKIT.name.to_owned(),
    };
    let records = vec![
        sqs_record("pk-ok", &scan_msg),
        sqs_record("pk-dup", &scan_msg),
        SqsRecord {
            message_id: "pk-bad-json".to_owned(),
            body: "broken".to_owned(),
            ..Default::default()
        },
    ];

    let wipe_dir = tempfile::tempdir().expect("wipe dir");
    let fake_scanner = r#"
out=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
mkdir -p "$out"
printf '<html><body>ok</body></html>' > "$out/dom.html"
printf '[{"url":"https://phish-lambda.example/login","status":200,"headers":{"content-type":"text/html"}}]' > "$out/requests.json"
printf '\211PNG\r\n\032\nFAKE' > "$out/screenshot.png"
echo "done"
"#;
    let backend = Arc::new(
        LocalProcessBackend::new()
            .with_command(vec![
                "/bin/sh".into(),
                "-c".into(),
                fake_scanner.into(),
                "fake-phishkit".into(),
            ])
            .with_image_id("sha256:lambda-phishkit")
            .with_wipe_tmp_dir(wipe_dir.path()),
    );
    let config = ScannerPoolConfig::new("aws-lambda", "lambda-1", &[PHISHKIT], &|_| None);
    let scan_client =
        LeaseClient::new(&core.url, common::TOKEN, "phishkit-lambda-1").expect("client");
    let handler = ScannerLambdaHandler::new(scan_client, backend, config);

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-phishkit-1", records)]).await;
    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.failures, 1);

    let resp = sim.sqs_response("req-phishkit-1");
    assert_eq!(failed_ids(&resp), vec!["pk-bad-json"]);
    assert_dir_empty(wipe_dir.path());

    let scans = ace_core::scans::for_root(db, root.id).await.expect("scans");
    assert_eq!(scans[0].state, ScanRowState::Completed);

    // Second PhishkitAnalyzer pass reads the archive produced by the Lambda handler.
    let second_task = parser_client
        .lease(&[PhishkitAnalyzer::NAME.to_owned()], common::LEASE_WAIT)
        .await
        .expect("lease second")
        .expect("second phishkit task");
    let end = ace_pool::run::run_in_process(
        &parser_client,
        &phishkit_mods,
        second_task,
        &CancellationToken::new(),
    )
    .await
    .expect("second pass");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
        "{end:?}"
    );
}

// ---- 5. YARA Lambda handler (cold-start ruleset load + preserved ruleset across wipes) ----

fn git_cmd(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=ace-rs test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn yara_lambda_handler_loads_ruleset_at_cold_start_and_preserves_cache_across_tmp_wipe() {
    let core = Core::start(
        vec![ace_mod_yara::MANIFEST],
        &["yara_scanner_v3_4"],
        Duration::from_secs(30),
    )
    .await;

    // Build and publish a real compiled YARA ruleset to the core's bucket.
    let repo_dir = tempfile::tempdir().expect("sig repo");
    git_cmd(repo_dir.path(), &["init", "-q"]);
    std::fs::create_dir_all(repo_dir.path().join("yara/lambda")).expect("yara dir");
    std::fs::write(
        repo_dir.path().join("yara/lambda/test.yar"),
        r#"rule lambda_hit { strings: $m = "LAMBDA_YARA_MARKER" condition: $m }"#,
    )
    .expect("write rule");
    git_cmd(repo_dir.path(), &["add", "."]);
    git_cmd(repo_dir.path(), &["commit", "-q", "-m", "init"]);
    let repo = SignatureRepo::new(repo_dir.path().to_path_buf());
    let built = build_new(core.test_db.db(), &core.bucket, &repo)
        .await
        .expect("build ruleset")
        .expect("new ruleset");

    // Cold-start load via RulesetWatcher (core presigned S3 URL) into a dedicated ruleset dir,
    // separate from the wiped task tmp dir so warm Lambdas keep the compiled ruleset.
    let ruleset_dir = tempfile::tempdir().expect("ruleset dir");
    let task_tmp_dir = tempfile::tempdir().expect("task tmp dir");
    let client = LeaseClient::new(&core.url, common::TOKEN, "yara-lambda-1").expect("client");
    let watcher = RulesetWatcher::new(
        client.clone(),
        ruleset_dir.path(),
        Arc::new(|path| ace_mod_yara::check_ruleset(path).map_err(|e| e.to_string())),
    )
    .prepare(Arc::new(|generation| {
        ace_mod_yara::prepare_ruleset(generation).map_err(|e| e.to_string())
    }));
    let loaded_gen = watcher
        .refresh()
        .await
        .expect("cold-start ruleset refresh")
        .expect("ruleset generation");
    assert_eq!(loaded_gen.info.key, built.key.to_hex());

    // Also verify direct-from-bytes S3 cold-start publication (`rulesets::publish_bytes`).
    let s3_dir = tempfile::tempdir().expect("s3 ruleset dir");
    let raw_bytes = std::fs::read(loaded_gen.data()).expect("read compiled ruleset");
    let s3_gen = publish_bytes(
        s3_dir.path(),
        "s3v1",
        &raw_bytes,
        Arc::new(|path| ace_mod_yara::check_ruleset(path).map_err(|e| e.to_string())),
        None,
    )
    .await
    .expect("publish_bytes");
    assert_eq!(s3_gen.info.key, built.key.to_hex());

    let (root, task_id, _) = enqueue_file_task(
        &core,
        "yara_scanner_v3_4",
        "suspect.bin",
        b"prefix LAMBDA_YARA_MARKER suffix",
    )
    .await;

    let records = vec![
        sqs_record(
            "yara-ok",
            &DeliveryMessage::Task {
                id: task_id,
                root_id: root,
                module: "yara_scanner_v3_4".to_owned(),
                report_token: None,
                input: None,
            },
        ),
        SqsRecord {
            message_id: "yara-bad".to_owned(),
            body: "invalid".to_owned(),
            ..Default::default()
        },
    ];

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-yara-1", records)]).await;
    let modules = ModulesHandle::new(
        testing::modules(&json!({
            "yara_scanner_v3_4": {"rulesets": ruleset_dir.path().display().to_string()}
        }))
        .expect("yara modules"),
    );
    let config = SupervisorConfig {
        program: TEST_POOL.into(),
        args: vec!["task".to_owned()],
        user: None,
        concurrency: 1,
        read_paths: Vec::new(),
        tools: Arc::new(ToolTable::default()),
        tool_args: Vec::new(),
        cache_probes: Arc::new(ace_pool::cache::Probes::default()),
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(task_tmp_dir.path().to_path_buf()),
    };
    let handler = ParserLambdaHandler::new(client, modules, config);

    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.failures, 1);

    let resp = sim.sqs_response("req-yara-1");
    assert_eq!(failed_ids(&resp), vec!["yara-bad"]);
    let (state, err): (String, Option<String>) =
        sqlx::query_as("SELECT state::text, error FROM queue.tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads yara task");
    assert_eq!(state, "done", "yara task error: {err:?}");
    let details: Value = sqlx::query_scalar(
        "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'yara_scanner_v3_4'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("yara result");
    let hits = details["scan_results"].as_array().expect("scan_results");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["rule"], "lambda_hit");

    // Task scratch dir is wiped empty while the compiled ruleset remains cached for warm reuse.
    assert_dir_empty(task_tmp_dir.path());
    assert!(
        ace_sdk::generation::current(ruleset_dir.path())
            .expect("read current")
            .is_some()
    );
}

// ---- 6. Actions and GUI/RTR Commands Lambda handler ----

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn actions_and_commands_lambda_handler_runs_both_and_reports_only_failed_items() {
    let spec: &'static ActionSpec = TestRemediator.spec();
    let catalog = ActionCatalog::new(&[spec]).expect("catalog");
    let catalog_for_core = catalog.clone();
    let entry = spec.pool_entry();
    let core = Core::start_configured(
        Catalog::new([]),
        Modes::ace3(),
        &[entry.as_str()],
        Duration::from_secs(30),
        move |cfg| cfg.actions(catalog_for_core),
    )
    .await;

    let db = core.test_db.db();
    let root = NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("tx");
    tree::create_root(&mut tx, &root).await.expect("root");
    let actor = json!({"kind": "user", "id": "analyst"});
    let action_id = ace_core::actions::queue_remediation(
        &mut tx,
        &catalog,
        &NewRemediation {
            handler: spec.name,
            observable_type: "test",
            observable_value: "SUCCESS",
            action: ace_sdk::actions::RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queue action");
    let argv = vec!["echo".to_owned(), "hello-lambda-cmd".to_owned()];
    let command_id = commands::enqueue(
        &mut tx,
        &NewCommand {
            argv: &argv,
            command: "echo hello-lambda-cmd",
            timeout_seconds: 30,
            started_by: &actor,
            user_id: None,
            username: "analyst",
        },
    )
    .await
    .expect("queue command");
    tx.commit().await.expect("commit");

    let action_msg = DeliveryMessage::Action {
        id: action_id,
        action_kind: ActionKind::Remediation.as_str().to_owned(),
        handler: spec.name.to_owned(),
    };
    let cmd_msg = DeliveryMessage::Command { id: command_id };
    let records = vec![
        sqs_record("act-ok", &action_msg),
        sqs_record("cmd-ok", &cmd_msg),
        sqs_record("cmd-dup", &cmd_msg),
        sqs_record(
            "act-wrong-variant",
            &DeliveryMessage::Task {
                id: 1,
                root_id: root.id,
                module: "x".to_owned(),
                report_token: None,
                input: None,
            },
        ),
    ];

    let handlers = Arc::new(
        Handlers::new()
            .with(Handler::Remediator(Arc::new(TestRemediator)))
            .expect("handlers"),
    );
    let mut cmd_config = CommandConfig::new(TEST_POOL.into(), vec!["command".to_owned()], None);
    cmd_config.containment = ContainmentMode::Lambda;
    let client = LeaseClient::new(&core.url, common::TOKEN, "actions-lambda-1").expect("client");
    let handler = ActionLambdaHandler::new(client, handlers).with_commands(cmd_config);

    let sim = SimulatedRuntime::start(vec![sqs_invocation("req-actions-1", records)]).await;
    let stats = run_sqs_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
    assert_eq!(stats.failures, 1);

    let resp = sim.sqs_response("req-actions-1");
    assert_eq!(failed_ids(&resp), vec!["act-wrong-variant"]);

    let (action_status, action_result): (String, Option<String>) =
        sqlx::query_as("SELECT status, result FROM queue.actions WHERE id = $1")
            .bind(action_id)
            .fetch_one(db.pool())
            .await
            .expect("reads action");
    assert_eq!(action_status, "COMPLETED");
    assert_eq!(action_result.as_deref(), Some("SUCCESS"));

    let (cmd_state, cmd_exit, cmd_output): (String, Option<i32>, String) =
        sqlx::query_as("SELECT state::text, exit_code, output FROM queue.commands WHERE id = $1")
            .bind(command_id)
            .fetch_one(db.pool())
            .await
            .expect("reads command");
    assert_eq!(cmd_state, "completed");
    assert_eq!(cmd_exit, Some(0));
    assert_eq!(cmd_output.trim(), "hello-lambda-cmd");
}
