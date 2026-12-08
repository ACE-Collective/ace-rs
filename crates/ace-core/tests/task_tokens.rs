//! Integration tests for per-task report/dispatch tokens and inline vs. presigned SQS task
//! inputs (PLAN.md 8.7, 0007 *Containment*).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_core::api::{Api, ApiConfig, PoolAccess, WORKER_HEADER};
use ace_core::bucket::{ALERT_FILES, Bucket, BucketSettings, Hold};
use ace_core::eligibility::Catalog;
use ace_core::modes::Modes;
use ace_core::orchestrator::Orchestrator;
use ace_core::queue;
use ace_core::sqs::{DeliveryInput, DeliveryMessage, SqsDispatcher, SqsQueues, SqsSettings};
use ace_core::task_token::{TaskTokenClaims, TaskTokenKey};
use ace_core::testing::TestDb;
use ace_core::tree::{self, NewRoot, upsert_observable};
use ace_results::{NewObservable, ObservableKind, Sha256};
use ace_sdk::wire::{LeaseRequest, LeasedTask, TaskEnd, UploadRequest, paths};
use ace_store::aws::Access;
use ace_store::{BucketConfig, NodeCache, Store};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::{root_with, stubs};

struct StubParser;

impl ace_sdk::Module for StubParser {
    const NAME: &'static str = "test_parser";
    const INPUTS: &'static [ObservableKind] = ObservableKind::BUILTIN;
    type Output = stubs::StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ace_sdk::ModuleError> {
        Ok(StubParser)
    }
}

impl ace_sdk::Parser for StubParser {
    fn analyze(
        &self,
        _: &ace_sdk::TaskContext<()>,
    ) -> Result<ace_sdk::Outcome<stubs::StubOutput>, ace_sdk::ModuleError> {
        Ok(ace_sdk::Outcome::Skipped("stub".to_owned()))
    }
}

async fn start_api(
    test_db: &TestDb,
    key: TaskTokenKey,
) -> (String, Bucket, tokio::task::JoinHandle<()>) {
    let cache = tempfile::tempdir().expect("cache dir");
    let store = Store::new(
        &BucketConfig::from_env().expect("ACE_RS_BUCKET_* env"),
        NodeCache::new(cache.path(), 1 << 28).expect("cache"),
    )
    .await;
    // Leak tempdir guard only for the lifetime of the test server handle via move.
    let bucket = Bucket::new(test_db.db().clone(), store, BucketSettings::default());
    let catalog = Catalog::new(vec![ace_sdk::Manifest::parser::<StubParser>()]);
    let orchestrator = Orchestrator::new(catalog, Modes::ace3());
    let config = ApiConfig::new(vec![PoolAccess::new(
        "parsers",
        "pool-secret-token",
        vec!["test_parser".to_owned()],
    )])
    .task_token_key(key)
    .task_token_ttl(Duration::from_secs(300));
    let api = Api::new(test_db.db().clone(), bucket.clone(), orchestrator, config)
        .await
        .expect("api");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _keep_cache = cache;
        axum::serve(listener, api.router())
            .await
            .expect("api server");
    });
    (format!("http://{addr}"), bucket, handle)
}

#[tokio::test]
async fn task_token_scopes_reporting_to_one_task_and_refuses_other_ids_expiry_and_other_endpoints()
{
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let key = TaskTokenKey::new([0x42; 32]);
    let (base, _bucket, server) = start_api(&test_db, key.clone()).await;

    let (root, obs) = root_with(
        db,
        "analysis",
        &[
            (ObservableKind::Fqdn, "a.example.com"),
            (ObservableKind::Fqdn, "b.example.com"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let task_a = queue::enqueue(&mut tx, root, obs[0], "test_parser")
        .await
        .expect("enqueue a")
        .expect("id a");
    let task_b = queue::enqueue(&mut tx, root, obs[1], "test_parser")
        .await
        .expect("enqueue b")
        .expect("id b");
    tx.commit().await.expect("commit");

    let http = reqwest::Client::new();
    let leased: Vec<LeasedTask> = http
        .post(format!("{base}{}", paths::LEASE))
        .bearer_auth("pool-secret-token")
        .json(&LeaseRequest {
            worker: "worker-1".to_owned(),
            modules: vec!["test_parser".to_owned()],
            wait_seconds: 1,
            max: 2,
        })
        .send()
        .await
        .expect("lease")
        .json()
        .await
        .expect("leased json");
    assert_eq!(leased.len(), 2);

    let leased_a = leased.iter().find(|t| t.id == task_a.0).expect("task_a");
    let token_a = leased_a
        .report_token
        .as_deref()
        .expect("LeasedTask must carry a per-task report_token");

    // 1. Valid report token works for its own task's renew and uploads.
    let renew_ok = http
        .post(format!("{base}{}", paths::task(task_a.0, "renew")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-1")
        .send()
        .await
        .expect("renew a");
    assert_eq!(renew_ok.status(), StatusCode::OK);

    let upload_ok = http
        .post(format!("{base}{}", paths::task(task_a.0, "uploads")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-1")
        .json(&UploadRequest {
            sha256: Sha256([0xaa; 32]),
            size: 10,
        })
        .send()
        .await
        .expect("upload a");
    assert_eq!(upload_ok.status(), StatusCode::OK);

    // 2. Refused (403 Forbidden) for any other task id on renew, uploads, end, release, claim.
    for (action, body) in [
        ("renew", None),
        (
            "uploads",
            Some(json!({"sha256": Sha256([0xbb; 32]).to_hex(), "size": 5})),
        ),
        (
            "end",
            Some(json!(TaskEnd::Skipped {
                reason: "nope".to_owned(),
                writes: Vec::new()
            })),
        ),
        ("release", None),
        ("claim", None),
    ] {
        let mut req = http
            .post(format!("{base}{}", paths::task(task_b.0, action)))
            .bearer_auth(token_a)
            .header(WORKER_HEADER, "worker-1");
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.expect("cross-task call");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "task_a token must be refused on task_b/{action}"
        );
    }

    // 3. Report-only token (can_claim: false) is refused on its own task's claim endpoint and for
    //    any different worker name.
    let claim_refused = http
        .post(format!("{base}{}", paths::task(task_a.0, "claim")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-1")
        .send()
        .await
        .expect("claim with report token");
    assert_eq!(claim_refused.status(), StatusCode::FORBIDDEN);

    let wrong_worker = http
        .post(format!("{base}{}", paths::task(task_a.0, "renew")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-other")
        .send()
        .await
        .expect("wrong worker");
    assert_eq!(wrong_worker.status(), StatusCode::FORBIDDEN);

    // 4. Non-task endpoints (lease, reads) refuse task tokens with 401 Unauthorized.
    let lease_refused = http
        .post(format!("{base}{}", paths::LEASE))
        .bearer_auth(token_a)
        .json(&LeaseRequest {
            worker: "worker-1".to_owned(),
            modules: vec![],
            wait_seconds: 0,
            max: 1,
        })
        .send()
        .await
        .expect("lease with task token");
    assert_eq!(lease_refused.status(), StatusCode::UNAUTHORIZED);

    let read_refused = http
        .post(format!("{base}{}", paths::read(task_a.0, "brocess")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-1")
        .json(&json!({}))
        .send()
        .await
        .expect("read with task token");
    assert_eq!(read_refused.status(), StatusCode::UNAUTHORIZED);

    // 5. Expired token (exp in the past) is refused with 401 Unauthorized on renew, end, claim.
    let expired = key.issue(&TaskTokenClaims {
        task_id: task_a.0,
        pool: "parsers".to_owned(),
        worker: Some("worker-1".to_owned()),
        can_claim: true,
        exp: Utc::now().timestamp() - 5,
    });
    for (action, body) in [
        ("renew", None),
        (
            "end",
            Some(json!(TaskEnd::Skipped {
                reason: "nope".to_owned(),
                writes: Vec::new()
            })),
        ),
        ("claim", None),
    ] {
        let mut req = http
            .post(format!("{base}{}", paths::task(task_a.0, action)))
            .bearer_auth(&expired)
            .header(WORKER_HEADER, "worker-1");
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.expect("expired call");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expired token must be refused on {action}"
        );
    }

    // 6. Wrong-key token is refused with 401 Unauthorized.
    let wrong_key_token = TaskTokenKey::new([0x99; 32]).issue_report(
        task_a.0,
        "parsers",
        "worker-1",
        Duration::from_secs(300),
    );
    let bad_sig = http
        .post(format!("{base}{}", paths::task(task_a.0, "renew")))
        .bearer_auth(&wrong_key_token)
        .header(WORKER_HEADER, "worker-1")
        .send()
        .await
        .expect("wrong key");
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // 7. Valid report token ends task_a, leaving task_b untouched.
    let end_ok = http
        .post(format!("{base}{}", paths::task(task_a.0, "end")))
        .bearer_auth(token_a)
        .header(WORKER_HEADER, "worker-1")
        .json(&TaskEnd::Skipped {
            reason: "done".to_owned(),
            writes: Vec::new(),
        })
        .send()
        .await
        .expect("end a");
    assert_eq!(end_ok.status(), StatusCode::NO_CONTENT);

    let state_a: String = sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
        .bind(task_a.0)
        .fetch_one(db.pool())
        .await
        .expect("state a");
    let state_b: String = sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
        .bind(task_b.0)
        .fetch_one(db.pool())
        .await
        .expect("state b");
    assert_eq!(state_a, "done");
    assert_eq!(state_b, "running");

    server.abort();
}

#[derive(Default)]
struct CaptureSqs {
    bodies: Vec<String>,
}

async fn handle_fake_sqs(
    State(state): State<Arc<Mutex<CaptureSqs>>>,
    _headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let payload: Value = serde_json::from_slice(&body).expect("json");
    let entries = payload["Entries"].as_array().cloned().unwrap_or_default();
    let mut guard = state.lock().expect("lock");
    let mut successful = Vec::new();
    for entry in entries {
        let id = entry["Id"].as_str().unwrap_or_default().to_owned();
        guard
            .bodies
            .push(entry["MessageBody"].as_str().unwrap_or_default().to_owned());
        successful.push(json!({
            "Id": id,
            "MessageId": format!("msg-{id}"),
            "MD5OfMessageBody": "d41d8cd98f00b204e9800998ecf8427e",
        }));
    }
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/x-amz-json-1.0",
        )],
        json!({ "Successful": successful, "Failed": [] }).to_string(),
    )
}

#[tokio::test]
async fn sqs_delivery_attaches_task_token_and_inline_or_presigned_inputs() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let key = TaskTokenKey::new([0x55; 32]);
    let (api_base, bucket, api_server) = start_api(&test_db, key.clone()).await;

    // Start in-process fake SQS server.
    let sqs_state = Arc::new(Mutex::new(CaptureSqs::default()));
    let sqs_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sqs");
    let sqs_addr = sqs_listener.local_addr().expect("sqs addr");
    let sqs_router = Router::new()
        .route("/", post(handle_fake_sqs))
        .with_state(sqs_state.clone());
    let sqs_server = tokio::spawn(async move {
        axum::serve(sqs_listener, sqs_router)
            .await
            .expect("sqs server");
    });

    // Put a small file (128 B <= 512 B inline cutoff) and a larger file (2048 B > 512 B cutoff).
    let small_bytes = vec![b's'; 128];
    let large_bytes = vec![b'L'; 2048];
    let root = Uuid::new_v4();
    let small_spooled = bucket
        .store()
        .spool_bytes(&small_bytes)
        .await
        .expect("spool small");
    let large_spooled = bucket
        .store()
        .spool_bytes(&large_bytes)
        .await
        .expect("spool large");
    let small_sha = small_spooled.sha256;
    let large_sha = large_spooled.sha256;

    let mut new_root = NewRoot::new("analysis");
    new_root.id = root;
    let mut tx = db.begin().await.expect("tx");
    tree::create_root(&mut tx, &new_root).await.expect("root");
    let hold = Hold::root(root);
    bucket
        .put_in(&mut tx, ALERT_FILES, &small_spooled, Some(&hold))
        .await
        .expect("put small");
    bucket
        .put_in(&mut tx, ALERT_FILES, &large_spooled, Some(&hold))
        .await
        .expect("put large");
    let small_obs = upsert_observable(
        &mut tx,
        root,
        &NewObservable::new(ObservableKind::File, small_sha.to_hex()),
    )
    .await
    .expect("obs small")
    .id;
    tree::add_file(&mut tx, root, small_obs, "small.bin", &[])
        .await
        .expect("add small file");
    let large_obs = upsert_observable(
        &mut tx,
        root,
        &NewObservable::new(ObservableKind::File, large_sha.to_hex()),
    )
    .await
    .expect("obs large")
    .id;
    tree::add_file(&mut tx, root, large_obs, "large.bin", &[])
        .await
        .expect("add large file");
    let small_task = queue::enqueue(&mut tx, root, small_obs, "test_parser")
        .await
        .expect("enq small")
        .expect("id");
    let large_task = queue::enqueue(&mut tx, root, large_obs, "test_parser")
        .await
        .expect("enq large")
        .expect("id");
    tx.commit().await.expect("commit");

    let pools = vec![PoolAccess::new(
        "parsers",
        "pool-secret-token",
        vec!["test_parser".to_owned()],
    )];
    let queues = SqsQueues::from_pools(&pools, &|var| match var {
        "ACE_RS_SQS_QUEUE_PARSERS" => Some(format!("http://{sqs_addr}/queues/parsers")),
        _ => None,
    })
    .expect("queues");
    let settings = SqsSettings {
        endpoint: Some(format!("http://{sqs_addr}")),
        access: Access::from_parts(
            Some("test".to_owned()),
            Some("test".to_owned()),
            Some("us-east-1".to_owned()),
            ("K", "S"),
        )
        .expect("access"),
        queues,
        resend_after: Duration::from_secs(300),
    };
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher")
        .with_bucket(bucket.clone(), Duration::from_secs(600))
        .with_inline_max_bytes(512)
        .with_task_tokens(key, Duration::from_secs(600));

    let report = dispatcher.deliver_once().await.expect("deliver");
    assert_eq!(report.tasks_sent, 2);
    assert_eq!(report.failed, 0);

    let messages: Vec<DeliveryMessage> = sqs_state
        .lock()
        .expect("lock")
        .bodies
        .iter()
        .map(|b| serde_json::from_str(b).expect("parse DeliveryMessage"))
        .collect();
    assert_eq!(messages.len(), 2);

    let mut small_token = None;
    let mut large_download = None;
    for msg in messages {
        let DeliveryMessage::Task {
            id,
            report_token,
            input,
            ..
        } = msg
        else {
            panic!("expected task message, got {msg:?}");
        };
        let token = report_token.expect("dispatch report_token must be present");
        if id == small_task.0 {
            let Some(DeliveryInput::Inline {
                sha256,
                size,
                data_base64,
            }) = input
            else {
                panic!("expected inline input for small file, got {input:?}");
            };
            assert_eq!(sha256, small_sha);
            assert_eq!(size, 128);
            assert_eq!(
                BASE64_STANDARD.decode(data_base64).expect("b64"),
                small_bytes
            );
            small_token = Some(token);
        } else if id == large_task.0 {
            let Some(DeliveryInput::Presigned {
                sha256,
                size,
                download,
            }) = input
            else {
                panic!("expected presigned input for large file, got {input:?}");
            };
            assert_eq!(sha256, large_sha);
            assert_eq!(size, 2048);
            large_download = Some(download);
        } else {
            panic!("unexpected task id {id}");
        }
    }

    // Download the larger file over plain HTTP with zero AWS credentials via its presigned URL.
    let http = reqwest::Client::new();
    let presigned = large_download.expect("large presigned");
    let mut get = http.get(&presigned.url);
    for (k, v) in &presigned.headers {
        get = get.header(k, v);
    }
    let downloaded = get
        .send()
        .await
        .expect("presigned get")
        .error_for_status()
        .expect("200")
        .bytes()
        .await
        .expect("bytes");
    assert_eq!(downloaded.as_ref(), large_bytes.as_slice());

    // Claim small_task with its SQS dispatch token (no pool token needed!).
    let dispatch_token = small_token.expect("small dispatch token");
    let first_claim = http
        .post(format!("{api_base}{}", paths::task(small_task.0, "claim")))
        .bearer_auth(&dispatch_token)
        .header(WORKER_HEADER, "lambda-req-1")
        .send()
        .await
        .expect("first claim");
    assert_eq!(first_claim.status(), StatusCode::OK);
    let leased: LeasedTask = first_claim.json().await.expect("leased");
    assert_eq!(leased.id, small_task.0);
    let report_token = leased.report_token.expect("report token on claim");

    // Duplicate SQS delivery calling claim again gets 204 No Content.
    let dup_claim = http
        .post(format!("{api_base}{}", paths::task(small_task.0, "claim")))
        .bearer_auth(&dispatch_token)
        .header(WORKER_HEADER, "lambda-req-2")
        .send()
        .await
        .expect("dup claim");
    assert_eq!(dup_claim.status(), StatusCode::NO_CONTENT);

    // Complete the claimed task with its worker-pinned report token.
    let end_resp = http
        .post(format!("{api_base}{}", paths::task(small_task.0, "end")))
        .bearer_auth(&report_token)
        .header(WORKER_HEADER, "lambda-req-1")
        .json(&TaskEnd::Skipped {
            reason: "done".to_owned(),
            writes: Vec::new(),
        })
        .send()
        .await
        .expect("end");
    assert_eq!(end_resp.status(), StatusCode::NO_CONTENT);

    sqs_server.abort();
    api_server.abort();
}
