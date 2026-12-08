//! Local AWS stand-in bridge (`ace lambda bridge`, PLAN.md 8.11, 0007 *Local development*).
//!
//! Runs beside AWS Emulator in the local Compose stack (`network_mode: "service:aws"`):
//!
//! 1. **TLS-verifying localhost reverse proxy** (`--proxy-listen`, default `0.0.0.0:4566`):
//!    forwards requests from other Compose containers (`http://aws:4566`) to AWS Emulator on
//!    loopback (`https://127.0.0.1:9297`), validating the emulator's self-signed CA certificate
//!    (`--ca-file`) on every upstream connection.
//! 2. **Bootstrap**: creates the S3 bucket (with versioning enabled), every mapped SQS queue with
//!    its dead-letter queue and redrive policy, EventBridge schedule rules, the CloudWatch Logs
//!    group, and any configured Secrets Manager entries.
//! 3. **SQS-to-Lambda Runtime API stand-in** (`--runtime-listen`, default `0.0.0.0:9000`):
//!    serves the AWS Lambda `2018-06-01` Runtime API at `/fn/{name}/2018-06-01/runtime/...`,
//!    long-polling AWS Emulator's SQS queues on demand when Lambda handler containers ask for
//!    work, handling `ReportBatchItemFailures` (deleting only succeeded messages and releasing
//!    failed ones for retry / DLQ redrive), and delivering periodic EventBridge ticks to scheduled
//!    Lambda functions such as `scheduler`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ace_pool::lambda::{SqsBatchResponse, SqsEvent, SqsMessageAttribute, SqsRecord};
use ace_store::aws::Access;
use anyhow::{Context as _, Result};
use aws_sdk_s3::types::{BucketVersioningStatus, VersioningConfiguration};
use aws_sdk_sqs::error::DisplayErrorContext;
use aws_sdk_sqs::types::{
    ChangeMessageVisibilityBatchRequestEntry, DeleteMessageBatchRequestEntry,
    MessageSystemAttributeName, QueueAttributeName,
};
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use clap::Args;
use serde_json::json;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const MAX_PROXY_BODY_BYTES: usize = 256 << 20;
const EMULATOR_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const SQS_OP_TIMEOUT: Duration = Duration::from_secs(20);
const SQS_LONG_POLL_SECONDS: i32 = 5;

/// Default SQS-to-Lambda mappings for the open-source local AWS stack.
pub const DEFAULT_MAPPINGS: &str = "parsers:ace-rs-parsers:1:300,\
    sandbox:ace-rs-sandbox:1:600,\
    lookups:ace-rs-lookups:10:120,\
    scanners:ace-rs-scanners:1:900,\
    commands:ace-rs-commands:1:120,\
    actions:ace-rs-actions:1:120";

/// Default EventBridge schedule ticks for the local AWS stack.
pub const DEFAULT_SCHEDULES: &str = "scheduler:60";

/// CLI options for `ace lambda bridge` (each flag falls back to its `ACE_RS_*` environment variable).
#[derive(Debug, Clone, Args)]
pub struct BridgeArgs {
    /// AWS Emulator base URL (`ACE_RS_EMULATOR_URL`, default `http://aws:4566`).
    #[arg(long)]
    pub emulator_url: Option<String>,

    /// Path to AWS Emulator's generated `ca.pem` when `--emulator-url` is HTTPS
    /// (`ACE_RS_EMULATOR_CA_FILE`).
    #[arg(long)]
    pub ca_file: Option<std::path::PathBuf>,

    /// Optional address for an internal HTTP reverse proxy (`ACE_RS_PROXY_LISTEN`, empty by
    /// default when the `aws` container already proxies `http://aws:4566`).
    #[arg(long)]
    pub proxy_listen: Option<String>,

    /// Address for the Lambda Runtime API stand-in (`ACE_RS_RUNTIME_LISTEN`, default `0.0.0.0:9000`).
    #[arg(long)]
    pub runtime_listen: Option<String>,

    /// AWS region (`ACE_RS_AWS_REGION`, default `us-east-1`).
    #[arg(long)]
    pub region: Option<String>,

    /// S3 bucket to create with versioning (`ACE_RS_BUCKET_NAME`, default `ace-rs`).
    #[arg(long)]
    pub bucket: Option<String>,

    /// SQS-to-Lambda mappings: `fn:queue:batch_size:timeout_secs,...` (`ACE_RS_LAMBDA_MAPPINGS`).
    #[arg(long)]
    pub mappings: Option<String>,

    /// EventBridge schedule mappings: `fn:interval_secs,...` (`ACE_RS_LAMBDA_SCHEDULES`).
    #[arg(long)]
    pub schedules: Option<String>,

    /// Default SQS queue VisibilityTimeout in seconds (`ACE_RS_SQS_VISIBILITY_SECONDS`, default `60`).
    #[arg(long)]
    pub visibility_seconds: Option<u32>,

    /// CloudWatch Logs log group to create at startup (`ACE_RS_LOG_GROUP`, default `/ace-rs/local`).
    #[arg(long)]
    pub log_group: Option<String>,

    /// Optional Secrets Manager entries to seed: `secret_name=ENV_VAR,...` (`ACE_RS_BOOTSTRAP_SECRETS`).
    #[arg(long)]
    pub bootstrap_secrets: Option<String>,
}

fn opt_env(arg: Option<String>, var: &str, default: &str) -> String {
    arg.or_else(|| std::env::var(var).ok())
        .unwrap_or_else(|| default.to_owned())
}

/// One SQS event source mapping served by the stand-in bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqsMapping {
    pub function: String,
    pub queue_name: String,
    pub batch_size: i32,
    pub timeout_secs: u64,
}

/// One EventBridge periodic schedule served by the stand-in bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleMapping {
    pub function: String,
    pub interval_secs: u64,
}

/// Parses `fn:queue:batch_size:timeout_secs,...`.
pub fn parse_mappings(raw: &str) -> Result<Vec<SqsMapping>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "invalid mapping {entry:?}; expected fn:queue:batch_size:timeout_secs"
            ));
        }
        let function = parts[0].trim();
        let queue_name = parts[1].trim();
        if function.is_empty() || queue_name.is_empty() {
            return Err(format!("empty function or queue name in mapping {entry:?}"));
        }
        let batch_size: i32 = parts[2]
            .trim()
            .parse()
            .map_err(|e| format!("invalid batch_size in {entry:?}: {e}"))?;
        if !(1..=10).contains(&batch_size) {
            return Err(format!(
                "batch_size in {entry:?} must be between 1 and 10 (got {batch_size})"
            ));
        }
        let timeout_secs: u64 = parts[3]
            .trim()
            .parse()
            .map_err(|e| format!("invalid timeout_secs in {entry:?}: {e}"))?;
        if timeout_secs == 0 {
            return Err(format!("timeout_secs in {entry:?} must be > 0"));
        }
        out.push(SqsMapping {
            function: function.to_owned(),
            queue_name: queue_name.to_owned(),
            batch_size,
            timeout_secs,
        });
    }
    Ok(out)
}

/// Parses `fn:interval_secs,...`.
pub fn parse_schedules(raw: &str) -> Result<Vec<ScheduleMapping>, String> {
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((function, secs)) = entry.split_once(':') else {
            return Err(format!(
                "invalid schedule {entry:?}; expected fn:interval_secs"
            ));
        };
        let function = function.trim();
        let interval_secs: u64 = secs
            .trim()
            .parse()
            .map_err(|e| format!("invalid interval_secs in {entry:?}: {e}"))?;
        if function.is_empty() || interval_secs == 0 {
            return Err(format!("invalid schedule {entry:?}"));
        }
        out.push(ScheduleMapping {
            function: function.to_owned(),
            interval_secs,
        });
    }
    Ok(out)
}

struct InFlightMessage {
    message_id: String,
    receipt_handle: String,
}

struct InFlightInvocation {
    queue_url: Option<String>,
    messages: Vec<InFlightMessage>,
    started_at: Instant,
    timeout: Duration,
}

#[derive(Clone)]
struct ProxyState {
    emulator_url: String,
    upstream: reqwest::Client,
}

enum FunctionSource {
    Sqs {
        queue_url: String,
        batch_size: i32,
        timeout: Duration,
    },
    Schedule {
        interval: Duration,
        next_tick: Arc<Mutex<Instant>>,
    },
}

struct BridgeState {
    sqs: aws_sdk_sqs::Client,
    region: String,
    sources: HashMap<String, FunctionSource>,
    in_flight: Mutex<HashMap<String, InFlightInvocation>>,
    stop: CancellationToken,
}

/// Runs `ace lambda bridge`.
pub fn run(args: BridgeArgs, telemetry: &mut ace_pool::telemetry::Telemetry) -> Result<ExitCode> {
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting tokio runtime")?;
    let result = runtime.block_on(serve_bridge(args));
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

async fn serve_bridge(args: BridgeArgs) -> Result<ExitCode> {
    let emulator_url = opt_env(args.emulator_url, "ACE_RS_EMULATOR_URL", "http://aws:4566")
        .trim_end_matches('/')
        .to_owned();
    let ca_file = args.ca_file.unwrap_or_else(|| {
        std::path::PathBuf::from(
            std::env::var("ACE_RS_EMULATOR_CA_FILE")
                .unwrap_or_else(|_| "/home/emulator/.aws/emulator/9297/ca.pem".to_owned()),
        )
    });
    let proxy_listen = opt_env(args.proxy_listen, "ACE_RS_PROXY_LISTEN", "");
    let runtime_listen = opt_env(args.runtime_listen, "ACE_RS_RUNTIME_LISTEN", "0.0.0.0:9000");
    let region = opt_env(args.region, "ACE_RS_AWS_REGION", "us-east-1");
    let bucket = opt_env(args.bucket, "ACE_RS_BUCKET_NAME", "ace-rs");
    let mappings_raw = opt_env(args.mappings, "ACE_RS_LAMBDA_MAPPINGS", DEFAULT_MAPPINGS);
    let schedules_raw = opt_env(args.schedules, "ACE_RS_LAMBDA_SCHEDULES", DEFAULT_SCHEDULES);
    let visibility_seconds = args.visibility_seconds.unwrap_or_else(|| {
        std::env::var("ACE_RS_SQS_VISIBILITY_SECONDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60)
    });
    let log_group = opt_env(args.log_group, "ACE_RS_LOG_GROUP", "/ace-rs/local");
    let bootstrap_secrets_spec = opt_env(args.bootstrap_secrets, "ACE_RS_BOOTSTRAP_SECRETS", "");

    let mappings = parse_mappings(&mappings_raw).map_err(anyhow::Error::msg)?;
    let schedules = parse_schedules(&schedules_raw).map_err(anyhow::Error::msg)?;

    // 1. Wait for AWS Emulator's CA file and `/__admin/health` with full TLS verification.
    let upstream = wait_for_emulator(&emulator_url, &ca_file).await?;
    tracing::info!(
        emulator_url = %emulator_url,
        ca_file = %ca_file.display(),
        "AWS Emulator is healthy"
    );

    let stop = CancellationToken::new();
    let stopping = stop.clone();
    tokio::spawn(async move {
        crate::serve::wait_for_stop().await;
        stopping.cancel();
    });

    // 2. Start the internal HTTP-to-HTTPS-localhost reverse proxy so SDK clients (and every other
    //    Compose container) reach AWS Emulator over http://aws:4566 while upstream TLS to
    //    127.0.0.1:9297 verifies `ca.pem`.
    let proxy_endpoint = if !proxy_listen.trim().is_empty() {
        let listener = tokio::net::TcpListener::bind(&proxy_listen)
            .await
            .with_context(|| format!("binding proxy on {proxy_listen}"))?;
        let local_addr = listener.local_addr().context("reading proxy address")?;
        let proxy_state = ProxyState {
            emulator_url: emulator_url.clone(),
            upstream: upstream.clone(),
        };
        let router = Router::new()
            .fallback(any(proxy_request))
            .with_state(proxy_state);
        let proxy_stop = stop.clone();
        tokio::spawn(async move {
            let server = axum::serve(listener, router).with_graceful_shutdown(async move {
                proxy_stop.cancelled().await;
            });
            if let Err(e) = server.await {
                tracing::error!("AWS proxy stopped with error: {e:#}");
            }
        });
        tracing::info!(listen = %proxy_listen, "started AWS Emulator TLS reverse proxy");
        format!("http://127.0.0.1:{}", local_addr.port())
    } else {
        emulator_url.clone()
    };

    // 3. Build AWS SDK clients pointing through the localhost proxy (using local static dummy keys
    //    because AWS Emulator runs on loopback with `-a off` for local dev).
    let access = Access::from_parts(
        Some(std::env::var("ACE_RS_BUCKET_ACCESS_KEY").unwrap_or_else(|_| "ace-rs-dev".to_owned())),
        Some(
            std::env::var("ACE_RS_BUCKET_SECRET_KEY")
                .unwrap_or_else(|_| "ace-rs-dev-secret".to_owned()),
        ),
        Some(region.clone()),
        ("ACE_RS_BUCKET_ACCESS_KEY", "ACE_RS_BUCKET_SECRET_KEY"),
    )
    .context("AWS local credentials")?;
    let sdk_config = access.sdk_config().await;
    let s3 = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&sdk_config)
            .endpoint_url(&proxy_endpoint)
            .force_path_style(true)
            .build(),
    );
    let sqs = aws_sdk_sqs::Client::from_conf(
        aws_sdk_sqs::config::Builder::from(&sdk_config)
            .endpoint_url(&proxy_endpoint)
            .build(),
    );

    // 4. Bootstrap S3 bucket (versioned), SQS queues + DLQs, EventBridge rules, CloudWatch Logs
    //    log group, and optional Secrets Manager entries.
    if !bucket.trim().is_empty() {
        bootstrap_bucket(&s3, bucket.trim()).await?;
    }

    let mut sources: HashMap<String, FunctionSource> = HashMap::new();
    for m in &mappings {
        let queue_url = bootstrap_queue(&sqs, &m.queue_name, visibility_seconds).await?;
        tracing::info!(
            function = %m.function,
            queue = %m.queue_name,
            queue_url = %queue_url,
            batch_size = m.batch_size,
            timeout_secs = m.timeout_secs,
            "configured SQS-to-Lambda mapping"
        );
        sources.insert(
            m.function.clone(),
            FunctionSource::Sqs {
                queue_url,
                batch_size: m.batch_size,
                timeout: Duration::from_secs(m.timeout_secs),
            },
        );
    }

    for s in &schedules {
        bootstrap_eventbridge_rule(&upstream, &emulator_url, &s.function, s.interval_secs).await;
        tracing::info!(
            function = %s.function,
            interval_secs = s.interval_secs,
            "configured EventBridge schedule mapping"
        );
        sources.insert(
            s.function.clone(),
            FunctionSource::Schedule {
                interval: Duration::from_secs(s.interval_secs),
                // First tick waits briefly so the core finishes migrations first.
                next_tick: Arc::new(Mutex::new(Instant::now() + Duration::from_secs(5))),
            },
        );
    }

    if !log_group.trim().is_empty() {
        bootstrap_log_group(&upstream, &emulator_url, log_group.trim()).await;
    }

    if !bootstrap_secrets_spec.trim().is_empty() {
        bootstrap_secrets(&upstream, &emulator_url, &bootstrap_secrets_spec).await?;
    }

    // 5. Serve the Lambda Runtime API stand-in (`GET /fn/{name}/2018-06-01/runtime/...`) + `/healthz`.
    let bridge = Arc::new(BridgeState {
        sqs,
        region,
        sources,
        in_flight: Mutex::new(HashMap::new()),
        stop: stop.clone(),
    });

    // Periodic cleanup of expired in-flight records for killed workers (SQS visibility handles redelivery).
    let reaper_state = bridge.clone();
    let reaper_stop = stop.clone();
    let reaper = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = reaper_stop.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
            let mut guard = reaper_state.in_flight.lock().await;
            let now = Instant::now();
            guard.retain(|req_id, inv| {
                let alive = now.saturating_duration_since(inv.started_at)
                    < inv.timeout + Duration::from_secs(30);
                if !alive {
                    tracing::warn!(
                        request_id = %req_id,
                        messages = inv.messages.len(),
                        "dropping expired in-flight Lambda invocation; SQS visibility timeout handles redelivery"
                    );
                }
                alive
            });
        }
    });

    let router = runtime_router(bridge);
    let listener = tokio::net::TcpListener::bind(&runtime_listen)
        .await
        .with_context(|| format!("binding Lambda Runtime API on {runtime_listen}"))?;
    tracing::info!(
        listen = %runtime_listen,
        "Lambda Runtime API stand-in is ready"
    );
    let server_stop = stop.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            server_stop.cancelled().await;
        })
        .await
        .context("Lambda Runtime API server failed")?;
    reaper.abort();
    Ok(ExitCode::SUCCESS)
}

fn runtime_router(bridge: Arc<BridgeState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { (StatusCode::OK, "ok\n") }))
        .route(
            "/fn/{name}/2018-06-01/runtime/invocation/next",
            get(runtime_next),
        )
        .route(
            "/fn/{name}/2018-06-01/runtime/invocation/{id}/response",
            post(runtime_response),
        )
        .route(
            "/fn/{name}/2018-06-01/runtime/invocation/{id}/error",
            post(runtime_error),
        )
        .route(
            "/fn/{name}/2018-06-01/runtime/init/error",
            post(runtime_init_error),
        )
        .with_state(bridge)
}

async fn wait_for_emulator(
    emulator_url: &str,
    ca_file: &std::path::Path,
) -> Result<reqwest::Client> {
    let deadline = Instant::now() + EMULATOR_WAIT_TIMEOUT;
    let health_url = format!("{emulator_url}/__admin/health");
    let is_https = emulator_url.starts_with("https://");
    loop {
        let client_opt = if is_https {
            tokio::fs::read(ca_file)
                .await
                .ok()
                .and_then(|pem| reqwest::Certificate::from_pem(&pem).ok())
                .and_then(|cert| {
                    reqwest::Client::builder()
                        .add_root_certificate(cert)
                        .connect_timeout(Duration::from_secs(5))
                        .timeout(UPSTREAM_REQUEST_TIMEOUT)
                        .no_proxy()
                        .build()
                        .ok()
                })
        } else {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(UPSTREAM_REQUEST_TIMEOUT)
                .no_proxy()
                .build()
                .ok()
        };
        if let Some(client) = client_opt
            && let Ok(Ok(resp)) =
                tokio::time::timeout(Duration::from_secs(5), client.get(&health_url).send()).await
            && resp.status().is_success()
        {
            return Ok(client);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "AWS Emulator at {health_url} did not become healthy within {}s",
                EMULATOR_WAIT_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}

async fn proxy_request(State(state): State<ProxyState>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let url = format!("{}{path_and_query}", state.emulator_url);
    let headers = req.headers().clone();
    let body = match axum::body::to_bytes(req.into_body(), MAX_PROXY_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("reading proxy request body failed: {e:#}");
            return (StatusCode::BAD_REQUEST, format!("body read failed: {e}")).into_response();
        }
    };

    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let mut builder = state.upstream.request(reqwest_method, &url);
    for (name, value) in &headers {
        if !is_hop_by_hop(name.as_str())
            && let Ok(rn) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(rv) = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
        {
            builder = builder.header(rn, rv);
        }
    }
    if !body.is_empty() || matches!(method, Method::PUT | Method::POST | Method::PATCH) {
        builder = builder.body(body);
    }

    let upstream_resp = match tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, builder.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            tracing::error!(url = %url, "proxying request to AWS Emulator failed: {e:#}");
            return (StatusCode::BAD_GATEWAY, format!("upstream error: {e}")).into_response();
        }
        Err(_) => {
            tracing::error!(url = %url, "proxying request to AWS Emulator timed out");
            return (StatusCode::GATEWAY_TIMEOUT, "upstream timeout").into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        if !is_hop_by_hop(name.as_str())
            && let Ok(hn) = HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(hv) = HeaderValue::from_bytes(value.as_bytes())
        {
            out_headers.append(hn, hv);
        }
    }
    let resp_bytes = match tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, upstream_resp.bytes())
        .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            tracing::error!(url = %url, "reading AWS Emulator response body failed: {e:#}");
            return (StatusCode::BAD_GATEWAY, format!("upstream read error: {e}")).into_response();
        }
        Err(_) => {
            tracing::error!(url = %url, "reading AWS Emulator response body timed out");
            return (StatusCode::GATEWAY_TIMEOUT, "upstream read timeout").into_response();
        }
    };

    (status, out_headers, resp_bytes).into_response()
}

async fn bootstrap_bucket(s3: &aws_sdk_s3::Client, bucket: &str) -> Result<()> {
    match tokio::time::timeout(SQS_OP_TIMEOUT, s3.create_bucket().bucket(bucket).send()).await {
        Ok(Ok(_)) => tracing::info!(bucket, "created S3 bucket in AWS Emulator"),
        Ok(Err(err)) => {
            let msg = DisplayErrorContext(&err).to_string();
            if !msg.contains("BucketAlreadyOwnedByYou") && !msg.contains("BucketAlreadyExists") {
                anyhow::bail!("creating S3 bucket {bucket}: {msg}");
            }
        }
        Err(_) => anyhow::bail!("creating S3 bucket {bucket} timed out"),
    }
    let versioning = VersioningConfiguration::builder()
        .status(BucketVersioningStatus::Enabled)
        .build();
    match tokio::time::timeout(
        SQS_OP_TIMEOUT,
        s3.put_bucket_versioning()
            .bucket(bucket)
            .versioning_configuration(versioning)
            .send(),
    )
    .await
    {
        Ok(Ok(_)) => tracing::info!(bucket, "enabled versioning on S3 bucket"),
        Ok(Err(err)) => {
            tracing::warn!(
                bucket,
                "enabling S3 versioning failed: {}",
                DisplayErrorContext(&err)
            );
        }
        Err(_) => tracing::warn!(bucket, "enabling S3 versioning timed out"),
    }
    Ok(())
}

async fn bootstrap_queue(
    sqs: &aws_sdk_sqs::Client,
    queue_name: &str,
    visibility_seconds: u32,
) -> Result<String> {
    let dlq_name = format!("{queue_name}-dlq");
    let dlq_url = tokio::time::timeout(
        SQS_OP_TIMEOUT,
        sqs.create_queue().queue_name(&dlq_name).send(),
    )
    .await
    .context("creating DLQ timed out")?
    .map_err(|e| anyhow::anyhow!("creating DLQ {dlq_name}: {}", DisplayErrorContext(&e)))?
    .queue_url()
    .context("CreateQueue for DLQ returned no queue_url")?
    .to_owned();

    let dlq_attrs = tokio::time::timeout(
        SQS_OP_TIMEOUT,
        sqs.get_queue_attributes()
            .queue_url(&dlq_url)
            .attribute_names(QueueAttributeName::QueueArn)
            .send(),
    )
    .await
    .context("GetQueueAttributes for DLQ timed out")?
    .map_err(|e| {
        anyhow::anyhow!(
            "GetQueueAttributes for {dlq_name}: {}",
            DisplayErrorContext(&e)
        )
    })?;
    let dlq_arn = dlq_attrs
        .attributes()
        .and_then(|m| m.get(&QueueAttributeName::QueueArn))
        .cloned()
        .unwrap_or_else(|| format!("arn:aws:sqs:us-east-1:000000000000:{dlq_name}"));

    let redrive = json!({
        "deadLetterTargetArn": dlq_arn,
        "maxReceiveCount": "3",
    })
    .to_string();
    let created = tokio::time::timeout(
        SQS_OP_TIMEOUT,
        sqs.create_queue()
            .queue_name(queue_name)
            .attributes(
                QueueAttributeName::VisibilityTimeout,
                visibility_seconds.to_string(),
            )
            .attributes(QueueAttributeName::RedrivePolicy, redrive)
            .send(),
    )
    .await
    .context("creating SQS queue timed out")?
    .map_err(|e| {
        anyhow::anyhow!(
            "creating SQS queue {queue_name}: {}",
            DisplayErrorContext(&e)
        )
    })?;
    let queue_url = created
        .queue_url()
        .context("CreateQueue returned no queue_url")?
        .to_owned();
    Ok(queue_url)
}

async fn bootstrap_eventbridge_rule(
    client: &reqwest::Client,
    emulator_url: &str,
    function: &str,
    interval_secs: u64,
) {
    let mins = (interval_secs / 60).max(1);
    let expr = if mins == 1 {
        "rate(1 minute)".to_owned()
    } else {
        format!("rate({mins} minutes)")
    };
    let body = json!({
        "Name": format!("ace-rs-{function}"),
        "ScheduleExpression": expr,
        "State": "ENABLED",
    });
    match tokio::time::timeout(
        SQS_OP_TIMEOUT,
        client
            .post(emulator_url)
            .header(
                "Authorization",
                "AWS4-HMAC-SHA256 Credential=ace-rs-dev/20260101/us-east-1/events/aws4_request, SignedHeaders=host, Signature=00",
            )
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Target", "AWSEvents.PutRule")
            .json(&body)
            .send(),
    )
    .await
    {
        Ok(Ok(resp)) if resp.status().is_success() => {
            tracing::info!(function, schedule = %expr, "registered EventBridge rule in AWS Emulator");
        }
        Ok(Ok(resp)) => {
            tracing::warn!(
                function,
                status = resp.status().as_u16(),
                "EventBridge PutRule answered non-2xx; bridge ticker still runs"
            );
        }
        Ok(Err(e)) => {
            tracing::warn!(function, "EventBridge PutRule failed: {e:#}");
        }
        Err(_) => {
            tracing::warn!(function, "EventBridge PutRule timed out");
        }
    }
}

async fn bootstrap_log_group(client: &reqwest::Client, emulator_url: &str, log_group: &str) {
    let body = json!({"logGroupName": log_group});
    match tokio::time::timeout(
        SQS_OP_TIMEOUT,
        client
            .post(emulator_url)
            .header(
                "Authorization",
                "AWS4-HMAC-SHA256 Credential=ace-rs-dev/20260101/us-east-1/logs/aws4_request, SignedHeaders=host, Signature=00",
            )
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Target", "Logs_20140328.CreateLogGroup")
            .json(&body)
            .send(),
    )
    .await
    {
        Ok(Ok(resp)) if resp.status().is_success() => {
            tracing::info!(log_group, "created CloudWatch Logs group in AWS Emulator");
        }
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if !text.contains("ResourceAlreadyExistsException") {
                tracing::warn!(log_group, status, "CreateLogGroup answered: {text}");
            }
        }
        Ok(Err(e)) => tracing::warn!(log_group, "CreateLogGroup failed: {e:#}"),
        Err(_) => tracing::warn!(log_group, "CreateLogGroup timed out"),
    }
}

async fn bootstrap_secrets(client: &reqwest::Client, emulator_url: &str, spec: &str) -> Result<()> {
    for pair in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((name, env_var)) = pair.split_once('=') else {
            anyhow::bail!("invalid bootstrap secret {pair:?}; expected secret_name=ENV_VAR");
        };
        let name = name.trim();
        let env_var = env_var.trim();
        let Some(value) = std::env::var(env_var).ok().filter(|v| !v.is_empty()) else {
            tracing::warn!(
                secret = name,
                env_var,
                "skipping bootstrap secret because env var is unset or empty"
            );
            continue;
        };
        let auth = "AWS4-HMAC-SHA256 Credential=ace-rs-dev/20260101/us-east-1/secretsmanager/aws4_request, SignedHeaders=host, Signature=00";
        let body = json!({
            "Name": name,
            "ClientRequestToken": uuid::Uuid::new_v4().to_string(),
            "SecretString": value,
        });
        let resp = tokio::time::timeout(
            SQS_OP_TIMEOUT,
            client
                .post(emulator_url)
                .header("Authorization", auth)
                .header("Content-Type", "application/x-amz-json-1.1")
                .header("X-Amz-Target", "secretsmanager.CreateSecret")
                .json(&body)
                .send(),
        )
        .await
        .context("CreateSecret timed out")?
        .with_context(|| format!("CreateSecret for {name}"))?;
        if resp.status().is_success() {
            tracing::info!(
                secret = name,
                "seeded secret in AWS Emulator Secrets Manager"
            );
        } else {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if text.contains("ResourceExistsException") {
                let put_body = json!({
                    "SecretId": name,
                    "ClientRequestToken": uuid::Uuid::new_v4().to_string(),
                    "SecretString": value,
                });
                let put_resp = tokio::time::timeout(
                    SQS_OP_TIMEOUT,
                    client
                        .post(emulator_url)
                        .header("Authorization", auth)
                        .header("Content-Type", "application/x-amz-json-1.1")
                        .header("X-Amz-Target", "secretsmanager.PutSecretValue")
                        .json(&put_body)
                        .send(),
                )
                .await
                .context("PutSecretValue timed out")?
                .with_context(|| format!("PutSecretValue for {name}"))?;
                if !put_resp.status().is_success() {
                    let put_status = put_resp.status().as_u16();
                    let put_text = put_resp.text().await.unwrap_or_default();
                    anyhow::bail!("PutSecretValue for {name} answered {put_status}: {put_text}");
                }
                tracing::info!(
                    secret = name,
                    "updated secret in AWS Emulator Secrets Manager"
                );
            } else {
                anyhow::bail!("CreateSecret for {name} answered {status}: {text}");
            }
        }
    }
    Ok(())
}

async fn runtime_next(
    State(bridge): State<Arc<BridgeState>>,
    Path(name): Path<String>,
) -> Response {
    let Some(source) = bridge.sources.get(&name) else {
        return (
            StatusCode::NOT_FOUND,
            format!("no Lambda mapping configured for function {name:?}"),
        )
            .into_response();
    };

    match source {
        FunctionSource::Sqs {
            queue_url,
            batch_size,
            timeout,
        } => loop {
            if bridge.stop.is_cancelled() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let received = tokio::select! {
                biased;
                () = bridge.stop.cancelled() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                res = tokio::time::timeout(
                    SQS_OP_TIMEOUT,
                    bridge
                        .sqs
                        .receive_message()
                        .queue_url(queue_url)
                        .max_number_of_messages(*batch_size)
                        .wait_time_seconds(SQS_LONG_POLL_SECONDS)
                        .message_system_attribute_names(MessageSystemAttributeName::All)
                        .message_attribute_names("All")
                        .send(),
                ) => res,
            };

            let messages = match received {
                Ok(Ok(out)) => out.messages.unwrap_or_default(),
                Ok(Err(err)) => {
                    tracing::error!(
                        function = %name,
                        queue_url = %queue_url,
                        "ReceiveMessage failed: {}",
                        DisplayErrorContext(&err)
                    );
                    tokio::select! {
                        () = bridge.stop.cancelled() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        () = tokio::time::sleep(Duration::from_secs(1)) => continue,
                    }
                }
                Err(_) => {
                    tracing::warn!(function = %name, "ReceiveMessage timed out; retrying");
                    continue;
                }
            };
            if messages.is_empty() {
                continue;
            }

            let mut records = Vec::with_capacity(messages.len());
            let mut in_flight_msgs = Vec::with_capacity(messages.len());
            let mut trace_id: Option<String> = None;

            for msg in messages {
                let message_id = msg
                    .message_id
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                let receipt_handle = msg.receipt_handle.unwrap_or_default();
                let body = msg.body.unwrap_or_default();

                let mut attributes = BTreeMap::new();
                if let Some(sys) = msg.attributes {
                    for (k, v) in sys {
                        let key = k.as_str().to_owned();
                        if key == "AWSTraceHeader" && trace_id.is_none() {
                            trace_id = Some(v.clone());
                        }
                        attributes.insert(key, v);
                    }
                }

                let mut message_attributes = BTreeMap::new();
                if let Some(attrs) = msg.message_attributes {
                    for (k, v) in attrs {
                        message_attributes.insert(
                            k,
                            SqsMessageAttribute {
                                string_value: v.string_value,
                                data_type: Some(v.data_type),
                            },
                        );
                    }
                }

                in_flight_msgs.push(InFlightMessage {
                    message_id: message_id.clone(),
                    receipt_handle,
                });
                records.push(SqsRecord {
                    message_id,
                    body,
                    attributes,
                    message_attributes,
                });
            }

            let request_id = uuid::Uuid::new_v4().to_string();
            let payload = match serde_json::to_vec(&SqsEvent { records }) {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(function = %name, "serializing SqsEvent failed: {e:#}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };
            let count = in_flight_msgs.len();
            bridge.in_flight.lock().await.insert(
                request_id.clone(),
                InFlightInvocation {
                    queue_url: Some(queue_url.clone()),
                    messages: in_flight_msgs,
                    started_at: Instant::now(),
                    timeout: *timeout,
                },
            );
            tracing::debug!(
                function = %name,
                request_id = %request_id,
                messages = count,
                "dispatched SQS batch to Lambda worker"
            );
            return invocation_response(&request_id, *timeout, trace_id.as_deref(), payload);
        },
        FunctionSource::Schedule {
            interval,
            next_tick,
        } => {
            let wait_until = {
                let mut guard = next_tick.lock().await;
                let due = *guard;
                let now = Instant::now();
                *guard = if due <= now {
                    now + *interval
                } else {
                    due + *interval
                };
                due
            };
            let now = Instant::now();
            if wait_until > now {
                tokio::select! {
                    biased;
                    () = bridge.stop.cancelled() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    () = tokio::time::sleep(wait_until - now) => {}
                }
            }
            let request_id = uuid::Uuid::new_v4().to_string();
            let event = json!({
                "version": "0",
                "id": request_id,
                "detail-type": "Scheduled Event",
                "source": "aws.events",
                "account": "000000000000",
                "time": chrono::Utc::now().to_rfc3339(),
                "region": bridge.region,
                "resources": [format!("arn:aws:events:{}:000000000000:rule/ace-rs-{name}", bridge.region)],
                "detail": {}
            });
            let payload = serde_json::to_vec(&event).unwrap_or_else(|_| b"{}".to_vec());
            let timeout = Duration::from_secs(300);
            bridge.in_flight.lock().await.insert(
                request_id.clone(),
                InFlightInvocation {
                    queue_url: None,
                    messages: Vec::new(),
                    started_at: Instant::now(),
                    timeout,
                },
            );
            invocation_response(&request_id, timeout, None, payload)
        }
    }
}

fn invocation_response(
    request_id: &str,
    timeout: Duration,
    trace_id: Option<&str>,
    payload: Vec<u8>,
) -> Response {
    let deadline_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .saturating_add(timeout.as_millis());
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(request_id) {
        headers.insert("lambda-runtime-aws-request-id", val);
    }
    if let Ok(val) = HeaderValue::from_str(&deadline_ms.to_string()) {
        headers.insert("lambda-runtime-deadline-ms", val);
    }
    if let Some(trace) = trace_id
        && let Ok(val) = HeaderValue::from_str(trace)
    {
        headers.insert("lambda-runtime-trace-id", val);
    }
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    (StatusCode::OK, headers, payload).into_response()
}

async fn runtime_response(
    State(bridge): State<Arc<BridgeState>>,
    Path((name, id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let Some(inv) = bridge.in_flight.lock().await.remove(&id) else {
        tracing::warn!(function = %name, request_id = %id, "response for unknown invocation id");
        return (StatusCode::ACCEPTED, axum::Json(json!({"status": "OK"}))).into_response();
    };
    let Some(queue_url) = inv.queue_url else {
        tracing::debug!(function = %name, request_id = %id, "scheduled Lambda invocation succeeded");
        return (StatusCode::ACCEPTED, axum::Json(json!({"status": "OK"}))).into_response();
    };

    let failed_ids: HashSet<String> = serde_json::from_slice::<SqsBatchResponse>(&body)
        .map(|resp| {
            resp.batch_item_failures
                .into_iter()
                .map(|f| f.item_identifier)
                .collect()
        })
        .unwrap_or_default();

    let (succeeded, failed): (Vec<_>, Vec<_>) = inv
        .messages
        .into_iter()
        .partition(|m| !failed_ids.contains(&m.message_id));

    if !succeeded.is_empty() {
        delete_succeeded(&bridge.sqs, &name, &queue_url, &succeeded).await;
    }
    if !failed.is_empty() {
        tracing::warn!(
            function = %name,
            request_id = %id,
            succeeded = succeeded.len(),
            failed = failed.len(),
            "partial SQS batch failure; releasing failed items for retry/DLQ"
        );
        release_failed(&bridge.sqs, &name, &queue_url, &failed).await;
    }
    (StatusCode::ACCEPTED, axum::Json(json!({"status": "OK"}))).into_response()
}

async fn runtime_error(
    State(bridge): State<Arc<BridgeState>>,
    Path((name, id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let detail = String::from_utf8_lossy(&body);
    tracing::error!(
        function = %name,
        request_id = %id,
        "Lambda invocation reported error: {detail}"
    );
    if let Some(inv) = bridge.in_flight.lock().await.remove(&id)
        && let Some(queue_url) = inv.queue_url
        && !inv.messages.is_empty()
    {
        release_failed(&bridge.sqs, &name, &queue_url, &inv.messages).await;
    }
    (StatusCode::ACCEPTED, axum::Json(json!({"status": "OK"}))).into_response()
}

async fn runtime_init_error(Path(name): Path<String>, body: axum::body::Bytes) -> Response {
    let detail = String::from_utf8_lossy(&body);
    tracing::error!(function = %name, "Lambda init error: {detail}");
    (StatusCode::ACCEPTED, axum::Json(json!({"status": "OK"}))).into_response()
}

async fn delete_succeeded(
    sqs: &aws_sdk_sqs::Client,
    function: &str,
    queue_url: &str,
    messages: &[InFlightMessage],
) {
    for chunk in messages.chunks(10) {
        let entries: Vec<DeleteMessageBatchRequestEntry> = chunk
            .iter()
            .enumerate()
            .filter_map(|(i, m)| {
                DeleteMessageBatchRequestEntry::builder()
                    .id(format!("d{i}"))
                    .receipt_handle(&m.receipt_handle)
                    .build()
                    .ok()
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        match tokio::time::timeout(
            SQS_OP_TIMEOUT,
            sqs.delete_message_batch()
                .queue_url(queue_url)
                .set_entries(Some(entries))
                .send(),
        )
        .await
        {
            Ok(Ok(out)) => {
                if !out.failed().is_empty() {
                    tracing::error!(
                        function,
                        failed = out.failed().len(),
                        "DeleteMessageBatch partially failed"
                    );
                }
            }
            Ok(Err(err)) => {
                tracing::error!(
                    function,
                    queue_url,
                    "DeleteMessageBatch failed: {}",
                    DisplayErrorContext(&err)
                );
            }
            Err(_) => {
                tracing::error!(function, queue_url, "DeleteMessageBatch timed out");
            }
        }
    }
}

async fn release_failed(
    sqs: &aws_sdk_sqs::Client,
    function: &str,
    queue_url: &str,
    messages: &[InFlightMessage],
) {
    for chunk in messages.chunks(10) {
        let entries: Vec<ChangeMessageVisibilityBatchRequestEntry> = chunk
            .iter()
            .enumerate()
            .filter_map(|(i, m)| {
                ChangeMessageVisibilityBatchRequestEntry::builder()
                    .id(format!("r{i}"))
                    .receipt_handle(&m.receipt_handle)
                    .visibility_timeout(0)
                    .build()
                    .ok()
            })
            .collect();
        if entries.is_empty() {
            continue;
        }
        match tokio::time::timeout(
            SQS_OP_TIMEOUT,
            sqs.change_message_visibility_batch()
                .queue_url(queue_url)
                .set_entries(Some(entries))
                .send(),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                tracing::error!(
                    function,
                    queue_url,
                    "ChangeMessageVisibilityBatch failed: {}",
                    DisplayErrorContext(&err)
                );
            }
            Err(_) => {
                tracing::error!(
                    function,
                    queue_url,
                    "ChangeMessageVisibilityBatch timed out"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn parses_valid_mappings_and_rejects_bad_ones() {
        let parsed = parse_mappings(DEFAULT_MAPPINGS).expect("default mappings parse");
        assert_eq!(parsed.len(), 6);
        assert_eq!(parsed[0].function, "parsers");
        assert_eq!(parsed[0].queue_name, "ace-rs-parsers");
        assert_eq!(parsed[0].batch_size, 1);
        assert_eq!(parsed[0].timeout_secs, 300);

        for bad in [
            "only:two",
            ":queue:1:10",
            "fn:q:0:10",
            "fn:q:11:10",
            "fn:q:1:0",
        ] {
            assert!(parse_mappings(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_valid_schedules_and_rejects_bad_ones() {
        let parsed = parse_schedules("scheduler:60,collector:300").expect("schedules parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].function, "scheduler");
        assert_eq!(parsed[0].interval_secs, 60);

        for bad in ["scheduler", ":60", "scheduler:0", "scheduler:abc"] {
            assert!(parse_schedules(bad).is_err(), "{bad}");
        }
    }

    /// End-to-end test of the stand-in bridge's SQS `ReportBatchItemFailures` handling against a
    /// local fake SQS endpoint: succeeded messages are deleted via `DeleteMessageBatch` and ONLY
    /// failed `messageId`s have their visibility reset via `ChangeMessageVisibilityBatch`.
    #[tokio::test]
    async fn bridge_deletes_only_succeeded_messages_and_releases_failed_items() {
        use ace_pool::lambda::{LambdaRuntimeClient, SqsBatchHandler, run_sqs_loop};

        #[derive(Default)]
        struct FakeSqs {
            delivered: bool,
            deleted_handles: Vec<String>,
            released_handles: Vec<String>,
        }

        let sqs_state = Arc::new(Mutex::new(FakeSqs::default()));
        let sqs_router = Router::new()
            .fallback(post(
                |State(st): State<Arc<Mutex<FakeSqs>>>,
                 headers: HeaderMap,
                 body: axum::body::Bytes| async move {
                    let target = headers
                        .get("x-amz-target")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let json: Value = serde_json::from_slice(&body).unwrap_or_default();
                    let mut guard = st.lock().await;
                    let resp = match target {
                        "AmazonSQS.ReceiveMessage" => {
                            if guard.delivered {
                                json!({})
                            } else {
                                guard.delivered = true;
                                json!({
                                    "Messages": [
                                        {
                                            "MessageId": "m-ok-1",
                                            "ReceiptHandle": "rh-ok-1",
                                            "Body": "{\"kind\":\"ok\"}"
                                        },
                                        {
                                            "MessageId": "m-fail-2",
                                            "ReceiptHandle": "rh-fail-2",
                                            "Body": "{\"kind\":\"fail\"}"
                                        },
                                        {
                                            "MessageId": "m-ok-3",
                                            "ReceiptHandle": "rh-ok-3",
                                            "Body": "{\"kind\":\"ok\"}"
                                        }
                                    ]
                                })
                            }
                        }
                        "AmazonSQS.DeleteMessageBatch" => {
                            if let Some(entries) = json["Entries"].as_array() {
                                for e in entries {
                                    if let Some(rh) = e["ReceiptHandle"].as_str() {
                                        guard.deleted_handles.push(rh.to_owned());
                                    }
                                }
                            }
                            json!({"Successful": [], "Failed": []})
                        }
                        "AmazonSQS.ChangeMessageVisibilityBatch" => {
                            if let Some(entries) = json["Entries"].as_array() {
                                for e in entries {
                                    if let Some(rh) = e["ReceiptHandle"].as_str() {
                                        guard.released_handles.push(rh.to_owned());
                                    }
                                }
                            }
                            json!({"Successful": [], "Failed": []})
                        }
                        _ => json!({}),
                    };
                    (
                        StatusCode::OK,
                        [(
                            HeaderName::from_static("content-type"),
                            HeaderValue::from_static("application/x-amz-json-1.0"),
                        )],
                        serde_json::to_vec(&resp).unwrap(),
                    )
                },
            ))
            .with_state(sqs_state.clone());

        let sqs_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake sqs");
        let sqs_addr = sqs_listener.local_addr().expect("addr");
        let sqs_server = tokio::spawn(async move {
            axum::serve(sqs_listener, sqs_router)
                .await
                .expect("serve fake sqs");
        });

        let access = Access::from_parts(
            Some("ak".into()),
            Some("sk".into()),
            Some("us-east-1".into()),
            ("K", "S"),
        )
        .expect("access");
        let sdk_config = access.sdk_config().await;
        let sqs = aws_sdk_sqs::Client::from_conf(
            aws_sdk_sqs::config::Builder::from(&sdk_config)
                .endpoint_url(format!("http://{sqs_addr}"))
                .build(),
        );

        let bridge = Arc::new(BridgeState {
            sqs,
            region: "us-east-1".to_owned(),
            sources: HashMap::from([(
                "parsers".to_owned(),
                FunctionSource::Sqs {
                    queue_url: format!("http://{sqs_addr}/000000000000/ace-rs-parsers"),
                    batch_size: 10,
                    timeout: Duration::from_secs(60),
                },
            )]),
            in_flight: Mutex::new(HashMap::new()),
            stop: CancellationToken::new(),
        });

        let rt_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind runtime bridge");
        let rt_addr = rt_listener.local_addr().expect("addr");
        let rt_server = tokio::spawn(async move {
            axum::serve(rt_listener, runtime_router(bridge))
                .await
                .expect("serve runtime bridge");
        });

        struct FailMiddle;
        impl SqsBatchHandler for FailMiddle {
            fn handle_batch<'a>(
                &'a self,
                records: &'a [SqsRecord],
                _trace_id: Option<&'a str>,
                _shutdown: CancellationToken,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SqsBatchResponse> + Send + 'a>>
            {
                let failed: Vec<String> = records
                    .iter()
                    .filter(|r| r.body.contains("\"fail\""))
                    .map(|r| r.message_id.clone())
                    .collect();
                Box::pin(async move { SqsBatchResponse::from_failed_ids(failed) })
            }
        }

        let client = LambdaRuntimeClient::new(&format!("http://{rt_addr}/fn/parsers"))
            .expect("runtime client");
        let stats = run_sqs_loop(&client, &FailMiddle, CancellationToken::new(), Some(1)).await;
        assert_eq!(stats.invocations, 1);
        assert_eq!(stats.records, 3);
        assert_eq!(stats.failures, 1);

        let guard = sqs_state.lock().await;
        assert_eq!(guard.deleted_handles, vec!["rh-ok-1", "rh-ok-3"]);
        assert_eq!(guard.released_handles, vec!["rh-fail-2"]);

        rt_server.abort();
        sqs_server.abort();
    }
}
