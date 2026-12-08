//! AWS Lambda Runtime API client and SQS partial-batch handlers for pools, YARA, scanners,
//! remediation actions and GUI/RTR commands (PLAN.md 8.9, 0007 *Where things run*).
//!
//! Speaks AWS Lambda's documented `2018-06-01` Runtime API over `reqwest` without pulling in an
//! extra runtime crate:
//!
//! - `GET  http://{AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/invocation/next`
//! - `POST http://{AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/invocation/{id}/response`
//! - `POST http://{AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/invocation/{id}/error`
//! - `POST http://{AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/init/error`
//!
//! Every SQS handler returns `{"batchItemFailures":[{"itemIdentifier":"..."}]}`
//! (`ReportBatchItemFailures`), reporting only records whose delivery/claim/reporting failed so
//! SQS retries or redrives them to the DLQ without redelivering succeeded messages. Duplicate SQS
//! deliveries whose `claim_*` call returns `204 No Content` are acknowledged as succeeded.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ace_sdk::wire::DeliveryMessage;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::actions::{self, Handlers, Ran};
use crate::client::{ClientError, LeaseClient};
use crate::commands::{self, CommandConfig};
use crate::modules::ModulesHandle;
use crate::run::run_in_process;
use crate::scanners::{self, ScanBackend, ScannerPoolConfig};
use crate::supervisor::{self, SupervisorConfig};

/// Environment variable set by AWS Lambda with `host:port` of the Runtime API.
pub const LAMBDA_RUNTIME_API_VAR: &str = "AWS_LAMBDA_RUNTIME_API";

const RUNTIME_API_VERSION: &str = "2018-06-01";
const RUNTIME_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RUNTIME_POST_TIMEOUT: Duration = Duration::from_secs(30);
const NEXT_RETRY_BACKOFF: Duration = Duration::from_secs(1);
/// Reserve this much time before `Lambda-Runtime-Deadline-Ms` so in-flight work cancels cleanly
/// and the partial-batch response can still be posted before Lambda kills the container.
const DEADLINE_RESERVE: Duration = Duration::from_secs(2);

/// Errors talking to the AWS Lambda Runtime API.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("{0} is not set")]
    MissingEnv(&'static str),
    #[error("Lambda Runtime API HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Lambda Runtime API answered {status} for {path}: {body}")]
    Status {
        path: String,
        status: u16,
        body: String,
    },
    #[error("Lambda Runtime API response missing required header {0}")]
    MissingHeader(&'static str),
}

/// One invocation delivered by `GET /2018-06-01/runtime/invocation/next`.
#[derive(Debug, Clone)]
pub struct Invocation {
    pub request_id: String,
    pub deadline_ms: Option<u64>,
    pub trace_id: Option<String>,
    pub payload: Vec<u8>,
}

impl Invocation {
    /// Time left until `deadline_ms`, minus [`DEADLINE_RESERVE`] when enough time remains to
    /// cancel cleanly and still post the response.
    pub fn work_budget(&self) -> Option<Duration> {
        let deadline_ms = self.deadline_ms?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())?;
        let remaining = Duration::from_millis(deadline_ms.saturating_sub(now_ms));
        if remaining > DEADLINE_RESERVE + Duration::from_secs(1) {
            Some(remaining - DEADLINE_RESERVE)
        } else {
            Some(remaining)
        }
    }
}

/// HTTP client for the AWS Lambda Runtime API (`2018-06-01`).
#[derive(Debug, Clone)]
pub struct LambdaRuntimeClient {
    base: String,
    /// Dedicated client with no total request timeout: `GET /invocation/next` legitimately blocks
    /// indefinitely while a warm Lambda waits for the next event.
    poll_http: reqwest::Client,
    /// Client with bounded 30 s timeouts for response and error posts.
    post_http: reqwest::Client,
}

impl LambdaRuntimeClient {
    /// Builds a client pointing at `endpoint` (`host:port` or `http://host:port`).
    pub fn new(endpoint: &str) -> Result<Self, RuntimeError> {
        let trimmed = endpoint.trim().trim_end_matches('/');
        let origin = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };
        let poll_http = reqwest::Client::builder()
            .connect_timeout(RUNTIME_CONNECT_TIMEOUT)
            .no_proxy()
            .build()?;
        let post_http = reqwest::Client::builder()
            .connect_timeout(RUNTIME_CONNECT_TIMEOUT)
            .timeout(RUNTIME_POST_TIMEOUT)
            .no_proxy()
            .build()?;
        Ok(Self {
            base: format!("{origin}/{RUNTIME_API_VERSION}/runtime"),
            poll_http,
            post_http,
        })
    }

    /// Builds a client from `AWS_LAMBDA_RUNTIME_API`.
    pub fn from_env() -> Result<Self, RuntimeError> {
        let endpoint = std::env::var(LAMBDA_RUNTIME_API_VAR)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or(RuntimeError::MissingEnv(LAMBDA_RUNTIME_API_VAR))?;
        Self::new(&endpoint)
    }

    /// Polls `GET /invocation/next` for the next Lambda event.
    pub async fn next_invocation(&self) -> Result<Invocation, RuntimeError> {
        let path = "/invocation/next";
        let url = format!("{}{path}", self.base);
        let response = self.poll_http.get(&url).send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(RuntimeError::Status {
                path: path.to_owned(),
                status: status.as_u16(),
                body,
            });
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let request_id = header("lambda-runtime-aws-request-id")
            .ok_or(RuntimeError::MissingHeader("Lambda-Runtime-Aws-Request-Id"))?;
        let deadline_ms = header("lambda-runtime-deadline-ms").and_then(|v| v.parse::<u64>().ok());
        let trace_id = header("lambda-runtime-trace-id");
        let payload = response.bytes().await?.to_vec();
        Ok(Invocation {
            request_id,
            deadline_ms,
            trace_id,
            payload,
        })
    }

    /// Posts the JSON response for `request_id`.
    pub async fn post_response<T: Serialize>(
        &self,
        request_id: &str,
        body: &T,
    ) -> Result<(), RuntimeError> {
        let path = format!("/invocation/{request_id}/response");
        let url = format!("{}{path}", self.base);
        let response = self.post_http.post(&url).json(body).send().await?;
        check_post_status(response, path).await
    }

    /// Posts an invocation error for `request_id`.
    pub async fn post_error(
        &self,
        request_id: &str,
        error_type: &str,
        error_message: &str,
    ) -> Result<(), RuntimeError> {
        let path = format!("/invocation/{request_id}/error");
        let url = format!("{}{path}", self.base);
        let body = LambdaErrorBody {
            error_message,
            error_type,
        };
        let response = self
            .post_http
            .post(&url)
            .header("Lambda-Runtime-Function-Error-Type", error_type)
            .json(&body)
            .send()
            .await?;
        check_post_status(response, path).await
    }

    /// Reports a fatal cold-start initialization error to `/init/error`.
    pub async fn post_init_error(
        &self,
        error_type: &str,
        error_message: &str,
    ) -> Result<(), RuntimeError> {
        let path = "/init/error".to_owned();
        let url = format!("{}{path}", self.base);
        let body = LambdaErrorBody {
            error_message,
            error_type,
        };
        let response = self
            .post_http
            .post(&url)
            .header("Lambda-Runtime-Function-Error-Type", error_type)
            .json(&body)
            .send()
            .await?;
        check_post_status(response, path).await
    }
}

#[derive(Serialize)]
struct LambdaErrorBody<'a> {
    #[serde(rename = "errorMessage")]
    error_message: &'a str,
    #[serde(rename = "errorType")]
    error_type: &'a str,
}

async fn check_post_status(response: reqwest::Response, path: String) -> Result<(), RuntimeError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let body = response.text().await.unwrap_or_default();
    Err(RuntimeError::Status {
        path,
        status: status.as_u16(),
        body,
    })
}

/// SQS event payload delivered by an AWS Lambda SQS event source mapping.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SqsEvent {
    #[serde(rename = "Records", default)]
    pub records: Vec<SqsRecord>,
}

/// One SQS record inside an [`SqsEvent`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SqsRecord {
    #[serde(rename = "messageId")]
    pub message_id: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(rename = "messageAttributes", default)]
    pub message_attributes: BTreeMap<String, SqsMessageAttribute>,
}

/// One SQS message attribute inside [`SqsRecord::message_attributes`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SqsMessageAttribute {
    #[serde(rename = "stringValue", default)]
    pub string_value: Option<String>,
    #[serde(rename = "dataType", default)]
    pub data_type: Option<String>,
}

/// Partial batch failure response for SQS `ReportBatchItemFailures`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsBatchResponse {
    #[serde(rename = "batchItemFailures")]
    pub batch_item_failures: Vec<BatchItemFailure>,
}

impl SqsBatchResponse {
    pub fn from_failed_ids(ids: Vec<String>) -> Self {
        Self {
            batch_item_failures: ids
                .into_iter()
                .map(|item_identifier| BatchItemFailure { item_identifier })
                .collect(),
        }
    }
}

/// One failed message identifier inside [`SqsBatchResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchItemFailure {
    #[serde(rename = "itemIdentifier")]
    pub item_identifier: String,
}

/// Extracts W3C and AWS X-Ray trace propagation headers from an SQS record and optional Lambda
/// invocation trace id (PLAN.md 8.2).
pub fn record_trace_metadata(
    record: &SqsRecord,
    invocation_trace_id: Option<&str>,
) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    for (key, attr) in &record.message_attributes {
        if let Some(value) = attr.string_value.as_deref()
            && !value.is_empty()
        {
            meta.insert(key.to_ascii_lowercase(), value.to_owned());
        }
    }
    if let Some(aws_trace) = record
        .attributes
        .get("AWSTraceHeader")
        .or_else(|| record.attributes.get("awsTraceHeader"))
        && !aws_trace.is_empty()
    {
        meta.entry("x-amzn-trace-id".to_owned())
            .or_insert_with(|| aws_trace.clone());
    }
    if let Some(inv_trace) = invocation_trace_id
        && !inv_trace.is_empty()
    {
        meta.entry("x-amzn-trace-id".to_owned())
            .or_insert_with(|| inv_trace.to_owned());
    }
    meta
}

/// Handler for one SQS batch invocation. Returns the list of failed `messageId`s to report in
/// `batchItemFailures`.
pub trait SqsBatchHandler: Send + Sync {
    fn handle_batch<'a>(
        &'a self,
        records: &'a [SqsRecord],
        invocation_trace_id: Option<&'a str>,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SqsBatchResponse> + Send + 'a>>;
}

/// Invocation error reported to Lambda's `/invocation/{id}/error` endpoint by [`LambdaHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LambdaHandlerError {
    pub error_type: String,
    pub message: String,
}

impl LambdaHandlerError {
    pub fn new(error_type: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error_type: error_type.into(),
            message: message.into(),
        }
    }
}

/// Handler for one generic AWS Lambda invocation (EventBridge schedule, SQS event, or custom JSON
/// payload), returning a JSON value for `/invocation/{id}/response` or an error for
/// `/invocation/{id}/error` (PLAN.md 8.10).
pub trait LambdaHandler: Send + Sync {
    fn handle<'a>(
        &'a self,
        invocation: &'a Invocation,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, LambdaHandlerError>> + Send + 'a>>;
}

/// Statistics for one [`run_sqs_loop`] or [`run_lambda_loop`] run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LambdaLoopStats {
    pub invocations: u64,
    pub records: u64,
    pub failures: u64,
    pub runtime_errors: u64,
}

async fn next_or_stop(
    runtime: &LambdaRuntimeClient,
    stop: &CancellationToken,
    stats: &mut LambdaLoopStats,
) -> Option<Invocation> {
    loop {
        let next = tokio::select! {
            biased;
            () = stop.cancelled() => return None,
            next = runtime.next_invocation() => next,
        };
        match next {
            Ok(inv) => return Some(inv),
            Err(e) => {
                if stop.is_cancelled() {
                    return None;
                }
                stats.runtime_errors += 1;
                tracing::error!("fetching next Lambda invocation failed: {e}");
                tokio::select! {
                    () = stop.cancelled() => return None,
                    () = tokio::time::sleep(NEXT_RETRY_BACKOFF) => {}
                }
            }
        }
    }
}

fn invocation_span(invocation: &Invocation) -> tracing::Span {
    let inv_span = tracing::info_span!(
        "lambda.invocation",
        request_id = %invocation.request_id,
    );
    if let Some(trace_id) = invocation.trace_id.as_deref() {
        let mut meta = BTreeMap::new();
        meta.insert("x-amzn-trace-id".to_owned(), trace_id.to_owned());
        crate::telemetry::set_parent_from_metadata(&inv_span, &meta);
    }
    inv_span
}

fn spawn_deadline_guard(
    invocation: &Invocation,
    cancel: &CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    invocation.work_budget().map(|budget| {
        let cancel = cancel.clone();
        let req_id = invocation.request_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(budget).await;
            tracing::warn!(
                request_id = %req_id,
                "Lambda invocation approaching deadline; cancelling remaining work"
            );
            cancel.cancel();
        })
    })
}

/// Runs the AWS Lambda Runtime API loop for a generic JSON handler (collectors, hunts, scheduler
/// tick; PLAN.md 8.10) until `stop` fires or `max_invocations` is reached.
pub async fn run_lambda_loop(
    runtime: &LambdaRuntimeClient,
    handler: &dyn LambdaHandler,
    stop: CancellationToken,
    max_invocations: Option<u64>,
) -> LambdaLoopStats {
    let mut stats = LambdaLoopStats::default();
    loop {
        if let Some(limit) = max_invocations
            && stats.invocations >= limit
        {
            return stats;
        }
        let Some(invocation) = next_or_stop(runtime, &stop, &mut stats).await else {
            return stats;
        };

        stats.invocations += 1;
        let request_id = invocation.request_id.clone();
        let inv_span = invocation_span(&invocation);

        async {
            let invocation_stop = stop.child_token();
            let deadline_guard = spawn_deadline_guard(&invocation, &invocation_stop);
            let result = handler.handle(&invocation, invocation_stop).await;
            if let Some(guard) = deadline_guard {
                guard.abort();
            }

            match result {
                Ok(response) => {
                    if let Some(failures) =
                        response.get("batchItemFailures").and_then(|v| v.as_array())
                    {
                        stats.failures += failures.len() as u64;
                    }
                    if let Err(e) = runtime.post_response(&request_id, &response).await {
                        stats.runtime_errors += 1;
                        tracing::error!(
                            request_id = %request_id,
                            "posting Lambda invocation response failed: {e}"
                        );
                    }
                }
                Err(err) => {
                    stats.failures += 1;
                    tracing::error!(
                        request_id = %request_id,
                        error_type = %err.error_type,
                        "Lambda invocation failed: {}",
                        err.message
                    );
                    if let Err(post_err) = runtime
                        .post_error(&request_id, &err.error_type, &err.message)
                        .await
                    {
                        stats.runtime_errors += 1;
                        tracing::error!(
                            request_id = %request_id,
                            "posting Lambda invocation error failed: {post_err}"
                        );
                    }
                }
            }
        }
        .instrument(inv_span)
        .await;
    }
}

/// Runs the AWS Lambda Runtime API loop for SQS partial-batch handlers until `stop` fires (or
/// `max_invocations` is reached, when set for tests).
pub async fn run_sqs_loop(
    runtime: &LambdaRuntimeClient,
    handler: &dyn SqsBatchHandler,
    stop: CancellationToken,
    max_invocations: Option<u64>,
) -> LambdaLoopStats {
    let mut stats = LambdaLoopStats::default();
    loop {
        if let Some(limit) = max_invocations
            && stats.invocations >= limit
        {
            return stats;
        }
        let Some(invocation) = next_or_stop(runtime, &stop, &mut stats).await else {
            return stats;
        };

        stats.invocations += 1;
        let request_id = invocation.request_id.clone();
        let inv_span = invocation_span(&invocation);

        async {
            let event: SqsEvent = match serde_json::from_slice(&invocation.payload) {
                Ok(event) => event,
                Err(e) => {
                    stats.runtime_errors += 1;
                    tracing::error!(request_id = %request_id, "invalid SQS event JSON: {e}");
                    if let Err(post_err) = runtime
                        .post_error(&request_id, "InvalidSqsEvent", &e.to_string())
                        .await
                    {
                        tracing::error!(
                            request_id = %request_id,
                            "posting Lambda invocation error failed: {post_err}"
                        );
                    }
                    return;
                }
            };

            let invocation_stop = stop.child_token();
            let deadline_guard = spawn_deadline_guard(&invocation, &invocation_stop);

            stats.records += event.records.len() as u64;
            let response = handler
                .handle_batch(
                    &event.records,
                    invocation.trace_id.as_deref(),
                    invocation_stop,
                )
                .await;
            if let Some(guard) = deadline_guard {
                guard.abort();
            }

            stats.failures += response.batch_item_failures.len() as u64;
            tracing::info!(
                request_id = %request_id,
                records = event.records.len(),
                failures = response.batch_item_failures.len(),
                "completed Lambda SQS batch"
            );
            if let Err(e) = runtime.post_response(&request_id, &response).await {
                stats.runtime_errors += 1;
                tracing::error!(
                    request_id = %request_id,
                    "posting Lambda invocation response failed: {e}"
                );
            }
        }
        .instrument(inv_span)
        .await;
    }
}

/// Optional async hook run at the start of each batch (e.g. YARA checking for a newer ruleset).
pub type PreBatchHook =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// Lambda SQS handler for parser, sandbox-tool and YARA functions (PLAN.md 8.9).
///
/// Processes each SQS record sequentially in a fresh child process under
/// [`crate::ContainmentMode::Lambda`], wiping `config.tmp_dir` between files so warm environments
/// never leak files across tasks. When `DeliveryMessage::Task` carries a per-task `report_token`,
/// that token is used to claim and report the task (requiring no pool token in the parser function's
/// environment).
pub struct ParserLambdaHandler {
    client: LeaseClient,
    modules: ModulesHandle,
    config: SupervisorConfig,
    pre_batch: Option<PreBatchHook>,
}

impl ParserLambdaHandler {
    pub fn new(client: LeaseClient, modules: ModulesHandle, config: SupervisorConfig) -> Self {
        Self {
            client,
            modules,
            config,
            pre_batch: None,
        }
    }

    pub fn with_pre_batch(mut self, hook: PreBatchHook) -> Self {
        self.pre_batch = Some(hook);
        self
    }

    async fn handle_record(
        &self,
        record: &SqsRecord,
        shutdown: &CancellationToken,
    ) -> Result<(), String> {
        let msg: DeliveryMessage = serde_json::from_str(&record.body)
            .map_err(|e| format!("invalid DeliveryMessage JSON: {e}"))?;
        let DeliveryMessage::Task {
            id,
            report_token,
            input,
            ..
        } = msg
        else {
            return Err(format!(
                "unexpected DeliveryMessage variant for parser Lambda: {msg:?}"
            ));
        };
        let claim_client = match report_token.as_deref() {
            Some(tok) if !tok.is_empty() => self.client.with_token(tok),
            _ => self.client.clone(),
        };
        let leased = claim_client
            .claim_task(id)
            .await
            .map_err(|e| format!("claiming task {id} failed: {e}"))?;
        let Some(task) = leased else {
            tracing::info!(
                task = id,
                message_id = %record.message_id,
                "task already claimed, finished or delayed; acknowledging duplicate SQS message"
            );
            return Ok(());
        };
        let modules = self.modules.now();
        match supervisor::run_task_process_with_input(
            &claim_client,
            &modules,
            &self.config,
            task,
            input.as_ref(),
            shutdown,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(ClientError::LeaseLost(task_id)) => {
                tracing::warn!(
                    task = task_id,
                    message_id = %record.message_id,
                    "task lease was lost before reporting; acknowledging SQS message"
                );
                Ok(())
            }
            Err(e) => Err(format!("running task {id} failed: {e}")),
        }
    }
}

impl SqsBatchHandler for ParserLambdaHandler {
    fn handle_batch<'a>(
        &'a self,
        records: &'a [SqsRecord],
        invocation_trace_id: Option<&'a str>,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SqsBatchResponse> + Send + 'a>> {
        Box::pin(async move {
            if let Some(hook) = &self.pre_batch
                && let Err(e) = hook().await
            {
                tracing::error!("pre-batch hook failed; failing all records in batch: {e}");
                return SqsBatchResponse::from_failed_ids(
                    records.iter().map(|r| r.message_id.clone()).collect(),
                );
            }
            let mut failed = Vec::new();
            for record in records {
                if shutdown.is_cancelled() {
                    tracing::warn!(
                        message_id = %record.message_id,
                        "invocation cancelled before record started; reporting batch item failure"
                    );
                    failed.push(record.message_id.clone());
                    continue;
                }
                let span = tracing::info_span!(
                    "lambda.record",
                    message_id = %record.message_id,
                    kind = "parser",
                );
                let meta = record_trace_metadata(record, invocation_trace_id);
                crate::telemetry::set_parent_from_metadata(&span, &meta);
                let result = self.handle_record(record, &shutdown).instrument(span).await;
                if let Err(e) = result {
                    tracing::error!(
                        message_id = %record.message_id,
                        "parser SQS record failed: {e}"
                    );
                    failed.push(record.message_id.clone());
                }
            }
            SqsBatchResponse::from_failed_ids(failed)
        })
    }
}

/// Lambda SQS handler for lookup functions: runs up to `concurrency` tasks concurrently in one
/// process (PLAN.md 8.9, ~10 tasks per SQS batch).
pub struct LookupLambdaHandler {
    client: LeaseClient,
    modules: ModulesHandle,
    concurrency: usize,
}

impl LookupLambdaHandler {
    pub fn new(client: LeaseClient, modules: ModulesHandle, concurrency: usize) -> Self {
        Self {
            client,
            modules,
            concurrency: concurrency.max(1),
        }
    }
}

async fn run_lookup_record(
    client: LeaseClient,
    modules: ModulesHandle,
    record: SqsRecord,
    shutdown: CancellationToken,
) -> Result<(), String> {
    let msg: DeliveryMessage = serde_json::from_str(&record.body)
        .map_err(|e| format!("invalid DeliveryMessage JSON: {e}"))?;
    let DeliveryMessage::Task {
        id, report_token, ..
    } = msg
    else {
        return Err(format!(
            "unexpected DeliveryMessage variant for lookup Lambda: {msg:?}"
        ));
    };
    // Lookup Lambdas hold their pool token so modules can issue core reads
    // (`/api/worker/v1/tasks/{id}/reads/{read}`, which intentionally rejects per-task tokens).
    // Only fall back to the SQS dispatch token when no pool token is configured.
    let claim_client = if client.has_token() {
        client
    } else if let Some(tok) = report_token.as_deref().filter(|t| !t.is_empty()) {
        client.with_token(tok)
    } else {
        client
    };
    let leased = claim_client
        .claim_task(id)
        .await
        .map_err(|e| format!("claiming lookup task {id} failed: {e}"))?;
    let Some(task) = leased else {
        tracing::info!(
            task = id,
            message_id = %record.message_id,
            "lookup task already claimed, finished or delayed; acknowledging duplicate SQS message"
        );
        return Ok(());
    };
    let current = modules.now();
    match run_in_process(&claim_client, &current, task, &shutdown).await {
        Ok(_) => Ok(()),
        Err(ClientError::LeaseLost(task_id)) => {
            tracing::warn!(
                task = task_id,
                message_id = %record.message_id,
                "lookup task lease was lost before reporting; acknowledging SQS message"
            );
            Ok(())
        }
        Err(e) => Err(format!("running lookup task {id} failed: {e}")),
    }
}

impl SqsBatchHandler for LookupLambdaHandler {
    fn handle_batch<'a>(
        &'a self,
        records: &'a [SqsRecord],
        invocation_trace_id: Option<&'a str>,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SqsBatchResponse> + Send + 'a>> {
        Box::pin(async move {
            let slots = Arc::new(Semaphore::new(self.concurrency));
            let mut running: JoinSet<(String, Result<(), String>)> = JoinSet::new();
            let mut succeeded = std::collections::HashSet::with_capacity(records.len());
            for record in records {
                let message_id = record.message_id.clone();
                let permit = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        continue;
                    }
                    permit = slots.clone().acquire_owned() => match permit {
                        Ok(p) => p,
                        Err(_) => {
                            continue;
                        }
                    }
                };
                let span = tracing::info_span!(
                    "lambda.record",
                    message_id = %message_id,
                    kind = "lookup",
                );
                let meta = record_trace_metadata(record, invocation_trace_id);
                crate::telemetry::set_parent_from_metadata(&span, &meta);
                let (client, modules, rec, token) = (
                    self.client.clone(),
                    self.modules.clone(),
                    record.clone(),
                    shutdown.child_token(),
                );
                running.spawn(
                    async move {
                        let _permit = permit;
                        let id = rec.message_id.clone();
                        let res = run_lookup_record(client, modules, rec, token).await;
                        (id, res)
                    }
                    .instrument(span),
                );
            }
            loop {
                let next = if shutdown.is_cancelled() {
                    match tokio::time::timeout(Duration::from_secs(1), running.join_next()).await {
                        Ok(item) => item,
                        Err(_) => {
                            tracing::warn!(
                                remaining = running.len(),
                                "aborting lookup tasks still running past Lambda shutdown grace"
                            );
                            running.abort_all();
                            break;
                        }
                    }
                } else {
                    tokio::select! {
                        // Bounded by `shutdown` (cancelled at the invocation deadline reserve) and
                        // each lookup's HTTP/lease timeout; stragglers are aborted after 1 s above.
                        item = running.join_next() => item,
                        () = shutdown.cancelled() => continue,
                    }
                };
                let Some(joined) = next else {
                    break;
                };
                match joined {
                    Ok((message_id, Ok(()))) => {
                        succeeded.insert(message_id);
                    }
                    Ok((message_id, Err(e))) => {
                        tracing::error!(message_id = %message_id, "lookup SQS record failed: {e}");
                    }
                    Err(e) => {
                        tracing::error!("lookup Lambda task panicked: {e}");
                    }
                }
            }
            // Any record not explicitly marked succeeded (including cancelled or panicked tasks) is
            // reported in original batch order so SQS retries only the failed items.
            let failed: Vec<String> = records
                .iter()
                .filter(|r| !succeeded.contains(&r.message_id))
                .map(|r| r.message_id.clone())
                .collect();
            SqsBatchResponse::from_failed_ids(failed)
        })
    }
}

/// Lambda SQS handler for scanner functions (`phishkit`, 1 scan per invocation, PLAN.md 8.8 & 8.9).
pub struct ScannerLambdaHandler {
    client: LeaseClient,
    backend: Arc<dyn ScanBackend>,
    config: ScannerPoolConfig,
}

impl ScannerLambdaHandler {
    pub fn new(
        client: LeaseClient,
        backend: Arc<dyn ScanBackend>,
        config: ScannerPoolConfig,
    ) -> Self {
        Self {
            client,
            backend,
            config,
        }
    }

    async fn handle_record(
        &self,
        record: &SqsRecord,
        shutdown: &CancellationToken,
    ) -> Result<(), String> {
        let msg: DeliveryMessage = serde_json::from_str(&record.body)
            .map_err(|e| format!("invalid DeliveryMessage JSON: {e}"))?;
        let DeliveryMessage::Scan { id, .. } = msg else {
            return Err(format!(
                "unexpected DeliveryMessage variant for scanner Lambda: {msg:?}"
            ));
        };
        let leased = self
            .client
            .claim_scan(id)
            .await
            .map_err(|e| format!("claiming scan {id} failed: {e}"))?;
        let Some(scan) = leased else {
            tracing::info!(
                scan = id,
                message_id = %record.message_id,
                "scan already claimed, finished or cancelled; acknowledging duplicate SQS message"
            );
            return Ok(());
        };
        scanners::run_one_scan(
            &self.client,
            self.backend.as_ref(),
            &self.config,
            scan,
            shutdown,
        )
        .await
        .map_err(|e| format!("running scan {id} failed: {e}"))
    }
}

impl SqsBatchHandler for ScannerLambdaHandler {
    fn handle_batch<'a>(
        &'a self,
        records: &'a [SqsRecord],
        invocation_trace_id: Option<&'a str>,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SqsBatchResponse> + Send + 'a>> {
        Box::pin(async move {
            let mut failed = Vec::new();
            for record in records {
                if shutdown.is_cancelled() {
                    failed.push(record.message_id.clone());
                    continue;
                }
                let span = tracing::info_span!(
                    "lambda.record",
                    message_id = %record.message_id,
                    kind = "scanner",
                );
                let meta = record_trace_metadata(record, invocation_trace_id);
                crate::telemetry::set_parent_from_metadata(&span, &meta);
                if let Err(e) = self.handle_record(record, &shutdown).instrument(span).await {
                    tracing::error!(
                        message_id = %record.message_id,
                        "scanner SQS record failed: {e}"
                    );
                    failed.push(record.message_id.clone());
                }
            }
            SqsBatchResponse::from_failed_ids(failed)
        })
    }
}

/// Lambda SQS handler for remediation actions, probes, file collectors and GUI/RTR commands
/// (1 per invocation, PLAN.md 8.9).
pub struct ActionLambdaHandler {
    client: LeaseClient,
    handlers: Arc<Handlers>,
    try_limit: Duration,
    commands: Option<CommandConfig>,
}

impl ActionLambdaHandler {
    pub fn new(client: LeaseClient, handlers: Arc<Handlers>) -> Self {
        Self {
            client,
            handlers,
            try_limit: actions::DEFAULT_TRY_LIMIT,
            commands: None,
        }
    }

    pub fn with_try_limit(mut self, limit: Duration) -> Self {
        self.try_limit = limit;
        self
    }

    pub fn with_commands(mut self, commands: CommandConfig) -> Self {
        self.commands = Some(commands);
        self
    }

    async fn handle_record(
        &self,
        record: &SqsRecord,
        shutdown: &CancellationToken,
    ) -> Result<(), String> {
        let msg: DeliveryMessage = serde_json::from_str(&record.body)
            .map_err(|e| format!("invalid DeliveryMessage JSON: {e}"))?;
        match msg {
            DeliveryMessage::Action { id, .. } => {
                let leased = self
                    .client
                    .claim_action(id)
                    .await
                    .map_err(|e| format!("claiming action {id} failed: {e}"))?;
                let Some(action) = leased else {
                    tracing::info!(
                        action = id,
                        message_id = %record.message_id,
                        "action already claimed, completed or delayed; acknowledging duplicate SQS message"
                    );
                    return Ok(());
                };
                match actions::run_one(
                    &self.client,
                    &self.handlers,
                    action,
                    shutdown.child_token(),
                    self.try_limit,
                )
                .await
                {
                    Ran::Ended => Ok(()),
                    Ran::Stopped if !shutdown.is_cancelled() => Ok(()),
                    Ran::Stopped => Err(format!("action {id} stopped by Lambda deadline/shutdown")),
                    Ran::Failed => Err(format!("reporting action {id} failed")),
                }
            }
            DeliveryMessage::Command { id } => {
                let Some(config) = &self.commands else {
                    return Err(format!(
                        "received command {id}, but this Lambda has no command runner configured"
                    ));
                };
                let leased = self
                    .client
                    .claim_command(id)
                    .await
                    .map_err(|e| format!("claiming command {id} failed: {e}"))?;
                let Some(command) = leased else {
                    tracing::info!(
                        command = id,
                        message_id = %record.message_id,
                        "command already claimed, finished or cancelled; acknowledging duplicate SQS message"
                    );
                    return Ok(());
                };
                match commands::run_command(&self.client, config, command, shutdown).await {
                    Ok(_) => Ok(()),
                    Err(ClientError::LeaseLost(cmd_id)) => {
                        tracing::warn!(
                            command = cmd_id,
                            message_id = %record.message_id,
                            "command lease was lost before reporting; acknowledging SQS message"
                        );
                        Ok(())
                    }
                    Err(e) => Err(format!("running command {id} failed: {e}")),
                }
            }
            other => Err(format!(
                "unexpected DeliveryMessage variant for action/command Lambda: {other:?}"
            )),
        }
    }
}

impl SqsBatchHandler for ActionLambdaHandler {
    fn handle_batch<'a>(
        &'a self,
        records: &'a [SqsRecord],
        invocation_trace_id: Option<&'a str>,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = SqsBatchResponse> + Send + 'a>> {
        Box::pin(async move {
            let mut failed = Vec::new();
            for record in records {
                if shutdown.is_cancelled() {
                    failed.push(record.message_id.clone());
                    continue;
                }
                let span = tracing::info_span!(
                    "lambda.record",
                    message_id = %record.message_id,
                    kind = "action",
                );
                let meta = record_trace_metadata(record, invocation_trace_id);
                crate::telemetry::set_parent_from_metadata(&span, &meta);
                if let Err(e) = self.handle_record(record, &shutdown).instrument(span).await {
                    tracing::error!(
                        message_id = %record.message_id,
                        "action/command SQS record failed: {e}"
                    );
                    failed.push(record.message_id.clone());
                }
            }
            SqsBatchResponse::from_failed_ids(failed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqs_batch_response_serializes_aws_report_batch_item_failures_shape() {
        let empty = SqsBatchResponse::from_failed_ids(vec![]);
        assert_eq!(
            serde_json::to_value(&empty).unwrap(),
            serde_json::json!({"batchItemFailures": []})
        );
        let partial = SqsBatchResponse::from_failed_ids(vec!["m-2".into(), "m-7".into()]);
        assert_eq!(
            serde_json::to_value(&partial).unwrap(),
            serde_json::json!({
                "batchItemFailures": [
                    {"itemIdentifier": "m-2"},
                    {"itemIdentifier": "m-7"}
                ]
            })
        );
    }

    #[test]
    fn record_trace_metadata_prefers_message_attributes_then_aws_trace_header_then_invocation() {
        let mut record = SqsRecord {
            message_id: "m-1".into(),
            body: "{}".into(),
            attributes: BTreeMap::from([(
                "AWSTraceHeader".into(),
                "Root=1-67890abc-111111111111111111111111;Parent=2222222222222222;Sampled=1".into(),
            )]),
            message_attributes: BTreeMap::from([(
                "traceparent".into(),
                SqsMessageAttribute {
                    string_value: Some(
                        "00-67890abc111111111111111111111111-3333333333333333-01".into(),
                    ),
                    data_type: Some("String".into()),
                },
            )]),
        };
        let meta = record_trace_metadata(&record, Some("Root=1-00000000-000000000000000000000000"));
        assert_eq!(
            meta.get("traceparent").map(String::as_str),
            Some("00-67890abc111111111111111111111111-3333333333333333-01")
        );
        assert_eq!(
            meta.get("x-amzn-trace-id").map(String::as_str),
            Some("Root=1-67890abc-111111111111111111111111;Parent=2222222222222222;Sampled=1")
        );

        record.attributes.clear();
        let meta = record_trace_metadata(
            &record,
            Some("Root=1-aaaaaaaa-bbbbbbbbbbbbbbbbbbbbbbbb;Sampled=1"),
        );
        assert_eq!(
            meta.get("x-amzn-trace-id").map(String::as_str),
            Some("Root=1-aaaaaaaa-bbbbbbbbbbbbbbbbbbbbbbbb;Sampled=1")
        );
    }
}
