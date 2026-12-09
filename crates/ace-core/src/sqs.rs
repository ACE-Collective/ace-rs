//! SQS task, action and command delivery beside the lease API (PLAN.md 8.6, 0007 *How work moves*).
//!
//! Postgres remains the record of every task (`queue.tasks`), action (`queue.actions`) and command
//! (`queue.commands`). Once a row is committed, the core's SQS dispatcher sends a lightweight
//! delivery message to the target pool/function's standard SQS queue and stamps `sqs_sent_at`:
//!
//! - Immediate work (`run_after <= now()`) is sent with `DelaySeconds = 0`.
//! - Short delays (`0 < run_after - now() <= 15 minutes`) are sent with SQS `DelaySeconds`
//!   (`1..=900`), rounded up so the message does not arrive before `run_after`.
//! - Longer delays (`run_after > now() + 15 minutes`) are left unsent (`sqs_sent_at IS NULL`) in
//!   Postgres until the periodic sweep (or scheduler tick) sees them enter the 15-minute window.
//! - A sweep resends any item whose message failed to send (`sqs_sent_at IS NULL`) or went missing
//!   before being claimed (`sqs_sent_at` and `run_after` both older than `resend_after`).
//! - Consumers claim by id (`Worker::claim_by_id`, `ActionWorker::claim_by_id`,
//!   `CommandWorker::claim_by_id`), so SQS's at-least-once duplicate delivery claims each item once.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use ace_results::Sha256;
use ace_sdk::wire::Presigned;
pub use ace_sdk::wire::{DeliveryInput, DeliveryMessage};
use ace_store::aws::Access;
use aws_sdk_sqs::config::BehaviorVersion;
use aws_sdk_sqs::config::timeout::TimeoutConfig;
use aws_sdk_sqs::error::DisplayErrorContext;
use aws_sdk_sqs::types::{MessageAttributeValue, SendMessageBatchRequestEntry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use opentelemetry::propagation::Injector;
use tokio_util::sync::CancellationToken;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::api::PoolAccess;
use crate::bucket::{ALERT_FILES, Bucket};
use crate::db::{Db, DbError};
use crate::task_token::TaskTokenKey;

/// Optional SQS endpoint URL override (falls back to `AWS_ENDPOINT_URL`).
pub const SQS_ENDPOINT_VAR: &str = "ACE_RS_SQS_ENDPOINT";
/// Optional AWS region override for SQS; falls back to the AWS region chain.
pub const SQS_REGION_VAR: &str = "ACE_RS_SQS_REGION";
/// Optional static access key for SQS (dev/emulator).
pub const SQS_ACCESS_KEY_VAR: &str = "ACE_RS_SQS_ACCESS_KEY";
/// Optional static secret key paired with [`SQS_ACCESS_KEY_VAR`].
pub const SQS_SECRET_KEY_VAR: &str = "ACE_RS_SQS_SECRET_KEY";
/// Prefix for per-pool SQS queue URLs (`ACE_RS_SQS_QUEUE_<POOL>`).
pub const SQS_QUEUE_PREFIX: &str = "ACE_RS_SQS_QUEUE_";
/// Optional SQS queue URL for YARA tasks (`yara_scanner_v3_4`) split off the `parsers` pool.
pub const SQS_YARA_QUEUE_VAR: &str = "ACE_RS_SQS_QUEUE_YARA";
/// Optional fallback SQS queue URL for actions (`queue.actions`).
pub const SQS_ACTIONS_QUEUE_VAR: &str = "ACE_RS_SQS_QUEUE_ACTIONS";
/// Optional SQS queue URL for GUI commands (`queue.commands`).
pub const SQS_COMMANDS_QUEUE_VAR: &str = "ACE_RS_SQS_QUEUE_COMMANDS";

const YARA_MODULE: &str = "yara_scanner_v3_4";
/// Optional resend age in seconds for queued items whose SQS message went missing (default 300 s).
pub const SQS_RESEND_SECONDS_VAR: &str = "ACE_RS_SQS_RESEND_SECONDS";

/// Maximum `DelaySeconds` supported by standard SQS queues (15 minutes).
pub const MAX_SQS_DELAY_SECS: i32 = 900;
/// [`MAX_SQS_DELAY_SECS`] as a [`Duration`].
pub const MAX_SQS_DELAY: Duration = Duration::from_secs(MAX_SQS_DELAY_SECS as u64);
/// Default age after which an unclaimed queued item's missing SQS message is resent.
pub const DEFAULT_RESEND_AFTER: Duration = Duration::from_secs(300);

const SQS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SQS_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const DELIVERY_BATCH: i64 = 100;
const SQS_SEND_BATCH_LIMIT: usize = 10;
const MAX_DRAIN_PASSES: usize = 10;
/// Largest file sent inline in an SQS delivery message (64 KiB raw, ~87 KiB base64). Larger
/// files are delivered via a presigned S3 GET URL (PLAN.md 8.7).
pub const INLINE_INPUT_MAX_BYTES: u64 = 64 * 1024;
/// Combined message-body budget per SQS `SendMessageBatch` call (leaving headroom under SQS's
/// 256 KiB batch limit for message attributes and JSON framing).
const MAX_SQS_BATCH_BYTES: usize = 220 * 1024;

/// Notification channel for newly committed short-delayed rows (`0 < delay <= 15m`).
pub const SQS_DELAYED_CHANNEL: &str = "ace_rs_sqs";

/// Computes the SQS `DelaySeconds` (`0..=900`) for a row whose `run_after - now()` is
/// `remaining_secs`, or `None` when the delay exceeds SQS's 15-minute maximum (leaving it in
/// Postgres for a later sweep / scheduler tick).
pub fn delay_seconds(remaining_secs: f64) -> Option<i32> {
    if !remaining_secs.is_finite() || remaining_secs <= 0.0 {
        return Some(0);
    }
    if remaining_secs > f64::from(MAX_SQS_DELAY_SECS) {
        return None;
    }
    let rounded = remaining_secs.ceil() as i32;
    Some(rounded.clamp(1, MAX_SQS_DELAY_SECS))
}

/// Target SQS queue URLs for modules, actions, commands and scans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SqsQueues {
    /// Module key (name or overlay instance) -> SQS queue URL.
    pub modules: BTreeMap<String, String>,
    /// Module key -> pool name that owns it (for minting per-task tokens, PLAN.md 8.7).
    pub module_pools: BTreeMap<String, String>,
    /// `@<kind>/<handler>` -> SQS queue URL.
    pub actions: BTreeMap<String, String>,
    /// Fallback SQS queue URL for actions not listed in `actions`.
    pub default_actions_queue: Option<String>,
    /// SQS queue URL for GUI commands.
    pub commands_queue: Option<String>,
    /// Scanner name (e.g. `phishkit`) -> SQS queue URL (PLAN.md 8.9).
    pub scans: BTreeMap<String, String>,
}

impl SqsQueues {
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
            && self.actions.is_empty()
            && self.default_actions_queue.is_none()
            && self.commands_queue.is_none()
            && self.scans.is_empty()
    }

    /// Resolves queue URLs from `ACE_RS_SQS_QUEUE_<POOL>` for each pool in `pools`, plus optional
    /// `ACE_RS_SQS_QUEUE_YARA`, `ACE_RS_SQS_QUEUE_ACTIONS`, and `ACE_RS_SQS_QUEUE_COMMANDS`.
    /// Returns `None` when no queue URL is configured.
    ///
    /// When `ACE_RS_SQS_QUEUE_YARA` is set, `yara_scanner_v3_4` routes to that queue while
    /// keeping its `module_pools` entry on `parsers` so per-task dispatch tokens stay valid.
    ///
    /// When `ACE_RS_SQS_QUEUE_ACTIONS` is set, actions hosted by a mixed module+action pool (such
    /// as `lookups`, whose Lambda runs `ACE_RS_LAMBDA_MODE=lookups` while a separate action Lambda
    /// runs `ACE_RS_LAMBDA_MODE=actions`) route to `ACE_RS_SQS_QUEUE_ACTIONS`, matching how
    /// `ACE_RS_SQS_QUEUE_COMMANDS` routes commands off `parsers`. Action-only pools
    /// (`pool.modules.is_empty()`) keep their own `ACE_RS_SQS_QUEUE_<POOL>` queue.
    pub fn from_pools(pools: &[PoolAccess], env: &dyn Fn(&str) -> Option<String>) -> Option<Self> {
        let non_empty = |key: &str| {
            env(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let yara_queue = non_empty(SQS_YARA_QUEUE_VAR);
        let actions_queue = non_empty(SQS_ACTIONS_QUEUE_VAR);
        let mut queues = SqsQueues::default();
        for pool in pools {
            let suffix = pool.name.to_ascii_uppercase().replace('-', "_");
            let var = format!("{SQS_QUEUE_PREFIX}{suffix}");
            let Some(url) = non_empty(&var) else {
                continue;
            };
            for module in &pool.modules {
                let target = if module == YARA_MODULE {
                    yara_queue.as_ref().unwrap_or(&url)
                } else {
                    &url
                };
                queues.modules.insert(module.clone(), target.clone());
                queues
                    .module_pools
                    .insert(module.clone(), pool.name.clone());
            }
            for (kind, handler) in &pool.actions {
                let target = if !pool.modules.is_empty() {
                    actions_queue.as_ref().unwrap_or(&url)
                } else {
                    &url
                };
                queues
                    .actions
                    .insert(format!("@{}/{handler}", kind.as_str()), target.clone());
            }
            for scanner in &pool.scanners {
                queues.scans.insert(scanner.clone(), url.clone());
            }
            if pool.commands {
                queues.commands_queue = Some(url);
            }
        }
        if let Some(url) = actions_queue {
            queues.default_actions_queue = Some(url);
        }
        if let Some(url) = non_empty(SQS_COMMANDS_QUEUE_VAR) {
            queues.commands_queue = Some(url);
        }
        (!queues.is_empty()).then_some(queues)
    }

    fn queue_for_action(&self, kind: &str, handler: &str) -> Option<&str> {
        let key = format!("@{kind}/{handler}");
        self.actions
            .get(&key)
            .map(String::as_str)
            .or(self.default_actions_queue.as_deref())
    }
}

/// Configuration for [`SqsDispatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqsSettings {
    pub endpoint: Option<String>,
    pub access: Access,
    pub queues: SqsQueues,
    pub resend_after: Duration,
}

impl SqsSettings {
    /// Reads SQS delivery configuration from the process environment for `pools`. Returns
    /// `Ok(None)` when no `ACE_RS_SQS_QUEUE_*` variable is configured (keeping SQS delivery off in
    /// pull-only deployments).
    pub fn from_env_for_pools(pools: &[PoolAccess]) -> Result<Option<Self>, SqsError> {
        Self::from_lookup(pools, &|name| std::env::var(name).ok())
    }

    /// Reads SQS delivery configuration through `env`, for tests.
    pub fn from_lookup(
        pools: &[PoolAccess],
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, SqsError> {
        let Some(queues) = SqsQueues::from_pools(pools, env) else {
            return Ok(None);
        };
        let non_empty = |key: &str| {
            env(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let endpoint = non_empty(SQS_ENDPOINT_VAR).or_else(|| non_empty("AWS_ENDPOINT_URL"));
        let access = Access::from_parts(
            env(SQS_ACCESS_KEY_VAR),
            env(SQS_SECRET_KEY_VAR),
            env(SQS_REGION_VAR),
            (SQS_ACCESS_KEY_VAR, SQS_SECRET_KEY_VAR),
        )
        .map_err(|e| SqsError::Config(e.to_string()))?;
        let resend_after = match non_empty(SQS_RESEND_SECONDS_VAR) {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| {
                    SqsError::Config(format!(
                        "{SQS_RESEND_SECONDS_VAR} must be a positive integer (got {raw:?})"
                    ))
                })?;
                if secs == 0 {
                    return Err(SqsError::Config(format!(
                        "{SQS_RESEND_SECONDS_VAR} must be > 0"
                    )));
                }
                Duration::from_secs(secs)
            }
            None => DEFAULT_RESEND_AFTER,
        };
        Ok(Some(Self {
            endpoint,
            access,
            queues,
            resend_after,
        }))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SqsError {
    #[error("SQS delivery configuration: {0}")]
    Config(String),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("SQS {operation} to {queue_url}: {message}")]
    Sqs {
        operation: &'static str,
        queue_url: String,
        message: String,
    },
}

impl From<sqlx::Error> for SqsError {
    fn from(error: sqlx::Error) -> Self {
        SqsError::Db(DbError::Sqlx(error))
    }
}

/// Counts from one [`SqsDispatcher::deliver_once`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryReport {
    pub tasks_sent: usize,
    pub actions_sent: usize,
    pub commands_sent: usize,
    pub scans_sent: usize,
    pub failed: usize,
}

impl DeliveryReport {
    pub fn total_sent(&self) -> usize {
        self.tasks_sent + self.actions_sent + self.commands_sent + self.scans_sent
    }
}

/// Bucket and inline-delivery settings for parser file inputs carried on SQS messages (PLAN.md 8.7).
#[derive(Clone)]
struct InputDelivery {
    bucket: Bucket,
    url_expiry: Duration,
    inline_max_bytes: u64,
    /// When `Some`, attach `DeliveryInput` only for modules in this set (parsers and lookups with
    /// `reads_input_file`). When `None`, attach for every file task.
    modules: Option<HashSet<String>>,
}

/// Signing key and TTL for per-task dispatch tokens carried on SQS messages (PLAN.md 8.7).
#[derive(Clone)]
struct TokenDelivery {
    key: TaskTokenKey,
    ttl: Duration,
}

/// Delivers committed Postgres queue rows to standard SQS queues and resends missing messages.
#[derive(Clone)]
pub struct SqsDispatcher {
    db: Db,
    sqs: aws_sdk_sqs::Client,
    queues: SqsQueues,
    resend_after: Duration,
    inputs: Option<InputDelivery>,
    tokens: Option<TokenDelivery>,
}

struct PendingEntry {
    id: i64,
    queue_url: String,
    delay_seconds: i32,
    body: String,
    kind: &'static str,
}

impl SqsDispatcher {
    /// Builds a dispatcher with bounded connect and operation timeouts.
    pub async fn new(db: Db, settings: &SqsSettings) -> Result<Self, SqsError> {
        let region = tokio::time::timeout(SQS_OPERATION_TIMEOUT, settings.access.region())
            .await
            .map_err(|_| {
                SqsError::Config(format!(
                    "timed out after {}s resolving AWS region",
                    SQS_OPERATION_TIMEOUT.as_secs()
                ))
            })?;
        let mut builder = aws_sdk_sqs::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .credentials_provider(settings.access.credentials(Some(region.clone())))
            .region(region)
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(SQS_CONNECT_TIMEOUT)
                    .operation_timeout(SQS_OPERATION_TIMEOUT)
                    .build(),
            );
        if let Some(endpoint) = &settings.endpoint {
            builder = builder.endpoint_url(endpoint);
        }
        Ok(Self {
            db,
            sqs: aws_sdk_sqs::Client::from_conf(builder.build()),
            queues: settings.queues.clone(),
            resend_after: settings.resend_after,
            inputs: None,
            tokens: None,
        })
    }

    /// Attaches per-task dispatch tokens to every SQS `DeliveryMessage::Task` (PLAN.md 8.7).
    pub fn with_task_tokens(mut self, key: TaskTokenKey, ttl: Duration) -> Self {
        self.tokens = Some(TokenDelivery { key, ttl });
        self
    }

    /// Attaches file task inputs inline (up to [`INLINE_INPUT_MAX_BYTES`]) or via a presigned S3
    /// GET URL (for larger files) so Lambda parsers need no S3 IAM permissions (PLAN.md 8.7).
    pub fn with_bucket(mut self, bucket: Bucket, url_expiry: Duration) -> Self {
        self.inputs = Some(InputDelivery {
            bucket,
            url_expiry,
            inline_max_bytes: INLINE_INPUT_MAX_BYTES,
            modules: None,
        });
        self
    }

    /// Overrides the raw-byte cutoff between inline and presigned S3 delivery (for tests).
    pub fn with_inline_max_bytes(mut self, max_bytes: u64) -> Self {
        if let Some(inputs) = &mut self.inputs {
            inputs.inline_max_bytes = max_bytes;
        }
        self
    }

    /// Restricts `DeliveryInput` attachment to `modules` (parsers and file-reading lookups).
    pub fn with_input_modules(mut self, modules: HashSet<String>) -> Self {
        if let Some(inputs) = &mut self.inputs {
            inputs.modules = Some(modules);
        }
        self
    }

    /// Builds `DeliveryInput::Inline` or `DeliveryInput::Presigned` for a file task, returning
    /// `Ok(None)` when the task does not need file bytes or `Err` when presigning failed.
    async fn build_task_input(
        &self,
        task_id: i64,
        module: &str,
        observable_type: &str,
        observable_value: &str,
        object_size: Option<i64>,
        delay_seconds: i32,
    ) -> Result<Option<DeliveryInput>, ()> {
        let Some(inputs) = &self.inputs else {
            return Ok(None);
        };
        if observable_type != "file" {
            return Ok(None);
        }
        if let Some(allowed) = &inputs.modules
            && !allowed.contains(module)
        {
            return Ok(None);
        }
        let Some(size) = object_size.and_then(|s| u64::try_from(s).ok()) else {
            return Ok(None);
        };
        let Ok(sha256) = observable_value.parse::<Sha256>() else {
            return Ok(None);
        };

        if size <= inputs.inline_max_bytes {
            match inputs.bucket.store().get(ALERT_FILES, &sha256).await {
                Ok(cached) => match tokio::fs::read(&cached.path).await {
                    Ok(bytes) if bytes.len() as u64 == size => {
                        return Ok(Some(DeliveryInput::Inline {
                            sha256,
                            size,
                            data_base64: BASE64_STANDARD.encode(&bytes),
                        }));
                    }
                    Ok(bytes) => {
                        tracing::warn!(
                            task = task_id,
                            %sha256,
                            expected = size,
                            actual = bytes.len(),
                            "cached file size differed from index; falling back to presigned URL"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            task = task_id,
                            %sha256,
                            "reading cached file for inline SQS delivery failed; falling back to presigned URL: {e}"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        task = task_id,
                        %sha256,
                        "fetching file for inline SQS delivery failed; falling back to presigned URL: {e}"
                    );
                }
            }
        }

        let expiry = Duration::from_secs(u64::try_from(delay_seconds).unwrap_or(0))
            .saturating_add(inputs.url_expiry);
        match inputs
            .bucket
            .store()
            .presign_get(ALERT_FILES, &sha256, expiry)
            .await
        {
            Ok(download) => Ok(Some(DeliveryInput::Presigned {
                sha256,
                size,
                download: Presigned {
                    url: download.url,
                    headers: download.headers,
                },
            })),
            Err(e) => {
                tracing::error!(
                    task = task_id,
                    %sha256,
                    "presigning S3 input URL for SQS delivery failed; sweep will retry: {e}"
                );
                Err(())
            }
        }
    }

    /// Runs one delivery and missing-message sweep pass over `queue.tasks`, `queue.actions` and
    /// `queue.commands`.
    pub async fn deliver_once(&self) -> Result<DeliveryReport, SqsError> {
        let mut report = DeliveryReport::default();

        // 1. Tasks
        if !self.queues.modules.is_empty() {
            let mapped_modules: Vec<String> = self.queues.modules.keys().cloned().collect();
            let rows = sqlx::query!(
                r#"SELECT t.id, t.root_id, t.module,
                          t.run_after AS "run_after!",
                          t.updated_at AS "updated_at!",
                          extract(epoch FROM t.run_after - now())::float8 AS "remaining_secs!",
                          o.type AS "observable_type!",
                          o.value AS "observable_value!",
                          obj.size AS "object_size?"
                   FROM queue.tasks t
                   JOIN analysis.observables o ON o.id = t.observable_id
                   LEFT JOIN store.objects obj
                     ON o.type = 'file'
                    AND obj.pool = 'alert_files'
                    AND obj.sha256 = o.value
                    AND obj.state = 'present'
                   WHERE t.state IN ('queued', 'delayed')
                     AND t.module = ANY($1)
                     AND (
                         (t.sqs_sent_at IS NULL AND t.run_after <= now() + make_interval(secs => $2))
                         OR (t.sqs_sent_at < now() - make_interval(secs => $3)
                             AND t.run_after < now() - make_interval(secs => $3))
                     )
                   ORDER BY t.run_after, t.id
                   LIMIT $4"#,
                &mapped_modules,
                f64::from(MAX_SQS_DELAY_SECS),
                self.resend_after.as_secs_f64(),
                DELIVERY_BATCH,
            )
            .fetch_all(self.db.pool())
            .await?;

            let mut entries = Vec::with_capacity(rows.len());
            let mut task_versions: HashMap<
                i64,
                (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
            > = HashMap::with_capacity(rows.len());
            for row in rows {
                let Some(queue_url) = self.queues.modules.get(&row.module) else {
                    continue;
                };
                let Some(delay) = delay_seconds(row.remaining_secs) else {
                    continue;
                };
                let input = match self
                    .build_task_input(
                        row.id,
                        &row.module,
                        &row.observable_type,
                        &row.observable_value,
                        row.object_size,
                        delay,
                    )
                    .await
                {
                    Ok(input) => input,
                    Err(()) => {
                        report.failed += 1;
                        continue;
                    }
                };
                let report_token = self.tokens.as_ref().and_then(|tokens| {
                    let pool = self.queues.module_pools.get(&row.module)?;
                    let ttl = Duration::from_secs(u64::try_from(delay).unwrap_or(0))
                        .saturating_add(tokens.ttl);
                    Some(tokens.key.issue_dispatch(row.id, pool, ttl))
                });
                let msg = DeliveryMessage::Task {
                    id: row.id,
                    root_id: row.root_id,
                    module: row.module,
                    report_token,
                    input,
                };
                if let Ok(body) = serde_json::to_string(&msg) {
                    task_versions.insert(row.id, (row.run_after, row.updated_at));
                    entries.push(PendingEntry {
                        id: row.id,
                        queue_url: queue_url.clone(),
                        delay_seconds: delay,
                        body,
                        kind: "task",
                    });
                }
            }
            let (sent_ids, failed) = self.send_entries(entries).await;
            report.failed += failed;
            if !sent_ids.is_empty() {
                let mut ids = Vec::with_capacity(sent_ids.len());
                let mut run_afters = Vec::with_capacity(sent_ids.len());
                let mut updated_ats = Vec::with_capacity(sent_ids.len());
                for id in &sent_ids {
                    if let Some((run_after, updated_at)) = task_versions.get(id) {
                        ids.push(*id);
                        run_afters.push(*run_after);
                        updated_ats.push(*updated_at);
                    }
                }
                // Match the row's (run_after, updated_at) snapshot so a concurrent claim+hold/delay
                // or wake_held_back while SendMessageBatch was in flight keeps sqs_sent_at = NULL.
                sqlx::query!(
                    "UPDATE queue.tasks AS t
                     SET sqs_sent_at = now()
                     FROM unnest($1::bigint[], $2::timestamptz[], $3::timestamptz[])
                       AS s(id, expected_run_after, expected_updated_at)
                     WHERE t.id = s.id
                       AND t.state IN ('queued', 'delayed')
                       AND t.run_after = s.expected_run_after
                       AND t.updated_at = s.expected_updated_at",
                    &ids,
                    &run_afters,
                    &updated_ats,
                )
                .execute(self.db.pool())
                .await?;
                report.tasks_sent += sent_ids.len();
            }
        }

        // 2. Actions
        if !self.queues.actions.is_empty() || self.queues.default_actions_queue.is_some() {
            let has_default = self.queues.default_actions_queue.is_some();
            let mapped_actions: Vec<String> = self.queues.actions.keys().cloned().collect();
            let rows = sqlx::query!(
                r#"SELECT id, kind::text AS "kind!", handler,
                          run_after AS "run_after!",
                          updated_at,
                          extract(epoch FROM run_after - now())::float8 AS "remaining_secs!"
                   FROM queue.actions
                   WHERE status <> 'COMPLETED'
                     AND lease_owner IS NULL
                     AND ($1::bool OR ('@' || kind::text || '/' || handler) = ANY($2))
                     AND (
                         (sqs_sent_at IS NULL AND run_after <= now() + make_interval(secs => $3))
                         OR (sqs_sent_at < now() - make_interval(secs => $4)
                             AND run_after < now() - make_interval(secs => $4))
                     )
                   ORDER BY run_after, id
                   LIMIT $5"#,
                has_default,
                &mapped_actions,
                f64::from(MAX_SQS_DELAY_SECS),
                self.resend_after.as_secs_f64(),
                DELIVERY_BATCH,
            )
            .fetch_all(self.db.pool())
            .await?;

            let mut entries = Vec::with_capacity(rows.len());
            let mut action_versions: HashMap<
                i64,
                (
                    chrono::DateTime<chrono::Utc>,
                    Option<chrono::DateTime<chrono::Utc>>,
                ),
            > = HashMap::with_capacity(rows.len());
            for row in rows {
                let Some(queue_url) = self.queues.queue_for_action(&row.kind, &row.handler) else {
                    continue;
                };
                let Some(delay) = delay_seconds(row.remaining_secs) else {
                    continue;
                };
                let msg = DeliveryMessage::Action {
                    id: row.id,
                    action_kind: row.kind,
                    handler: row.handler,
                };
                if let Ok(body) = serde_json::to_string(&msg) {
                    action_versions.insert(row.id, (row.run_after, row.updated_at));
                    entries.push(PendingEntry {
                        id: row.id,
                        queue_url: queue_url.to_owned(),
                        delay_seconds: delay,
                        body,
                        kind: "action",
                    });
                }
            }
            let (sent_ids, failed) = self.send_entries(entries).await;
            report.failed += failed;
            if !sent_ids.is_empty() {
                let mut ids = Vec::with_capacity(sent_ids.len());
                let mut run_afters = Vec::with_capacity(sent_ids.len());
                let mut updated_ats: Vec<Option<chrono::DateTime<chrono::Utc>>> =
                    Vec::with_capacity(sent_ids.len());
                for id in &sent_ids {
                    if let Some((run_after, updated_at)) = action_versions.get(id) {
                        ids.push(*id);
                        run_afters.push(*run_after);
                        updated_ats.push(*updated_at);
                    }
                }
                sqlx::query!(
                    "UPDATE queue.actions AS a
                     SET sqs_sent_at = now()
                     FROM unnest($1::bigint[], $2::timestamptz[], $3::timestamptz[])
                       AS s(id, expected_run_after, expected_updated_at)
                     WHERE a.id = s.id
                       AND a.status <> 'COMPLETED'
                       AND a.lease_owner IS NULL
                       AND a.run_after = s.expected_run_after
                       AND a.updated_at IS NOT DISTINCT FROM s.expected_updated_at",
                    &ids,
                    &run_afters,
                    &updated_ats as &[Option<chrono::DateTime<chrono::Utc>>],
                )
                .execute(self.db.pool())
                .await?;
                report.actions_sent += sent_ids.len();
            }
        }

        // 3. Commands
        if let Some(queue_url) = &self.queues.commands_queue {
            let ids = sqlx::query_scalar!(
                "SELECT id FROM queue.commands
                 WHERE state = 'queued'
                   AND (sqs_sent_at IS NULL OR sqs_sent_at < now() - make_interval(secs => $1))
                 ORDER BY id
                 LIMIT $2",
                self.resend_after.as_secs_f64(),
                DELIVERY_BATCH,
            )
            .fetch_all(self.db.pool())
            .await?;

            let mut entries = Vec::with_capacity(ids.len());
            for id in ids {
                let msg = DeliveryMessage::Command { id };
                if let Ok(body) = serde_json::to_string(&msg) {
                    entries.push(PendingEntry {
                        id,
                        queue_url: queue_url.clone(),
                        delay_seconds: 0,
                        body,
                        kind: "command",
                    });
                }
            }
            let (sent_ids, failed) = self.send_entries(entries).await;
            report.failed += failed;
            if !sent_ids.is_empty() {
                sqlx::query!(
                    "UPDATE queue.commands SET sqs_sent_at = now()
                     WHERE id = ANY($1) AND state = 'queued'",
                    &sent_ids,
                )
                .execute(self.db.pool())
                .await?;
                report.commands_sent += sent_ids.len();
            }
        }

        // 4. Scans (PLAN.md 8.9)
        if !self.queues.scans.is_empty() {
            let scanners: Vec<String> = self.queues.scans.keys().cloned().collect();
            let rows = sqlx::query!(
                "SELECT id, root_id, scanner
                 FROM queue.scans
                 WHERE state = 'queued'
                   AND scanner = ANY($1)
                   AND (sqs_sent_at IS NULL OR sqs_sent_at < now() - make_interval(secs => $2))
                 ORDER BY id
                 LIMIT $3",
                &scanners,
                self.resend_after.as_secs_f64(),
                DELIVERY_BATCH,
            )
            .fetch_all(self.db.pool())
            .await?;

            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                let Some(queue_url) = self.queues.scans.get(&row.scanner) else {
                    continue;
                };
                let msg = DeliveryMessage::Scan {
                    id: row.id,
                    root_id: row.root_id,
                    scanner: row.scanner,
                };
                if let Ok(body) = serde_json::to_string(&msg) {
                    entries.push(PendingEntry {
                        id: row.id,
                        queue_url: queue_url.clone(),
                        delay_seconds: 0,
                        body,
                        kind: "scan",
                    });
                }
            }
            let (sent_ids, failed) = self.send_entries(entries).await;
            report.failed += failed;
            if !sent_ids.is_empty() {
                sqlx::query!(
                    "UPDATE queue.scans SET sqs_sent_at = now()
                     WHERE id = ANY($1) AND state = 'queued'",
                    &sent_ids,
                )
                .execute(self.db.pool())
                .await?;
                report.scans_sent += sent_ids.len();
            }
        }

        Ok(report)
    }

    /// Sends `entries` grouped by queue URL in SQS `SendMessageBatch` chunks of at most 10.
    /// Returns `(accepted_row_ids, failed_count)`.
    async fn send_entries(&self, entries: Vec<PendingEntry>) -> (Vec<i64>, usize) {
        if entries.is_empty() {
            return (Vec::new(), 0);
        }
        let mut by_queue: BTreeMap<String, Vec<PendingEntry>> = BTreeMap::new();
        for entry in entries {
            by_queue
                .entry(entry.queue_url.clone())
                .or_default()
                .push(entry);
        }
        let trace_attrs = current_trace_attributes();
        let mut accepted = Vec::new();
        let mut failed = 0;

        for (queue_url, queue_entries) in by_queue {
            for chunk in
                chunk_entries_by_size(&queue_entries, SQS_SEND_BATCH_LIMIT, MAX_SQS_BATCH_BYTES)
            {
                let mut id_map: HashMap<String, i64> = HashMap::with_capacity(chunk.len());
                let mut batch = Vec::with_capacity(chunk.len());
                for (idx, item) in chunk.iter().enumerate() {
                    let entry_id = format!("m{idx}");
                    id_map.insert(entry_id.clone(), item.id);
                    let mut builder = SendMessageBatchRequestEntry::builder()
                        .id(entry_id)
                        .message_body(&item.body)
                        .delay_seconds(item.delay_seconds);
                    if let Ok(kind_attr) = MessageAttributeValue::builder()
                        .data_type("String")
                        .string_value(item.kind)
                        .build()
                    {
                        builder = builder.message_attributes("ace_kind", kind_attr);
                    }
                    for (k, v) in &trace_attrs {
                        if let Ok(attr) = MessageAttributeValue::builder()
                            .data_type("String")
                            .string_value(v)
                            .build()
                        {
                            builder = builder.message_attributes(k, attr);
                        }
                    }
                    match builder.build() {
                        Ok(built) => batch.push(built),
                        Err(e) => {
                            tracing::error!(
                                id = item.id,
                                kind = item.kind,
                                queue_url = %queue_url,
                                "building SQS batch entry failed: {e}"
                            );
                            failed += 1;
                        }
                    }
                }
                if batch.is_empty() {
                    continue;
                }
                match self
                    .sqs
                    .send_message_batch()
                    .queue_url(&queue_url)
                    .set_entries(Some(batch))
                    .send()
                    .await
                {
                    Ok(resp) => {
                        for ok in resp.successful() {
                            if let Some(&row_id) = id_map.get(ok.id()) {
                                accepted.push(row_id);
                            }
                        }
                        for err in resp.failed() {
                            let row_id = id_map.get(err.id()).copied();
                            tracing::error!(
                                row_id = ?row_id,
                                queue_url = %queue_url,
                                code = %err.code(),
                                message = err.message().unwrap_or(""),
                                "SQS SendMessageBatch entry failed; sweep will retry"
                            );
                            failed += 1;
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            queue_url = %queue_url,
                            count = chunk.len(),
                            "SQS SendMessageBatch failed; sweep will retry: {}",
                            DisplayErrorContext(&e)
                        );
                        failed += chunk.len();
                    }
                }
            }
        }
        (accepted, failed)
    }

    /// Runs the SQS delivery loop until `stop`: wakes immediately on Postgres commit notifications
    /// (`ace_rs_tasks` and `ace_rs_sqs`) and also sweeps every `sweep_interval` for missing
    /// messages or delayed rows entering the 15-minute window.
    pub async fn run(self, sweep_interval: Duration, stop: CancellationToken) {
        let mut tasks_sub = match self.db.notifications().subscribe("ace_rs_tasks").await {
            Ok(sub) => Some(sub),
            Err(e) => {
                tracing::warn!(
                    "SQS dispatcher couldn't subscribe to ace_rs_tasks; polling only: {e}"
                );
                None
            }
        };
        let mut sqs_sub = match self.db.notifications().subscribe(SQS_DELAYED_CHANNEL).await {
            Ok(sub) => Some(sub),
            Err(e) => {
                tracing::warn!(
                    "SQS dispatcher couldn't subscribe to {SQS_DELAYED_CHANNEL}; polling only: {e}"
                );
                None
            }
        };
        tracing::info!(
            modules = self.queues.modules.len(),
            actions = self.queues.actions.len(),
            scans = self.queues.scans.len(),
            has_default_actions = self.queues.default_actions_queue.is_some(),
            has_commands = self.queues.commands_queue.is_some(),
            resend_seconds = self.resend_after.as_secs(),
            "delivering queued work to SQS"
        );
        loop {
            for _ in 0..MAX_DRAIN_PASSES {
                if stop.is_cancelled() {
                    return;
                }
                match self.deliver_once().await {
                    Ok(report) => {
                        if report.total_sent() > 0 {
                            tracing::debug!(
                                tasks = report.tasks_sent,
                                actions = report.actions_sent,
                                commands = report.commands_sent,
                                scans = report.scans_sent,
                                failed = report.failed,
                                "delivered queued work to SQS"
                            );
                        }
                        if report.tasks_sent < DELIVERY_BATCH as usize
                            && report.actions_sent < DELIVERY_BATCH as usize
                            && report.commands_sent < DELIVERY_BATCH as usize
                            && report.scans_sent < DELIVERY_BATCH as usize
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::error!("SQS delivery sweep failed: {e:#}");
                        break;
                    }
                }
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(sweep_interval) => {}
                _ = async {
                    if let Some(sub) = tasks_sub.as_mut() {
                        let _ = sub.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(sub) = sqs_sub.as_mut() {
                        let _ = sub.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
    }
}

struct TraceAttrInjector(HashMap<String, String>);

impl Injector for TraceAttrInjector {
    fn set(&mut self, key: &str, value: String) {
        if !value.is_empty() {
            self.0.insert(key.to_owned(), value);
        }
    }
}

fn current_trace_attributes() -> HashMap<String, String> {
    let cx = tracing::Span::current().context();
    let mut injector = TraceAttrInjector(HashMap::new());
    opentelemetry::global::get_text_map_propagator(|p| p.inject_context(&cx, &mut injector));
    injector.0
}

/// Test helpers for creating, receiving from and purging SQS queues against AWS Emulator.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;

    /// An SQS client for tests that create queues and receive/delete messages in AWS Emulator.
    pub struct TestSqs {
        pub client: aws_sdk_sqs::Client,
    }

    impl TestSqs {
        pub async fn new(endpoint: &str, access: &Access) -> Result<Self, SqsError> {
            let region = access.region().await;
            let conf = aws_sdk_sqs::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .credentials_provider(access.credentials(Some(region.clone())))
                .region(region)
                .endpoint_url(endpoint)
                .timeout_config(
                    TimeoutConfig::builder()
                        .connect_timeout(SQS_CONNECT_TIMEOUT)
                        .operation_timeout(SQS_OPERATION_TIMEOUT)
                        .build(),
                )
                .build();
            Ok(Self {
                client: aws_sdk_sqs::Client::from_conf(conf),
            })
        }

        pub async fn create_queue(&self, name: &str) -> Result<String, SqsError> {
            let resp = self
                .client
                .create_queue()
                .queue_name(name)
                .send()
                .await
                .map_err(|e| SqsError::Sqs {
                    operation: "CreateQueue",
                    queue_url: name.to_owned(),
                    message: DisplayErrorContext(&e).to_string(),
                })?;
            resp.queue_url()
                .map(str::to_owned)
                .ok_or_else(|| SqsError::Config(format!("CreateQueue {name} returned no URL")))
        }

        pub async fn receive_all(
            &self,
            queue_url: &str,
            max: i32,
        ) -> Result<Vec<(String, Option<String>)>, SqsError> {
            let resp = self
                .client
                .receive_message()
                .queue_url(queue_url)
                .max_number_of_messages(max.clamp(1, 10))
                .wait_time_seconds(0)
                .send()
                .await
                .map_err(|e| SqsError::Sqs {
                    operation: "ReceiveMessage",
                    queue_url: queue_url.to_owned(),
                    message: DisplayErrorContext(&e).to_string(),
                })?;
            Ok(resp
                .messages()
                .iter()
                .filter_map(|m| Some((m.body()?.to_owned(), m.receipt_handle().map(str::to_owned))))
                .collect())
        }

        pub async fn delete_message(
            &self,
            queue_url: &str,
            receipt_handle: &str,
        ) -> Result<(), SqsError> {
            self.client
                .delete_message()
                .queue_url(queue_url)
                .receipt_handle(receipt_handle)
                .send()
                .await
                .map_err(|e| SqsError::Sqs {
                    operation: "DeleteMessage",
                    queue_url: queue_url.to_owned(),
                    message: DisplayErrorContext(&e).to_string(),
                })?;
            Ok(())
        }

        pub async fn delayed_count(&self, queue_url: &str) -> Result<usize, SqsError> {
            use aws_sdk_sqs::types::QueueAttributeName;
            let resp = self
                .client
                .get_queue_attributes()
                .queue_url(queue_url)
                .attribute_names(QueueAttributeName::ApproximateNumberOfMessagesDelayed)
                .send()
                .await
                .map_err(|e| SqsError::Sqs {
                    operation: "GetQueueAttributes",
                    queue_url: queue_url.to_owned(),
                    message: DisplayErrorContext(&e).to_string(),
                })?;
            let count = resp
                .attributes()
                .and_then(|a| a.get(&QueueAttributeName::ApproximateNumberOfMessagesDelayed))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            Ok(count)
        }

        pub async fn delete_queue(&self, queue_url: &str) -> Result<(), SqsError> {
            self.client
                .delete_queue()
                .queue_url(queue_url)
                .send()
                .await
                .map_err(|e| SqsError::Sqs {
                    operation: "DeleteQueue",
                    queue_url: queue_url.to_owned(),
                    message: DisplayErrorContext(&e).to_string(),
                })?;
            Ok(())
        }
    }
}

/// Splits `entries` into slices that obey both SQS's per-batch entry count limit (`max_entries`)
/// and combined body byte limit (`max_bytes`). A single entry larger than `max_bytes` is sent in
/// its own 1-element slice rather than dropped.
fn chunk_entries_by_size(
    entries: &[PendingEntry],
    max_entries: usize,
    max_bytes: usize,
) -> Vec<&[PendingEntry]> {
    let mut chunks = Vec::new();
    let mut start = 0;
    let mut bytes = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let len = entry.body.len();
        let count = idx - start;
        if count > 0 && (count >= max_entries || bytes.saturating_add(len) > max_bytes) {
            chunks.push(&entries[start..idx]);
            start = idx;
            bytes = len;
        } else {
            bytes = bytes.saturating_add(len);
        }
    }
    if start < entries.len() {
        chunks.push(&entries[start..]);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_seconds_splits_at_fifteen_minutes() {
        assert_eq!(delay_seconds(-5.0), Some(0));
        assert_eq!(delay_seconds(0.0), Some(0));
        assert_eq!(delay_seconds(0.1), Some(1));
        assert_eq!(delay_seconds(300.0), Some(300));
        assert_eq!(delay_seconds(899.2), Some(900));
        assert_eq!(delay_seconds(900.0), Some(900));
        assert_eq!(delay_seconds(900.1), None);
        assert_eq!(delay_seconds(1200.0), None);
    }

    #[test]
    fn queues_map_pools_actions_and_commands_from_env() {
        let pools = vec![
            PoolAccess::new(
                "parsers",
                "tok",
                vec![
                    "file_type".to_owned(),
                    "yara_scanner_v3_4".to_owned(),
                    "@commands".to_owned(),
                ],
            ),
            PoolAccess::new(
                "lookups",
                "tok",
                vec![
                    "rdap_analyzer".to_owned(),
                    "@remediation/mailbox".to_owned(),
                ],
            ),
            PoolAccess::new("dedicated", "tok", vec!["@remediation/isolated".to_owned()]),
        ];
        assert!(SqsQueues::from_pools(&pools, &|_| None).is_none());

        let queues = SqsQueues::from_pools(&pools, &|key| match key {
            "ACE_RS_SQS_QUEUE_PARSERS" => Some("https://sqs.example/parsers".to_owned()),
            "ACE_RS_SQS_QUEUE_YARA" => Some("https://sqs.example/yara".to_owned()),
            "ACE_RS_SQS_QUEUE_LOOKUPS" => Some("https://sqs.example/lookups".to_owned()),
            "ACE_RS_SQS_QUEUE_DEDICATED" => Some("https://sqs.example/dedicated".to_owned()),
            "ACE_RS_SQS_QUEUE_ACTIONS" => Some("https://sqs.example/actions".to_owned()),
            _ => None,
        })
        .expect("queues");

        assert_eq!(
            queues.modules.get("file_type").map(String::as_str),
            Some("https://sqs.example/parsers")
        );
        assert_eq!(
            queues.modules.get("yara_scanner_v3_4").map(String::as_str),
            Some("https://sqs.example/yara")
        );
        assert_eq!(
            queues
                .module_pools
                .get("yara_scanner_v3_4")
                .map(String::as_str),
            Some("parsers")
        );
        assert_eq!(
            queues.modules.get("rdap_analyzer").map(String::as_str),
            Some("https://sqs.example/lookups")
        );
        assert_eq!(
            queues.queue_for_action("remediation", "mailbox"),
            Some("https://sqs.example/actions")
        );
        assert_eq!(
            queues.queue_for_action("remediation", "isolated"),
            Some("https://sqs.example/dedicated")
        );
        assert_eq!(
            queues.queue_for_action("file_collection", "other"),
            Some("https://sqs.example/actions")
        );
        assert_eq!(
            queues.commands_queue.as_deref(),
            Some("https://sqs.example/parsers")
        );
        assert_eq!(
            queues.module_pools.get("file_type").map(String::as_str),
            Some("parsers")
        );

        // Without ACE_RS_SQS_QUEUE_ACTIONS or ACE_RS_SQS_QUEUE_YARA, a pool's actions and YARA
        // stay on its own queue.
        let without_overrides = SqsQueues::from_pools(&pools, &|key| match key {
            "ACE_RS_SQS_QUEUE_PARSERS" => Some("https://sqs.example/parsers".to_owned()),
            "ACE_RS_SQS_QUEUE_LOOKUPS" => Some("https://sqs.example/lookups".to_owned()),
            _ => None,
        })
        .expect("queues");
        assert_eq!(
            without_overrides.queue_for_action("remediation", "mailbox"),
            Some("https://sqs.example/lookups")
        );
        assert_eq!(
            without_overrides
                .modules
                .get("yara_scanner_v3_4")
                .map(String::as_str),
            Some("https://sqs.example/parsers")
        );
    }

    #[test]
    fn batch_chunking_respects_count_and_byte_limits() {
        let entry = |id: i64, size: usize| PendingEntry {
            id,
            queue_url: "https://sqs.example/q".to_owned(),
            delay_seconds: 0,
            body: "x".repeat(size),
            kind: "task",
        };
        let entries = vec![
            entry(1, 90_000),
            entry(2, 90_000),
            entry(3, 90_000),
            entry(4, 10_000),
        ];
        let chunks = chunk_entries_by_size(&entries, 10, 220_000);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 2);
        assert_eq!(chunks[1].len(), 2);

        let many: Vec<PendingEntry> = (0..12).map(|i| entry(i, 100)).collect();
        let by_count = chunk_entries_by_size(&many, 10, 220_000);
        assert_eq!(by_count.len(), 2);
        assert_eq!(by_count[0].len(), 10);
        assert_eq!(by_count[1].len(), 2);
    }

    #[test]
    fn settings_rejects_zero_or_invalid_resend_seconds() {
        let pools = vec![PoolAccess::new(
            "parsers",
            "tok",
            vec!["file_type".to_owned()],
        )];
        let zero = SqsSettings::from_lookup(&pools, &|key| match key {
            "ACE_RS_SQS_QUEUE_PARSERS" => Some("https://sqs.example/parsers".to_owned()),
            "ACE_RS_SQS_RESEND_SECONDS" => Some("0".to_owned()),
            _ => None,
        });
        assert!(zero.is_err());

        let bad = SqsSettings::from_lookup(&pools, &|key| match key {
            "ACE_RS_SQS_QUEUE_PARSERS" => Some("https://sqs.example/parsers".to_owned()),
            "ACE_RS_SQS_RESEND_SECONDS" => Some("soon".to_owned()),
            _ => None,
        });
        assert!(bad.is_err());
    }
}
