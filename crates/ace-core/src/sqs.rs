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

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use ace_store::aws::Access;
use aws_sdk_sqs::config::BehaviorVersion;
use aws_sdk_sqs::config::timeout::TimeoutConfig;
use aws_sdk_sqs::error::DisplayErrorContext;
use aws_sdk_sqs::types::{MessageAttributeValue, SendMessageBatchRequestEntry};
use opentelemetry::propagation::Injector;
use tokio_util::sync::CancellationToken;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

use crate::api::PoolAccess;
use crate::db::{Db, DbError};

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
/// Optional fallback SQS queue URL for actions (`queue.actions`).
pub const SQS_ACTIONS_QUEUE_VAR: &str = "ACE_RS_SQS_QUEUE_ACTIONS";
/// Optional SQS queue URL for GUI commands (`queue.commands`).
pub const SQS_COMMANDS_QUEUE_VAR: &str = "ACE_RS_SQS_QUEUE_COMMANDS";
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

/// JSON body sent to SQS for each deliverable task, action or command.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliveryMessage {
    Task {
        id: i64,
        root_id: Uuid,
        module: String,
    },
    Action {
        id: i64,
        action_kind: String,
        handler: String,
    },
    Command {
        id: i64,
    },
}

/// Target SQS queue URLs for modules, actions and commands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SqsQueues {
    /// Module key (name or overlay instance) -> SQS queue URL.
    pub modules: BTreeMap<String, String>,
    /// `@<kind>/<handler>` -> SQS queue URL.
    pub actions: BTreeMap<String, String>,
    /// Fallback SQS queue URL for actions not listed in `actions`.
    pub default_actions_queue: Option<String>,
    /// SQS queue URL for GUI commands.
    pub commands_queue: Option<String>,
}

impl SqsQueues {
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
            && self.actions.is_empty()
            && self.default_actions_queue.is_none()
            && self.commands_queue.is_none()
    }

    /// Resolves queue URLs from `ACE_RS_SQS_QUEUE_<POOL>` for each pool in `pools`, plus optional
    /// `ACE_RS_SQS_QUEUE_ACTIONS` and `ACE_RS_SQS_QUEUE_COMMANDS`. Returns `None` when no queue
    /// URL is configured.
    pub fn from_pools(pools: &[PoolAccess], env: &dyn Fn(&str) -> Option<String>) -> Option<Self> {
        let non_empty = |key: &str| {
            env(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let mut queues = SqsQueues::default();
        for pool in pools {
            let suffix = pool.name.to_ascii_uppercase().replace('-', "_");
            let var = format!("{SQS_QUEUE_PREFIX}{suffix}");
            let Some(url) = non_empty(&var) else {
                continue;
            };
            for module in &pool.modules {
                queues.modules.insert(module.clone(), url.clone());
            }
            for (kind, handler) in &pool.actions {
                queues
                    .actions
                    .insert(format!("@{}/{handler}", kind.as_str()), url.clone());
            }
            if pool.commands {
                queues.commands_queue = Some(url);
            }
        }
        if let Some(url) = non_empty(SQS_ACTIONS_QUEUE_VAR) {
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
    pub failed: usize,
}

impl DeliveryReport {
    pub fn total_sent(&self) -> usize {
        self.tasks_sent + self.actions_sent + self.commands_sent
    }
}

/// Delivers committed Postgres queue rows to standard SQS queues and resends missing messages.
#[derive(Clone)]
pub struct SqsDispatcher {
    db: Db,
    sqs: aws_sdk_sqs::Client,
    queues: SqsQueues,
    resend_after: Duration,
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
        })
    }

    /// Runs one delivery and missing-message sweep pass over `queue.tasks`, `queue.actions` and
    /// `queue.commands`.
    pub async fn deliver_once(&self) -> Result<DeliveryReport, SqsError> {
        let mut report = DeliveryReport::default();

        // 1. Tasks
        if !self.queues.modules.is_empty() {
            let mapped_modules: Vec<String> = self.queues.modules.keys().cloned().collect();
            let rows = sqlx::query!(
                r#"SELECT id, root_id, module,
                          extract(epoch FROM run_after - now())::float8 AS "remaining_secs!"
                   FROM queue.tasks
                   WHERE state IN ('queued', 'delayed')
                     AND module = ANY($1)
                     AND (
                         (sqs_sent_at IS NULL AND run_after <= now() + make_interval(secs => $2))
                         OR (sqs_sent_at < now() - make_interval(secs => $3)
                             AND run_after < now() - make_interval(secs => $3))
                     )
                   ORDER BY run_after, id
                   LIMIT $4"#,
                &mapped_modules,
                f64::from(MAX_SQS_DELAY_SECS),
                self.resend_after.as_secs_f64(),
                DELIVERY_BATCH,
            )
            .fetch_all(self.db.pool())
            .await?;

            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                let Some(queue_url) = self.queues.modules.get(&row.module) else {
                    continue;
                };
                let Some(delay) = delay_seconds(row.remaining_secs) else {
                    continue;
                };
                let msg = DeliveryMessage::Task {
                    id: row.id,
                    root_id: row.root_id,
                    module: row.module,
                };
                if let Ok(body) = serde_json::to_string(&msg) {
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
                sqlx::query!(
                    "UPDATE queue.tasks SET sqs_sent_at = now()
                     WHERE id = ANY($1) AND state IN ('queued', 'delayed')",
                    &sent_ids,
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
                sqlx::query!(
                    "UPDATE queue.actions SET sqs_sent_at = now()
                     WHERE id = ANY($1) AND status <> 'COMPLETED' AND lease_owner IS NULL",
                    &sent_ids,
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
            for chunk in queue_entries.chunks(SQS_SEND_BATCH_LIMIT) {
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
                                failed = report.failed,
                                "delivered queued work to SQS"
                            );
                        }
                        if report.tasks_sent < DELIVERY_BATCH as usize
                            && report.actions_sent < DELIVERY_BATCH as usize
                            && report.commands_sent < DELIVERY_BATCH as usize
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
                vec!["file_type".to_owned(), "@commands".to_owned()],
            ),
            PoolAccess::new(
                "lookups",
                "tok",
                vec![
                    "rdap_analyzer".to_owned(),
                    "@remediation/mailbox".to_owned(),
                ],
            ),
        ];
        assert!(SqsQueues::from_pools(&pools, &|_| None).is_none());

        let queues = SqsQueues::from_pools(&pools, &|key| match key {
            "ACE_RS_SQS_QUEUE_PARSERS" => Some("https://sqs.example/parsers".to_owned()),
            "ACE_RS_SQS_QUEUE_LOOKUPS" => Some("https://sqs.example/lookups".to_owned()),
            "ACE_RS_SQS_QUEUE_ACTIONS" => Some("https://sqs.example/actions".to_owned()),
            _ => None,
        })
        .expect("queues");

        assert_eq!(
            queues.modules.get("file_type").map(String::as_str),
            Some("https://sqs.example/parsers")
        );
        assert_eq!(
            queues.modules.get("rdap_analyzer").map(String::as_str),
            Some("https://sqs.example/lookups")
        );
        assert_eq!(
            queues.queue_for_action("remediation", "mailbox"),
            Some("https://sqs.example/lookups")
        );
        assert_eq!(
            queues.queue_for_action("file_collection", "other"),
            Some("https://sqs.example/actions")
        );
        assert_eq!(
            queues.commands_queue.as_deref(),
            Some("https://sqs.example/parsers")
        );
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
