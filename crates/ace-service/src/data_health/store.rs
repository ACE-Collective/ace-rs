//! What the `data-health` process keeps between runs. It writes as itself, not for an actor; what
//! an analyst asks for goes through `Service` (`super::reads`).

use std::collections::BTreeMap;

use ace_core::db::Db;
use ace_data_health::lifecycle::{self, RunSummary, Scope, Tracked, Tracking, Transitions};
use ace_data_health::parsers::ParserChange;
use ace_data_health::report::Report;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::types::Json;
use uuid::Uuid;

use crate::{Service, ServiceError};

/// The advisory lock that serializes the writers of the findings: a full check and a re-check.
const FINDINGS_LOCK: i64 = 0x6461_7461_6865_616c;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobRow {
    pub job: String,
    pub last_started: Option<DateTime<Utc>>,
    pub last_finished: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub outcome: Option<String>,
    pub last_ok: Option<DateTime<Utc>>,
    pub failing_since: Option<DateTime<Utc>>,
    pub last_failure: Option<String>,
    pub inputs: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verification {
    pub id: Uuid,
    pub kind: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct DataHealthStore {
    pub(super) db: Db,
}

impl Service {
    pub fn data_health_store(&self) -> DataHealthStore {
        DataHealthStore {
            db: self.gate.db().clone(),
        }
    }
}

impl DataHealthStore {
    pub fn new(db: Db) -> DataHealthStore {
        DataHealthStore { db }
    }

    pub async fn job(&self, job: &str) -> Result<Option<JobRow>, ServiceError> {
        Ok(sqlx::query_as!(
            JobRow,
            "SELECT job, last_started, last_finished, duration_seconds, outcome, last_ok,
                    failing_since, last_failure, inputs
             FROM data_health.jobs WHERE job = $1",
            job
        )
        .fetch_optional(self.db.pool())
        .await?)
    }

    pub async fn job_started(&self, job: &str, inputs: Option<&str>) -> Result<(), ServiceError> {
        sqlx::query!(
            "INSERT INTO data_health.jobs (job, last_started, inputs) VALUES ($1, now(), $2)
             ON CONFLICT (job) DO UPDATE SET last_started = now(), inputs = $2",
            job,
            inputs
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// A run shutdown cut short did not happen: the job is due again at once.
    pub async fn job_cut_short(&self, job: &str) -> Result<(), ServiceError> {
        sqlx::query!(
            "UPDATE data_health.jobs SET last_started = NULL WHERE job = $1",
            job
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Records how a run went, and logs when the job starts failing or recovers.
    pub async fn job_finished(
        &self,
        job: &str,
        duration_seconds: i64,
        failure: Option<&str>,
    ) -> Result<(), ServiceError> {
        let failure = failure.map(|f| f.chars().take(1000).collect::<String>());
        let failing_before = self.job(job).await?.and_then(|j| j.failing_since);
        let outcome = if failure.is_some() { "failed" } else { "ok" };
        sqlx::query!(
            "UPDATE data_health.jobs SET
                 last_finished = now(), duration_seconds = $2, outcome = $3,
                 last_ok = CASE WHEN $4::text IS NULL THEN now() ELSE last_ok END,
                 failing_since = CASE WHEN $4::text IS NULL THEN NULL ELSE COALESCE(failing_since, now()) END,
                 last_failure = $4
             WHERE job = $1",
            job,
            duration_seconds,
            outcome,
            failure,
        )
        .execute(self.db.pool())
        .await?;
        match (&failure, failing_before) {
            (Some(error), None) => tracing::error!(job, error, "data health job is failing"),
            (Some(error), Some(_)) => tracing::warn!(job, error, "data health job run failed"),
            (None, Some(since)) => {
                tracing::info!(job, failing_since = %since, "data health job recovered")
            }
            (None, None) => {}
        }
        Ok(())
    }

    pub async fn document(&self, key: &str) -> Result<Option<Value>, ServiceError> {
        Ok(sqlx::query_scalar!(
            r#"SELECT value AS "value: Json<Value>" FROM data_health.documents WHERE key = $1"#,
            key
        )
        .fetch_optional(self.db.pool())
        .await?
        .map(|v| v.0))
    }

    pub async fn put_document(&self, key: &str, value: &Value) -> Result<(), ServiceError> {
        sqlx::query!(
            "INSERT INTO data_health.documents (key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()",
            key,
            value
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    pub async fn findings(&self) -> Result<BTreeMap<String, Tracked>, ServiceError> {
        let rows = sqlx::query_scalar!(
            r#"SELECT finding AS "finding: Json<Value>" FROM data_health.findings"#
        )
        .fetch_all(self.db.pool())
        .await?;
        decode_findings(rows)
    }

    /// Folds a run's report into the tracked findings, in one transaction under a lock, and keeps
    /// what resolved for 30 days.
    pub async fn apply_report(
        &self,
        report: &Report,
        tracking: Tracking,
        scope: Scope,
    ) -> Result<(BTreeMap<String, Tracked>, Transitions), ServiceError> {
        let mut tx = self.db.begin().await?;
        sqlx::query!("SELECT pg_advisory_xact_lock($1)", FINDINGS_LOCK)
            .execute(tx.conn())
            .await?;
        let now: DateTime<Utc> = sqlx::query_scalar!(r#"SELECT now() AS "now!""#)
            .fetch_one(tx.conn())
            .await?;
        let previous = decode_findings(
            sqlx::query_scalar!(
                r#"SELECT finding AS "finding: Json<Value>" FROM data_health.findings"#
            )
            .fetch_all(tx.conn())
            .await?,
        )?;
        let (state, transitions) = lifecycle::update(&previous, report, tracking, scope, now);
        sqlx::query!("DELETE FROM data_health.findings")
            .execute(tx.conn())
            .await?;
        for (id, finding) in &state {
            let status = match finding.status {
                lifecycle::State::Pending => "pending",
                lifecycle::State::Open => "open",
            };
            sqlx::query!(
                "INSERT INTO data_health.findings (id, source_id, status, finding) VALUES ($1, $2, $3, $4)",
                id,
                finding.source_id,
                status,
                encode(finding)?,
            )
            .execute(tx.conn())
            .await?;
        }
        for resolved in &transitions.resolved {
            sqlx::query!(
                "INSERT INTO data_health.resolved_findings (resolved_at, finding) VALUES ($1, $2)",
                now,
                encode(resolved)?,
            )
            .execute(tx.conn())
            .await?;
        }
        sqlx::query!("DELETE FROM data_health.resolved_findings WHERE resolved_at < now() - interval '30 days'")
            .execute(tx.conn())
            .await?;
        // a finding that comes back is sent again
        for resolved in &transitions.resolved {
            sqlx::query!(
                "DELETE FROM data_health.sent WHERE key = $1 OR starts_with(key, $2)",
                format!("alert:finding:{}", resolved.id),
                format!("tuning:finding:{}:", resolved.id),
            )
            .execute(tx.conn())
            .await?;
        }
        tx.commit().await?;
        Ok((state, transitions))
    }

    pub async fn add_run(&self, run: &RunSummary) -> Result<(), ServiceError> {
        sqlx::query!(
            "INSERT INTO data_health.runs (checked_at, summary) VALUES ($1, $2)
             ON CONFLICT (checked_at) DO UPDATE SET summary = $2",
            run.checked_at,
            encode(run)?,
        )
        .execute(self.db.pool())
        .await?;
        sqlx::query!("DELETE FROM data_health.runs WHERE checked_at < now() - interval '14 days'")
            .execute(self.db.pool())
            .await?;
        Ok(())
    }

    /// Records detected parser changes, kept 90 days.
    pub async fn add_parser_changes(&self, changes: &[ParserChange]) -> Result<(), ServiceError> {
        for change in changes {
            sqlx::query!(
                "INSERT INTO data_health.parser_changes (id, platform, detected_at, change)
                 VALUES ($1, $2, COALESCE($3, now()), $4) ON CONFLICT DO NOTHING",
                change.id,
                change.platform,
                change.detected_at,
                encode(change)?,
            )
            .execute(self.db.pool())
            .await?;
        }
        sqlx::query!(
            "DELETE FROM data_health.parser_changes WHERE detected_at < now() - interval '90 days'"
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// The oldest queued verification, now running.
    pub async fn claim_verification(&self) -> Result<Option<Verification>, ServiceError> {
        Ok(sqlx::query_as!(
            Verification,
            "UPDATE data_health.verifications SET status = 'running', started_at = now()
             WHERE id = (SELECT id FROM data_health.verifications WHERE status = 'queued'
                         ORDER BY requested_at FOR UPDATE SKIP LOCKED LIMIT 1)
             RETURNING id, kind, target"
        )
        .fetch_optional(self.db.pool())
        .await?)
    }

    pub async fn finish_verification(
        &self,
        id: Uuid,
        result: Option<&Value>,
        error: Option<&str>,
    ) -> Result<(), ServiceError> {
        let status = if error.is_some() { "failed" } else { "done" };
        sqlx::query!(
            "UPDATE data_health.verifications
             SET status = $2, finished_at = now(), result = $3, error = $4 WHERE id = $1",
            id,
            status,
            result,
            error
        )
        .execute(self.db.pool())
        .await?;
        sqlx::query!(
            "DELETE FROM data_health.verifications
             WHERE status IN ('done', 'failed') AND finished_at < now() - interval '7 days'"
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }

    /// Verifications a restart cut short run again rather than staying "running" for ever.
    pub async fn requeue_verifications(&self) -> Result<u64, ServiceError> {
        Ok(sqlx::query!(
            "UPDATE data_health.verifications SET status = 'queued', started_at = NULL WHERE status = 'running'"
        )
        .execute(self.db.pool())
        .await?
        .rows_affected())
    }

    /// The platform's changes detected since `since`, oldest first.
    pub async fn parser_changes_since(
        &self,
        platform: &str,
        since: DateTime<Utc>,
    ) -> Result<Vec<ParserChange>, ServiceError> {
        sqlx::query_scalar!(
            "SELECT change FROM data_health.parser_changes
             WHERE platform = $1 AND detected_at >= $2 ORDER BY detected_at",
            platform,
            since
        )
        .fetch_all(self.db.pool())
        .await?
        .into_iter()
        .map(|v| serde_json::from_value(v).map_err(undecodable))
        .collect()
    }

    /// When `key`'s problem was last sent somewhere.
    pub async fn sent_at(&self, key: &str) -> Result<Option<DateTime<Utc>>, ServiceError> {
        Ok(
            sqlx::query_scalar!("SELECT sent_at FROM data_health.sent WHERE key = $1", key)
                .fetch_optional(self.db.pool())
                .await?,
        )
    }

    pub async fn record_sent(&self, key: &str, detail: &Value) -> Result<(), ServiceError> {
        sqlx::query!(
            "INSERT INTO data_health.sent (key, detail) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET sent_at = now(), detail = $2",
            key,
            detail
        )
        .execute(self.db.pool())
        .await?;
        Ok(())
    }
}

pub(super) fn encode<T: serde::Serialize>(value: &T) -> Result<Value, ServiceError> {
    serde_json::to_value(value).map_err(undecodable)
}

pub(super) fn undecodable(error: serde_json::Error) -> ServiceError {
    ServiceError::from(ace_core::DbError::Decode(format!(
        "data health's stored JSON: {error}"
    )))
}

fn decode_findings(rows: Vec<Json<Value>>) -> Result<BTreeMap<String, Tracked>, ServiceError> {
    rows.into_iter()
        .map(|row| {
            let finding: Tracked = serde_json::from_value(row.0).map_err(undecodable)?;
            Ok((finding.id.clone(), finding))
        })
        .collect()
}
