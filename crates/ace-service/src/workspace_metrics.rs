//! Optional workspace measurements. Only the GUI supplies a presentation and
//! authenticated user. No metrics write participates in an audit transaction.

pub mod analytics;

use ace_sdk::overlay::WorkspaceMetrics;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ALERT_READ, Actor, Service, ServiceError};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Interaction {
    Exposure,
    Selection,
    Review,
    EvidenceExpansion,
    Investigation,
    Cancellation,
}

/// A browser can report coverage but cannot supply an arbitrary outcome.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryVisibility {
    Complete,
    Incomplete,
    Unavailable,
}

/// One interval since the previous event. The browser supplies observations
/// only. A submit can fail or never reach the server.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    seq: std::num::NonZeroU32,
    phase: Phase,
    first_ms: Option<u32>,
    active_ms: u32,
    wait_ms: u32,
    hidden_ms: u32,
    idle_ms: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Start,
    Switch,
    Checkpoint,
    Error,
    Abandon,
    Submit,
}

/// Only interactions can come from JSON. A server handler constructs a decision
/// after the audited write returns.
#[derive(Serialize)]
pub struct Event {
    id: Uuid,
    alert: Option<Uuid>,
    timing: Option<Timing>,
    kind: Kind,
    outcome: Option<&'static str>,
    bulk_count: Option<usize>,
    has_comment: Option<bool>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Kind {
    Interaction(Interaction),
    Server(&'static str),
}

impl Event {
    pub fn interaction(id: Uuid, alert: Option<Uuid>, kind: Interaction) -> Self {
        Self::timed(id, alert, kind, None)
    }

    pub fn timed(id: Uuid, alert: Option<Uuid>, kind: Interaction, timing: Option<Timing>) -> Self {
        Self {
            id,
            timing,
            alert,
            kind: Kind::Interaction(kind),
            outcome: None,
            bulk_count: None,
            has_comment: None,
        }
    }

    pub fn history_exposure(
        id: Uuid,
        alert: Uuid,
        timing: Option<Timing>,
        history: HistoryVisibility,
    ) -> Self {
        let mut event = Self::timed(id, Some(alert), Interaction::Exposure, timing);
        event.outcome = Some(match history {
            HistoryVisibility::Complete => "history_complete",
            HistoryVisibility::Incomplete => "history_incomplete",
            HistoryVisibility::Unavailable => "history_unavailable",
        });
        event
    }

    pub fn preference_change() -> Self {
        Self {
            id: Uuid::new_v4(),
            alert: None,
            timing: None,
            kind: Kind::Server("preference_change"),
            outcome: Some("saved"),
            bulk_count: None,
            has_comment: None,
        }
    }

    /// A successful write checked the entire version under the alert's row
    /// lock. Only then can its final field tell us what the decision replaced.
    pub fn decision(
        target: crate::DispositionTarget<'_>,
        dispositions: &crate::Dispositions,
        decision: &str,
        comment: Option<&str>,
        bulk_count: usize,
        error: Option<&ServiceError>,
    ) -> Self {
        let (kind, outcome) = if let Some(error) = error {
            let reason = match error {
                ServiceError::Conflict(_) => "conflict",
                ServiceError::AlertOwned { .. } => "owned",
                ServiceError::PermissionDenied { .. } => "denied",
                _ => "failed",
            };
            ("technical_outcome", reason)
        } else {
            let previous = target
                .version
                .and_then(|s| s.rsplit(':').next())
                .unwrap_or("");
            let correction = !matches!(previous, "" | "OPEN") && previous != decision;
            let outcome = if decision == "OPEN" && correction {
                "reopened"
            } else if dispositions.class(decision) == Some(crate::DispositionClass::Fp) {
                "false_positive"
            } else {
                "other_decision"
            };
            (
                if correction {
                    "correction"
                } else {
                    "confirmation"
                },
                outcome,
            )
        };
        Self {
            id: Uuid::new_v4(),
            alert: Some(target.id),
            timing: None,
            kind: Kind::Server(kind),
            outcome: Some(outcome),
            bulk_count: Some(bulk_count),
            has_comment: Some(
                comment
                    .is_some_and(|s| !crate::observable_comments::normalize_comment(s).is_empty()),
            ),
        }
    }
}

/// SQLx error text can contain the rejected row. Keep only diagnostic codes
/// and the step that failed, including when there was no server response.
pub fn log_storage_failure(operation: &'static str, dropped: usize, error: &ServiceError) {
    let mut sqlstate = None;
    let mut io_kind = None;
    let mut os_error = None;
    let class = match error {
        ServiceError::Orchestrator(crate::OrchestratorError::Db(crate::DbError::Sqlx(error))) => {
            match error {
                sqlx::Error::Database(db) => {
                    sqlstate = db.code();
                    "database"
                }
                sqlx::Error::Io(io) => {
                    io_kind = Some(io.kind());
                    os_error = io.raw_os_error();
                    "io"
                }
                sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => "decode",
                sqlx::Error::Encode(_) => "encode",
                sqlx::Error::PoolClosed => "pool_closed",
                sqlx::Error::PoolTimedOut => "pool_timeout",
                sqlx::Error::Tls(_) => "tls",
                sqlx::Error::Protocol(_) => "protocol",
                _ => "sqlx",
            }
        }
        _ => "service",
    };
    tracing::error!(
        dropped,
        operation,
        class,
        sqlstate = sqlstate.as_deref(),
        ?io_kind,
        os_error,
        "workspace metrics storage failed"
    );
}

pub struct Presentation {
    pub workspace: &'static str,
    pub workspace_version: u32,
    pub is_default: bool,
    pub screen: &'static str,
    pub renderer: &'static str,
    pub renderer_version: u32,
}

impl Service {
    /// Expiry continues when a site stops collecting. The scheduler records
    /// both counts in its run, independently of the analyst audit log.
    pub async fn prune_workspace_metrics(&self, actor: &Actor) -> Result<(i64, i64), ServiceError> {
        self.require(
            actor,
            &crate::WORKSPACE_METRICS_PRUNE,
            "prune_workspace_metrics",
        )
        .await?;
        let counts = sqlx::query!(
            r#"WITH events AS (
                DELETE FROM workspace_metrics.events WHERE id IN (
                    SELECT id FROM workspace_metrics.events WHERE expires_at <= now()
                    ORDER BY expires_at LIMIT 5000 FOR UPDATE SKIP LOCKED
                ) RETURNING 1
            ), links AS (
                DELETE FROM workspace_metrics.linkage WHERE token IN (
                    SELECT token FROM workspace_metrics.linkage WHERE expires_at <= now()
                    ORDER BY expires_at LIMIT 5000 FOR UPDATE SKIP LOCKED
                ) RETURNING 1
            )
            SELECT (SELECT count(*) FROM events) AS "events!",
                   (SELECT count(*) FROM links) AS "links!""#
        )
        .fetch_one(self.gate.db().pool())
        .await?;
        Ok((counts.events, counts.links))
    }

    pub fn with_workspace_metrics(mut self, settings: WorkspaceMetrics) -> Self {
        self.workspace_metrics = settings;
        self
    }

    pub fn workspace_metrics_enabled(&self) -> bool {
        self.workspace_metrics.enabled
    }

    pub async fn record_workspace_events(
        &self,
        actor: &Actor,
        page: Presentation,
        review: Uuid,
        events: &[Event],
    ) -> Result<(), ServiceError> {
        if !self.workspace_metrics.enabled {
            return Ok(());
        }
        let Actor::User { id, .. } = actor else {
            return Err(ServiceError::NotAuthenticated);
        };
        let failed = |operation, error: ServiceError| {
            log_storage_failure(operation, events.len(), &error);
            error
        };
        let mut tx = self
            .gate
            .db()
            .begin()
            .await
            .map_err(|e| failed("begin", e.into()))?;
        // Dropping a future alone would leave a blocked statement on a pooled connection.
        sqlx::query!("SET LOCAL statement_timeout = '200ms'")
            .execute(tx.conn())
            .await
            .map_err(|e| failed("set_timeout", e.into()))?;
        let interaction = events
            .iter()
            .any(|event| matches!(event.kind, Kind::Interaction(_)));
        if interaction {
            // Use the batch's connection and statement timeout for trial membership too.
            let groups = if self.workspace_needs_groups(page.workspace) {
                crate::users::group_names(tx.conn(), Some(*id))
                    .await
                    .map_err(|e| failed("workspace_groups", e))?
            } else {
                Vec::new()
            };
            if self
                .workspace_stage_with_groups(page.workspace, &groups)
                .is_none()
            {
                return Err(ServiceError::InvalidRequest(
                    "That workspace is unavailable.".into(),
                ));
            }
        }
        if !crate::gate::holds(tx.conn(), actor, &ALERT_READ)
            .await
            .map_err(|e| failed("permission", e))?
        {
            // A server action already succeeded or failed on its own terms.
            // Only an explicit interaction request needs a refusal.
            if interaction {
                return Err(crate::gate::denied(
                    "redacted",
                    &ALERT_READ,
                    "record_workspace_events",
                ));
            }
            return Ok(());
        }
        let inserted = sqlx::query!(
            r#"WITH incoming AS (
                SELECT e.*, sha256(uuid_send($1) || uuid_send(e.id)) AS dedupe,
                    sha256('workspace:analyst:'::bytea || uuid_send($1)) AS analyst_token,
                    sha256('workspace:alert:'::bytea || uuid_send(e.alert)) AS alert_token,
                    now() + $4::int * interval '24 hours' AS expiry,
                    CASE WHEN r.id IS NULL THEN NULL
                         WHEN r.origin->>'alert_type' IN ('manual','mailbox','email','hunt','file')
                             THEN r.origin->>'alert_type' ELSE 'other' END AS alert_type,
                    CASE WHEN r.id IS NULL THEN NULL
                         WHEN r.queue = 'default' THEN 'default' ELSE 'routed' END AS queue_class
                FROM jsonb_to_recordset($3::jsonb)
                    AS e(id uuid, alert uuid, kind text, outcome text, bulk_count int, has_comment bool, timing jsonb)
                LEFT JOIN analysis.roots r ON r.id = e.alert AND r.alerted_at IS NOT NULL
                WHERE (e.alert IS NULL OR r.id IS NOT NULL)
                    AND NOT EXISTS (SELECT FROM workspace_metrics.events old
                                    WHERE old.dedupe = sha256(uuid_send($1) || uuid_send(e.id)))
            ), tokens AS (
                SELECT analyst_token AS token, expiry FROM incoming
                UNION SELECT alert_token, expiry FROM incoming WHERE alert_token IS NOT NULL
            ), links AS (
                INSERT INTO workspace_metrics.linkage AS l (token, expires_at)
                SELECT token, expiry FROM tokens ORDER BY token
                ON CONFLICT (token) DO UPDATE SET
                    alias = CASE WHEN l.expires_at <= now() THEN excluded.alias ELSE l.alias END,
                    expires_at = greatest(l.expires_at, excluded.expires_at)
                RETURNING token, alias
            )
            INSERT INTO workspace_metrics.events (
                dedupe, version, expires_at, analyst, review_id, alert, alert_type, queue_class,
                workspace, workspace_version, is_default, screen, renderer, renderer_version, kind,
                outcome, bulk_count, has_comment, timing
            )
            SELECT i.dedupe, 1, i.expiry, a.alias,
                   encode(substr(sha256(uuid_send($1) || uuid_send($2) || 'review'::bytea), 1, 16), 'hex')::uuid,
                   t.alias, i.alert_type, i.queue_class, $5, $6, $7, $8, $9, $10, i.kind,
                   i.outcome, i.bulk_count, i.has_comment, i.timing
            FROM incoming i JOIN links a ON i.analyst_token = a.token
            LEFT JOIN links t ON i.alert_token = t.token
            ON CONFLICT (dedupe) DO NOTHING"#,
            id.0, review, sqlx::types::Json(events) as _, i32::from(self.workspace_metrics.retention_days.get()),
            page.workspace, i64::from(page.workspace_version), page.is_default, page.screen,
            page.renderer, i64::from(page.renderer_version),
        ).execute(tx.conn()).await.map_err(|e| failed("insert", e.into()))?;
        // A concurrent retry can lose the dedupe race after updating linkage.
        // Only a batch with a new event may extend its aliases.
        if inserted.rows_affected() == 0 {
            tx.rollback()
                .await
                .map_err(|e| failed("rollback", e.into()))?;
        } else {
            tx.commit().await.map_err(|e| failed("commit", e.into()))?;
        }
        Ok(())
    }
}
