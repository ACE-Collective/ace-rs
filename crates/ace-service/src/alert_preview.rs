//! A selected alert in one read-only snapshot. Keep result bodies, attachments and
//! custom summaries on the investigation page.

use uuid::Uuid;

use crate::alerts::{AnalysisState, no_alert, observable_display_label, observable_display_value};
use crate::permission::{ALERT_READ, REMEDIATION_READ};
use crate::{Actor, Service, ServiceError};

/// Classic uses the same limit for its key observables.
pub const PREVIEW_ROWS: usize = 8;
const FETCH: i64 = PREVIEW_ROWS as i64 + 1;

// Ask Postgres for one extra character or row so the caller knows when to offer more.
const CHARS: i32 = 320;
const TEXT: i32 = CHARS + 1;

#[derive(Debug)]
pub struct AlertPreview {
    pub id: Uuid,
    pub title: String,
    pub disposition: Option<String>,
    pub owner: Option<String>,
    pub analysis: AnalysisState,
    pub detections: Vec<PreviewDetection>,
    pub observables: Vec<PreviewObservable>,
    /// The AI database role cannot read tasks or comments.
    pub work: Option<Vec<PreviewWork>>,
    pub latest_comment: Option<String>,
    /// None without permission. "none" means coverage is unavailable even if the timeline has attempts.
    pub remediation: Option<String>,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct PreviewDetection {
    pub id: i64,
    pub description: String,
    pub on: Option<String>,
}

#[derive(Debug)]
pub struct PreviewObservable {
    pub id: i64,
    pub label: String,
    pub value: String,
}

#[derive(Debug)]
pub struct PreviewWork {
    pub observable: i64,
    pub module: String,
    pub state: String,
    pub result: Option<i64>,
    pub error: Option<String>,
}

fn limit<T>(mut rows: Vec<T>, truncated: &mut bool) -> Vec<T> {
    *truncated |= rows.len() > PREVIEW_ROWS;
    rows.truncate(PREVIEW_ROWS);
    rows
}

fn clip(mut text: String, truncated: &mut bool) -> String {
    if let Some((end, _)) = text.char_indices().nth(CHARS as usize) {
        *truncated = true;
        text.truncate(end);
        text.push('…');
    }
    text
}

impl Service {
    /// Read just the evidence for one selected alert under `alert:read`. Only
    /// a viewer with `remediation:read` also sees its remediation state.
    pub async fn alert_preview(
        &self,
        actor: &Actor,
        id: Uuid,
    ) -> Result<AlertPreview, ServiceError> {
        self.gate
            .read(actor, "alert_preview", &ALERT_READ, &|tx| {
                Box::pin(self.preview_in(tx, actor, id))
            })
            .await
    }

    pub(crate) async fn preview_in(
        &self,
        tx: &mut ace_core::db::Tx<'_>,
        actor: &Actor,
        id: Uuid,
    ) -> Result<AlertPreview, ServiceError> {
        // LIMIT caps rows sent to the GUI. Also bound the search for sparse
        // evidence on an unusually large alert, including any lock wait.
        sqlx::raw_sql("SET LOCAL statement_timeout = '1s'")
            .execute(tx.conn())
            .await?;
        let row = sqlx::query!(
            r#"SELECT left(r.description,$2) AS "title!", r.pass, r.completed_pass,
                              r.cancelled_at IS NOT NULL AS "cancelled!",
                              left(r.disposition,$2) AS disposition,
                              left(coalesce(u.display_name,u.username::text),$2) AS owner
                       FROM analysis.roots r LEFT JOIN service.users u ON u.id = r.owner_id
                       WHERE r.id = $1 AND r.alerted_at IS NOT NULL"#,
            id,
            TEXT,
        )
        .fetch_optional(tx.conn())
        .await?
        .ok_or_else(|| no_alert(id))?;
        let mut truncated = false;
        let title = clip(row.title, &mut truncated);
        let disposition = row.disposition.map(|s| clip(s, &mut truncated));
        let owner = row.owner.map(|s| clip(s, &mut truncated));
        let analysis = AnalysisState::of(row.pass, row.completed_pass, row.cancelled);
        let rows = sqlx::query!(
            r#"SELECT d.id, left(d.description,$2) AS "description!",
                              left(o.value,$2) AS value, left(o.display_value,$2) AS display,
                              left(CASE WHEN o.type = 'file' THEN
                                  (SELECT path FROM analysis.files f
                                   WHERE f.root_id = $1 AND f.observable_id = o.id
                                   ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1)
                              END, $2) AS path
                       FROM analysis.detections d LEFT JOIN analysis.observables o
                         ON o.root_id = d.root_id AND o.id = d.observable_id
                       WHERE d.root_id = $1 AND o.ignored IS NOT TRUE
                       ORDER BY d.id LIMIT $3"#,
            id,
            TEXT,
            FETCH,
        )
        .fetch_all(tx.conn())
        .await?;
        let detections = limit(rows, &mut truncated)
            .into_iter()
            .map(|d| PreviewDetection {
                description: clip(d.description, &mut truncated),
                id: d.id,
                on: d.value.map(|value| {
                    clip(
                        observable_display_value(&value, d.path.as_deref(), d.display.as_deref()),
                        &mut truncated,
                    )
                }),
            })
            .collect();

        // Match Classic's order: detected observables first, then those
        // submitted with the alert or added by hand. Skip ignored items.
        let keys = sqlx::query!(
                    r#"SELECT o.id, left(o.type::text,$2) AS "kind!",
                              left(o.display_type,$2) AS label, left(o.display_value,$2) AS display,
                              left(o.value,$2) AS "value!", left(CASE WHEN o.type = 'file' THEN
                                  (SELECT path FROM analysis.files f
                                   WHERE f.root_id = $1 AND f.observable_id = o.id
                                   ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1)
                              END, $2) AS path
                       FROM analysis.observables o JOIN analysis.roots r ON r.id = o.root_id
                       LEFT JOIN (SELECT DISTINCT observable_id FROM analysis.detections
                                  WHERE root_id = $1) d ON d.observable_id = o.id
                       WHERE o.root_id = $1 AND NOT o.ignored AND
                             (d.observable_id IS NOT NULL OR o.created_at = r.created_at OR o.added_by IS NOT NULL)
                       ORDER BY d.observable_id IS NULL,
                                (o.created_at = r.created_at OR o.added_by IS NOT NULL) DESC, o.id
                       LIMIT $3"#, id, TEXT, FETCH,
                )
                    .fetch_all(tx.conn()).await?;
        let observables = limit(keys, &mut truncated)
            .into_iter()
            .map(|o| {
                let label = observable_display_label(&o.kind, o.label.as_deref());
                let value =
                    observable_display_value(&o.value, o.path.as_deref(), o.display.as_deref());
                PreviewObservable {
                    id: o.id,
                    label: clip(label, &mut truncated),
                    value: clip(value, &mut truncated),
                }
            })
            .collect();
        let latest_comment = if self.reads_comments() {
            sqlx::query_scalar!(
                r#"SELECT left(comment,$2) AS "comment!" FROM analysis.alert_comments
                           WHERE root_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1"#,
                id,
                TEXT,
            )
            .fetch_optional(tx.conn())
            .await?
            .map(|s| clip(s, &mut truncated))
        } else {
            None
        };
        let remediation = if self.ai_surface().is_none()
            && crate::gate::holds(tx.conn(), actor, &REMEDIATION_READ).await?
        {
            Some(
                sqlx::query_scalar!(
                    "SELECT state FROM queue.remediation_coverage_states
                         WHERE root_id = $1 AND source = $2",
                    id,
                    ace_core::remediation_coverage::ANY_SOURCE
                )
                .fetch_optional(tx.conn())
                .await?
                .unwrap_or_else(|| "none".into()),
            )
        } else {
            None
        };
        let work = if self.ai_surface().is_none() {
            // A task can fail without a result. A module can also finish
            // with a result that reports its own failure.
            let rows = sqlx::query_as!(PreviewWork,
                        r#"SELECT observable_id AS "observable!", left(module,$2) AS "module!",
                                  state AS "state!", result AS "result?", left(error,$2) AS error
                           FROM (
                               SELECT observable_id, module, state::text, NULL::bigint AS result, error, updated_at, id
                               FROM queue.tasks
                               WHERE root_id = $1 AND state IN ('queued','delayed','running','failed')
                               UNION ALL
                               SELECT r.observable_id, r.module,
                                      CASE WHEN t.incomplete THEN 'incomplete' ELSE 'failed' END,
                                      r.id, r.error, NULL, NULL
                               FROM analysis.results r LEFT JOIN queue.tasks t
                                 ON t.root_id = r.root_id AND t.observable_id = r.observable_id
                                AND t.module = r.module AND t.state = 'done'
                               WHERE r.root_id = $1 AND (r.error IS NOT NULL OR t.incomplete)
                           ) work ORDER BY state NOT IN ('failed','incomplete'),
                                           state = 'running' DESC, updated_at, id,
                                           observable_id, module, result LIMIT $3"#,
                           id, TEXT, FETCH,
                    )
                        .fetch_all(tx.conn()).await?;
            Some(
                limit(rows, &mut truncated)
                    .into_iter()
                    .map(|task| PreviewWork {
                        module: clip(task.module, &mut truncated),
                        error: task.error.map(|s| clip(s, &mut truncated)),
                        ..task
                    })
                    .collect(),
            )
        } else {
            None
        };
        Ok(AlertPreview {
            id,
            title,
            disposition,
            owner,
            analysis,
            detections,
            observables,
            work,
            latest_comment,
            remediation,
            truncated,
        })
    }
}

/// A finding from an alert, its arrival or one of its first PREVIEW_ROWS visible detections.
pub struct Finding {
    pub alert: Uuid,
    pub at: chrono::DateTime<chrono::Utc>,
    pub source: String,
    pub text: String,
    pub detection: Option<i64>,
}

pub const MAX_SEQUENCE_ALERTS: usize = 32;

impl Service {
    /// Read all selected sources in one snapshot. A removed alert or ignored
    /// observable must disappear even if the analyst pinned it earlier.
    pub async fn alert_sequence(
        &self,
        actor: &Actor,
        ids: &[Uuid],
    ) -> Result<Vec<Finding>, ServiceError> {
        if ids.is_empty() || ids.len() > MAX_SEQUENCE_ALERTS {
            return Err(ServiceError::InvalidRequest(format!(
                "Select between 1 and {MAX_SEQUENCE_ALERTS} alerts."
            )));
        }
        self.gate.read(actor, "alert_sequence", &ALERT_READ, &|tx| {
            Box::pin(async move {
                sqlx::raw_sql("SET LOCAL statement_timeout = '1s'").execute(tx.conn()).await?;
                let rows = sqlx::query!(
                    r#"SELECT r.id, e.at AS "at!", e.source AS "source!",
                              left(e.description,$2) AS "text!", e.detection AS "detection?"
                       FROM analysis.roots r CROSS JOIN LATERAL (
                           SELECT coalesce(r.event_time,r.created_at) AS at,
                                  r.event_time_source::text AS source, r.description, NULL::bigint AS detection
                           UNION ALL SELECT r.alerted_at,'arrival',r.description,NULL
                           UNION ALL (
                               SELECT d.created_at,'detection',d.description,d.id
                               FROM analysis.detections d LEFT JOIN analysis.observables o
                                 ON o.root_id=d.root_id AND o.id=d.observable_id
                               WHERE d.root_id=r.id AND o.ignored IS NOT TRUE
                               ORDER BY d.id LIMIT $3
                           )
                       ) e
                       WHERE r.id=ANY($1) AND r.alerted_at IS NOT NULL
                       ORDER BY e.at, r.id, e.detection NULLS FIRST, e.source='arrival'"#,
                    ids, TEXT, PREVIEW_ROWS as i64
                ).fetch_all(tx.conn()).await?;
                Ok(rows.into_iter().map(|row| Finding {
                    alert: row.id, at: row.at, source: row.source,
                    text: clip(row.text, &mut false), detection: row.detection
                }).collect())
            })
        }).await
    }
}
