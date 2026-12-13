//! Read a queue page in one snapshot. Only `alert:read` controls which alerts a
//! reader can see, so it must be checked before aggregating any history.
//! Comments belong to the selected comparison and never enter the index.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::types::Json;
use uuid::Uuid;

use super::Attribute;
use crate::{Actor, AlertComment, RecordedActor, Service, ServiceError};

pub type Fields = BTreeMap<String, Attribute>;

#[derive(Debug, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    Incomplete,
    Insufficient(String),
}

#[derive(Debug, PartialEq)]
pub struct History {
    pub id: Uuid,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub coverage: Coverage,
    pub rule: Option<String>,
    pub version: Option<i32>,
    pub anchors: Fields,
    pub attributes: Fields,
    pub exact: Pattern,
    /// Same rule, version and anchors but at least one changed attribute.
    pub different: Pattern,
    pub warnings: Warnings,
}

#[derive(Debug, PartialEq, Default)]
pub struct Pattern {
    pub total: i64,
    pub analyst_fp: i64,
    pub analyst_tp: i64,
    pub automation_fp: i64,
    pub automation_tp: i64,
    pub open: i64,
    pub examples: Vec<Prior>,
}

impl Pattern {
    /// Unclassified dispositions cannot count for or against a pattern.
    pub fn unknown(&self) -> i64 {
        self.total
            - self.analyst_fp
            - self.analyst_tp
            - self.automation_fp
            - self.automation_tp
            - self.open
    }
}

#[derive(Debug, PartialEq)]
pub struct Prior {
    /// Link to this alert, with its own live evidence and comments.
    pub id: Uuid,
    pub alerted_at: DateTime<Utc>,
    pub disposition: Option<String>,
    pub reviewer: Option<RecordedActor>,
    pub decided_at: Option<DateTime<Utc>>,
    /// Only a comment by this reviewer in the decision transaction can
    /// explain the decision. Omit older notes and later discussion.
    pub comment: Option<AlertComment>,
    pub attributes: Fields,
    pub changes: Vec<String>,
    pub warnings: Warnings,
}

#[derive(Debug, Copy, Clone, PartialEq, Default)]
pub struct Warnings {
    pub analysis_incomplete: bool,
    pub failed_check: bool,
}

impl Service {
    /// One example per pattern, newest analyst decision first. An empty
    /// pattern is evidence of no history only with complete coverage.
    pub async fn activity_history(
        &self,
        actor: &Actor,
        ids: &[Uuid],
    ) -> Result<Vec<History>, ServiceError> {
        if ids.len() > crate::MAX_ALERTS_PAGE as usize {
            return Err(ServiceError::InvalidRequest(
                "activity history exceeds one page".into(),
            ));
        }
        self.read_activity(actor, ids, false).await
    }

    /// Include the first ten examples per pattern, with the comment written
    /// at the time of each decision. The totals always cover the full window.
    pub async fn activity_comparison(
        &self,
        actor: &Actor,
        id: Uuid,
    ) -> Result<History, ServiceError> {
        self.read_activity(actor, &[id], true)
            .await?
            .pop()
            .ok_or_else(|| crate::alerts::no_alert(id))
    }

    async fn read_activity(
        &self,
        actor: &Actor,
        ids: &[Uuid],
        detail: bool,
    ) -> Result<Vec<History>, ServiceError> {
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            self.gate.read(
                actor,
                "activity_history",
                &crate::permission::ALERT_READ,
                &|tx| {
                    Box::pin(async move {
                        sqlx::raw_sql("SET LOCAL statement_timeout = '750ms'")
                            .execute(tx.conn())
                            .await?;
                        self.history_in(tx.conn(), ids, detail).await
                    })
                },
            ),
        )
        .await;
        match result {
            Ok(Ok(rows)) => return Ok(rows),
            Ok(Err(e @ ServiceError::PermissionDenied { .. })) => return Err(e),
            Ok(Err(e)) => {
                tracing::error!(%actor, alerts = ids.len(), error = &e as &dyn std::error::Error, "activity history failed")
            }
            Err(_) => tracing::error!(%actor, alerts = ids.len(), "activity history timed out"),
        }
        Err(ServiceError::Unavailable(
            "Activity history is unavailable".into(),
        ))
    }

    async fn history_in(
        &self,
        conn: &mut sqlx::PgConnection,
        ids: &[Uuid],
        detail: bool,
    ) -> Result<Vec<History>, ServiceError> {
        let (tp, fp) = self.dispositions().classes().lists();
        let rows = sqlx::query_file!(
            "src/activity/history.sql",
            ids,
            &fp,
            &tp,
            if detail { 10i64 } else { 1i64 }
        )
        .fetch_all(&mut *conn)
        .await?;
        let mut histories: Vec<History> = Vec::new();
        for row in rows {
            if histories.last().is_none_or(|h| h.id != row.id) {
                let coverage = match row.reason {
                    Some(reason) => Coverage::Insufficient(reason),
                    None if row.incomplete => Coverage::Incomplete,
                    None => Coverage::Complete,
                };
                histories.push(History {
                    id: row.id,
                    start: row.start,
                    end: row.end,
                    coverage,
                    rule: row.rule,
                    version: row.version,
                    anchors: row.anchors.map(|f| f.0).unwrap_or_default(),
                    attributes: row.attributes.map(|f| f.0).unwrap_or_default(),
                    exact: Pattern::default(),
                    different: Pattern::default(),
                    warnings: Warnings::default(),
                });
            }
            let (Some(history), Some(id), Some(alerted_at), Some(fields), Some(exact)) = (
                histories.last_mut(),
                row.prior_id,
                row.prior_time,
                row.prior_fields,
                row.exact,
            ) else {
                continue;
            };
            let pattern = if exact {
                &mut history.exact
            } else {
                &mut history.different
            };
            pattern.total = row.total.unwrap_or_default();
            pattern.analyst_fp = row.analyst_fp.unwrap_or_default();
            pattern.analyst_tp = row.analyst_tp.unwrap_or_default();
            pattern.automation_fp = row.automation_fp.unwrap_or_default();
            pattern.automation_tp = row.automation_tp.unwrap_or_default();
            pattern.open = row.open.unwrap_or_default();
            let changes = history
                .attributes
                .iter()
                .filter(|(key, value)| fields.get(*key) != Some(*value))
                .map(|(key, _)| key.clone())
                .collect();
            pattern.examples.push(Prior {
                id,
                alerted_at,
                changes,
                attributes: fields.0,
                disposition: row.disposition,
                reviewer: RecordedActor::from_row(row.reviewer)?,
                decided_at: row.dispositioned_at,
                comment: None,
                warnings: Warnings::default(),
            });
        }
        // Only inspect the alerts this response carries. Analysis can still be
        // running or a check can have failed even on an exact repeat.
        let displayed: Vec<_> = histories
            .iter()
            .flat_map(|h| {
                std::iter::once(h.id).chain(
                    h.exact
                        .examples
                        .iter()
                        .chain(&h.different.examples)
                        .map(|p| p.id),
                )
            })
            .collect();
        let warning_rows = sqlx::query!(
            r#"SELECT r.id,
                   (r.pass > r.completed_pass AND r.cancelled_at IS NULL) AS "incomplete!",
                   (EXISTS (SELECT FROM analysis.results x WHERE x.root_id = r.id AND x.error IS NOT NULL)
                   OR EXISTS (SELECT FROM queue.tasks t WHERE t.root_id = r.id AND t.state = 'failed')) AS "failed!"
               FROM analysis.roots r WHERE r.id = ANY($1)"#,
            &displayed,
        )
        .fetch_all(&mut *conn)
        .await?;
        let warnings: BTreeMap<_, _> = warning_rows
            .into_iter()
            .map(|row| {
                (
                    row.id,
                    Warnings {
                        analysis_incomplete: row.incomplete,
                        failed_check: row.failed,
                    },
                )
            })
            .collect();
        for history in &mut histories {
            history.warnings = warnings.get(&history.id).copied().unwrap_or_default();
            for prior in history
                .exact
                .examples
                .iter_mut()
                .chain(&mut history.different.examples)
            {
                prior.warnings = warnings.get(&prior.id).copied().unwrap_or_default();
            }
        }
        if detail
            && self.reads_comments()
            && let Some(history) = histories.first_mut()
        {
            let priors = history
                .exact
                .examples
                .iter_mut()
                .chain(&mut history.different.examples);
            let mut comments =
                crate::alert_comments::comments_of(conn, &priors.map(|p| p.id).collect::<Vec<_>>())
                    .await?;
            for prior in history
                .exact
                .examples
                .iter_mut()
                .chain(&mut history.different.examples)
            {
                prior.comment = comments
                    .remove(&prior.id)
                    .unwrap_or_default()
                    .into_iter()
                    .rev()
                    .find(|comment| {
                        Some(comment.created_at) == prior.decided_at
                            && Some(&comment.created_by) == prior.reviewer.as_ref()
                    });
            }
        }
        Ok(histories)
    }
}
