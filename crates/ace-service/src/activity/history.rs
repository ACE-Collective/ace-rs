//! Read a queue page in one snapshot. Only `alert:read` controls which alerts a
//! reader can see, so it must be checked before aggregating any history.
//! Comments belong to the selected comparison and never enter the index.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::types::Json;
use uuid::Uuid;

use super::Attribute;
use crate::{
    Actor, AlertComment, DispositionClass, Dispositions, RecordedActor, Service, ServiceError,
};

pub type Fields = BTreeMap<String, Attribute>;

#[derive(Debug, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    Incomplete,
    Insufficient(String),
}

/// The queue uses one database timestamp for all ages. It is absent on an
/// empty page and never becomes part of a comparison.
#[derive(Debug, Default)]
pub struct HistoryPage {
    pub read_at: Option<DateTime<Utc>>,
    pub rows: Vec<History>,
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
    /// The newest visible detection can contradict even an exact match.
    pub latest_detection: Option<String>,
    pub pin: Option<super::pins::Pin>,
}

impl History {
    /// The confirmation and the write use the same evidence. A match alone
    /// says nothing about failed checks or conflicting decisions.
    pub fn can_pin(&self, alert: &crate::alert_preview::AlertPreview) -> bool {
        self.clear_evidence()
            && alert.analysis == crate::AnalysisState::Complete
            && alert.detections.is_empty()
            && alert.work.as_ref().is_some_and(Vec::is_empty)
    }

    fn clear_evidence(&self) -> bool {
        self.coverage == Coverage::Complete
            && self.rule.is_some()
            && self.version.is_some()
            && !self.anchors.is_empty()
            && !self.attributes.is_empty()
            && self.warnings == Warnings::default()
            && self.latest_detection.is_none()
            && [&self.exact, &self.different].iter().all(|p| {
                p.analyst_tp + p.automation_tp + p.unknown() == 0
                    && p.examples
                        .iter()
                        .all(|prior| prior.warnings == Warnings::default())
            })
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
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

#[derive(Debug, Clone, PartialEq)]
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

// Cap both the compact query result and the in-memory ranking sets.
// A page has at most 1,000 targets. The rest of the budget covers their union of priors.
const MAX_EVENTS: u32 = 65_536;

struct Event {
    key: i64,
    id: Uuid,
    at: DateTime<Utc>,
    target: bool,
    pattern: i64,
    rank: i64,
    disposition: Option<String>,
    analyst: Option<bool>,
}

impl Pattern {
    fn count(&mut self, event: &Event, classes: &Dispositions, change: i64) {
        self.total += change;
        let Some(name) = event.disposition.as_deref().filter(|name| *name != "OPEN") else {
            self.open += change;
            return;
        };
        match (event.analyst, classes.class(name)) {
            (Some(true), Some(DispositionClass::Fp)) => self.analyst_fp += change,
            (Some(true), Some(DispositionClass::Tp)) => self.analyst_tp += change,
            (Some(false), Some(DispositionClass::Fp)) => self.automation_fp += change,
            (Some(false), Some(DispositionClass::Tp)) => self.automation_tp += change,
            _ => {}
        }
    }

    fn excluding(&self, other: &Self) -> Self {
        Self {
            total: self.total - other.total,
            analyst_fp: self.analyst_fp - other.analyst_fp,
            analyst_tp: self.analyst_tp - other.analyst_tp,
            automation_fp: self.automation_fp - other.automation_fp,
            automation_tp: self.automation_tp - other.automation_tp,
            open: self.open - other.open,
            examples: Vec::new(),
        }
    }
}

#[derive(Default)]
struct Group {
    counts: Pattern,
    ranked: BTreeSet<(i64, Uuid)>,
}

#[derive(Default)]
struct Window {
    total: Pattern,
    groups: BTreeMap<i64, Group>,
    // Best rank per attribute set. Skipping the exact set costs one entry
    // even if all earlier decisions were exact.
    leaders: BTreeSet<(i64, i64)>,
}

#[derive(Default)]
struct Selection {
    counts: Pattern,
    ids: Vec<Uuid>,
}

impl Window {
    fn update(&mut self, event: &Event, classes: &Dispositions, add: bool) {
        let group = self.groups.entry(event.pattern).or_default();
        if let Some(&(rank, _)) = group.ranked.first() {
            self.leaders.remove(&(rank, event.pattern));
        }
        let decision = (event.rank, event.id);
        let change = if add {
            group.ranked.insert(decision);
            1
        } else {
            group.ranked.remove(&decision);
            -1
        };
        self.total.count(event, classes, change);
        group.counts.count(event, classes, change);
        if let Some(&(rank, _)) = group.ranked.first() {
            self.leaders.insert((rank, event.pattern));
        } else {
            self.groups.remove(&event.pattern);
        }
    }

    fn select(&self, pattern: i64, limit: usize) -> [Selection; 2] {
        let empty = Group::default();
        let same = self.groups.get(&pattern).unwrap_or(&empty);
        // A group outside the first k leaders cannot supply a top-k example.
        let mut changed: Vec<_> = self
            .leaders
            .iter()
            .filter(|(_, id)| *id != pattern)
            .take(limit)
            .filter_map(|(_, id)| self.groups.get(id))
            .flat_map(|group| group.ranked.iter().take(limit))
            .collect();
        changed.sort_unstable();
        [
            Selection {
                counts: same.counts.clone(),
                ids: same.ranked.iter().take(limit).map(|(_, id)| *id).collect(),
            },
            Selection {
                counts: self.total.excluding(&same.counts),
                ids: changed.into_iter().take(limit).map(|(_, id)| *id).collect(),
            },
        ]
    }
}

async fn selections(
    conn: &mut sqlx::PgConnection,
    ids: &[Uuid],
    classes: &Dispositions,
    limit: usize,
    max_events: u32,
) -> Result<BTreeMap<Uuid, [Selection; 2]>, ServiceError> {
    let events = sqlx::query_file_as!(
        Event,
        "src/activity/history.sql",
        ids,
        i64::from(max_events) + 1
    )
    .fetch_all(conn)
    .await?;
    if events.len() > max_events as usize {
        return Err(ServiceError::Unavailable(format!(
            "activity timeline exceeds {max_events} entries"
        )));
    }
    let mut selected = BTreeMap::new();
    for key in events.chunk_by(|a, b| a.key == b.key) {
        let mut window = Window::default();
        let mut first = 0;
        for (i, event) in key.iter().enumerate() {
            // Let the request deadline interrupt a large window.
            if i != 0 && i.is_multiple_of(1024) {
                tokio::task::yield_now().await;
            }
            if !event.target {
                window.update(event, classes, true);
                continue;
            }
            let start = event.at - chrono::TimeDelta::days(30);
            while first < i && key[first].at < start {
                if !key[first].target {
                    window.update(&key[first], classes, false);
                }
                first += 1;
            }
            selected.insert(event.id, window.select(event.pattern, limit));
        }
    }
    Ok(selected)
}

impl Service {
    /// One example per pattern, newest analyst decision first. An empty
    /// pattern is evidence of no history only with complete coverage.
    pub async fn activity_history(
        &self,
        actor: &Actor,
        ids: &[Uuid],
    ) -> Result<Vec<History>, ServiceError> {
        Ok(self.activity_page(actor, ids).await?.rows)
    }

    pub async fn activity_page(
        &self,
        actor: &Actor,
        ids: &[Uuid],
    ) -> Result<HistoryPage, ServiceError> {
        self.read_activity(actor, ids, false, MAX_EVENTS).await
    }

    /// Exercise the overflow case with a small fixture.
    #[cfg(feature = "testing")]
    pub async fn activity_history_with_budget(
        &self,
        actor: &Actor,
        ids: &[Uuid],
        max_events: u32,
    ) -> Result<Vec<History>, ServiceError> {
        Ok(self
            .read_activity(actor, ids, false, max_events.min(MAX_EVENTS))
            .await?
            .rows)
    }

    /// Include the first ten examples per pattern, with the comment written
    /// at the time of each decision. The totals always cover the full window.
    pub async fn activity_comparison(
        &self,
        actor: &Actor,
        id: Uuid,
    ) -> Result<History, ServiceError> {
        self.read_activity(actor, &[id], true, MAX_EVENTS)
            .await?
            .rows
            .pop()
            .ok_or_else(|| crate::alerts::no_alert(id))
    }

    async fn read_activity(
        &self,
        actor: &Actor,
        ids: &[Uuid],
        detail: bool,
        max_events: u32,
    ) -> Result<HistoryPage, ServiceError> {
        if ids.len() > crate::MAX_ALERTS_PAGE as usize {
            return Err(ServiceError::InvalidRequest(
                "activity history exceeds one page".into(),
            ));
        }
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            self.gate.read(
                actor,
                "activity_history",
                &crate::permission::ALERT_READ,
                &|tx| Box::pin(self.history_in(tx.conn(), actor, ids, detail, max_events)),
            ),
        )
        .await;
        Self::history_result(actor, ids, result)
    }

    /// The caller already checked alert:read. It rolls the read savepoint
    /// back even on timeout, so an unavailable history can still be reviewed.
    pub(crate) async fn locked_comparison(
        &self,
        tx: &mut ace_core::db::Tx<'_>,
        actor: &Actor,
        id: Uuid,
    ) -> Option<History> {
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            self.history_in(tx.conn(), actor, &[id], true, MAX_EVENTS),
        )
        .await;
        Self::history_result(actor, &[id], result).ok()?.rows.pop()
    }

    fn history_result(
        actor: &Actor,
        ids: &[Uuid],
        result: Result<Result<HistoryPage, ServiceError>, tokio::time::error::Elapsed>,
    ) -> Result<HistoryPage, ServiceError> {
        match result {
            Ok(Ok(rows)) => return Ok(rows),
            Ok(Err(e @ ServiceError::PermissionDenied { .. })) => return Err(e),
            Ok(Err(e)) => {
                tracing::error!(%actor, alerts = ids.len(), first_alert = ?ids.first(), last_alert = ?ids.last(), error = &e as &dyn std::error::Error, "activity history failed")
            }
            Err(_) => {
                tracing::error!(%actor, alerts = ids.len(), first_alert = ?ids.first(), last_alert = ?ids.last(), "activity history timed out")
            }
        }
        Err(ServiceError::Unavailable(
            "Activity history is unavailable".into(),
        ))
    }

    async fn history_in(
        &self,
        conn: &mut sqlx::PgConnection,
        actor: &Actor,
        ids: &[Uuid],
        detail: bool,
        max_events: u32,
    ) -> Result<HistoryPage, ServiceError> {
        sqlx::raw_sql("SET LOCAL statement_timeout = '750ms'")
            .execute(&mut *conn)
            .await?;
        let mut selected = selections(
            conn,
            ids,
            self.dispositions(),
            if detail { 10 } else { 1 },
            max_events,
        )
        .await?;
        let displayed: Vec<_> = ids
            .iter()
            .copied()
            .chain(
                selected
                    .values()
                    .flatten()
                    .flat_map(|s| s.ids.iter().copied()),
            )
            .collect();
        // Load evidence and warnings only for the current page and its examples.
        let rows = sqlx::query!(
            r#"SELECT now() AS "read_at!", r.id AS "id!", r.alerted_at AS "end!", r.alerted_at - interval '720 hours' AS "start!",
                   r.disposition, r.dispositioned_at, r.dispositioned_by,
                   c.rule, c.version AS "version?", c.reason,
                   c.anchors AS "anchors: Json<Fields>", c.attributes AS "attributes: Json<Fields>",
                   (c.pending IS NOT FALSE OR EXISTS (SELECT FROM analysis.activity_backfill)
                       OR EXISTS (SELECT FROM analysis.activity due WHERE due.pending
                                  AND due.alerted_at >= r.alerted_at - interval '720 hours'
                                  AND due.alerted_at < r.alerted_at)) AS "incomplete!",
                   ((r.pass > r.completed_pass AND r.cancelled_at IS NULL)
                    OR EXISTS (SELECT FROM queue.tasks t WHERE t.root_id = r.id
                               AND t.state = 'done' AND t.incomplete)) AS "partial!",
                   (SELECT left(d.description, 180) FROM analysis.detections d
                    LEFT JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
                    WHERE d.root_id = r.id AND o.ignored IS NOT TRUE
                    ORDER BY d.id DESC LIMIT 1) AS latest_detection,
                   (EXISTS (SELECT FROM analysis.results x WHERE x.root_id = r.id AND x.error IS NOT NULL)
                   OR EXISTS (SELECT FROM queue.tasks t WHERE t.root_id = r.id AND t.state = 'failed')) AS "failed!"
               FROM analysis.roots r
               LEFT JOIN analysis.activity c ON c.root_id = r.id AND c.alerted_at = r.alerted_at
               WHERE r.id = ANY($1) AND r.alerted_at IS NOT NULL"#,
            &displayed,
        )
        .fetch_all(&mut *conn)
        .await?;
        let read_at = rows.first().map(|row| row.read_at);
        let rows: BTreeMap<_, _> = rows.into_iter().map(|r| (r.id, r)).collect();
        let mut histories = Vec::new();
        let mut seen = BTreeSet::new();
        for id in ids.iter().filter(|id| seen.insert(**id)) {
            let Some(row) = rows.get(id) else { continue };
            let coverage = match &row.reason {
                Some(reason) => Coverage::Insufficient(reason.clone()),
                None if row.incomplete => Coverage::Incomplete,
                None => Coverage::Complete,
            };
            let attributes = row.attributes.as_deref().cloned().unwrap_or_default();
            let examples = |selection: Selection| -> Result<Pattern, ServiceError> {
                let mut pattern = selection.counts;
                for id in selection.ids {
                    let Some(prior) = rows.get(&id) else { continue };
                    let fields = prior.attributes.as_deref().cloned().unwrap_or_default();
                    let changes = attributes
                        .iter()
                        .filter(|(key, value)| fields.get(*key) != Some(*value))
                        .map(|(key, _)| key.clone())
                        .collect();
                    pattern.examples.push(Prior {
                        id,
                        alerted_at: prior.end,
                        changes,
                        attributes: fields,
                        disposition: prior.disposition.clone(),
                        reviewer: RecordedActor::from_row(prior.dispositioned_by.clone())?,
                        decided_at: prior.dispositioned_at,
                        comment: None,
                        warnings: Warnings {
                            analysis_incomplete: prior.partial,
                            failed_check: prior.failed,
                        },
                    });
                }
                Ok(pattern)
            };
            let [exact, different] = selected.remove(id).unwrap_or_default();
            histories.push(History {
                id: *id,
                start: row.start,
                end: row.end,
                coverage,
                rule: row.rule.clone(),
                latest_detection: row.latest_detection.clone(),
                pin: None,
                version: row.version,
                anchors: row.anchors.as_deref().cloned().unwrap_or_default(),
                exact: examples(exact)?,
                different: examples(different)?,
                attributes,
                warnings: Warnings {
                    analysis_incomplete: row.partial,
                    failed_check: row.failed,
                },
            });
        }
        if detail
            && self.reads_comments()
            && let Some(history) = histories.first_mut()
        {
            if history.clear_evidence() {
                history.pin = self.active_pin(conn, actor, history.id).await?;
            }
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
        Ok(HistoryPage {
            read_at,
            rows: histories,
        })
    }
}
