//! What the Data Health page and APIs read and ask for (ace3's `data_health_monitor/dashboard.py`,
//! `verify.py` and `tuning.py`).

use std::collections::BTreeMap;

use ace_core::bucket::Bucket;
use ace_core::submit::{Origin, Submission};
use ace_data_health::evidence::{TUNABLE_RULES, finding_evidence, parser_evidence};
use ace_data_health::lifecycle::Tracked;
use ace_data_health::parsers::ParserChange;
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::store::{encode, undecodable};
use crate::gate::{Audited, Change, Recorded, Target};
use crate::permission::{ALERT_CREATE, ALERT_WRITE, SIGNATURE_READ};
use crate::submit::{StampedBy, submit_in};
use crate::{Actor, Service, ServiceError};

/// The monitor name its tuning requests carry.
pub const TUNING_MONITOR: &str = "data_health";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationKind {
    /// A parser change, replayed: the target is `<platform>/<parser>`.
    Parser,
    /// A source, sampled again: the target is its id.
    Source,
}

impl VerificationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationKind::Parser => "parser",
            VerificationKind::Source => "source",
        }
    }

    pub fn parse(text: &str) -> Option<VerificationKind> {
        [VerificationKind::Parser, VerificationKind::Source]
            .into_iter()
            .find(|k| k.as_str() == text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuningKind {
    Parser,
    Finding,
}

impl TuningKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TuningKind::Parser => "parser",
            TuningKind::Finding => "finding",
        }
    }

    pub fn parse(text: &str) -> Option<TuningKind> {
        [TuningKind::Parser, TuningKind::Finding]
            .into_iter()
            .find(|k| k.as_str() == text)
    }
}

#[derive(serde::Serialize)]
struct Asked<'a> {
    kind: &'a str,
    target: &'a str,
}

impl Recorded for Asked<'_> {}

async fn document(conn: &mut PgConnection, key: &str) -> Result<Option<Value>, ServiceError> {
    Ok(sqlx::query_scalar!(
        "SELECT value FROM data_health.documents WHERE key = $1",
        key
    )
    .fetch_optional(&mut *conn)
    .await?)
}

async fn findings(conn: &mut PgConnection) -> Result<Vec<Value>, ServiceError> {
    Ok(
        sqlx::query_scalar!("SELECT finding FROM data_health.findings")
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// Critical first, then by score and source.
fn finding_order(f: &Value) -> (u8, i64, String) {
    let rank = match f["severity"].as_str() {
        Some("critical") => 0,
        Some("warning") => 1,
        Some("info") => 2,
        _ => 9,
    };
    (
        rank,
        -f["score"].as_i64().unwrap_or(0),
        f["source_id"].as_str().unwrap_or("").to_owned(),
    )
}

/// A job's row, with when it is next due.
async fn jobs(conn: &mut PgConnection, config: &Value) -> Result<Value, ServiceError> {
    let rows = sqlx::query!(
        "SELECT job, last_started, last_finished, duration_seconds, outcome, last_ok, failing_since, last_failure
         FROM data_health.jobs ORDER BY job"
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut jobs = Map::new();
    let intervals = config["intervals"].as_object().cloned().unwrap_or_default();
    let mut by_name: BTreeMap<String, Value> =
        intervals.keys().map(|k| (k.clone(), json!({}))).collect();
    for r in rows {
        by_name.insert(
            r.job,
            json!({"last_started": r.last_started, "last_finished": r.last_finished,
                   "duration_seconds": r.duration_seconds, "outcome": r.outcome, "last_ok": r.last_ok,
                   "failing_since": r.failing_since, "last_failure": r.last_failure}),
        );
    }
    for (name, mut job) in by_name {
        let interval = intervals.get(&name).and_then(Value::as_i64);
        let next = job["last_started"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .zip(interval)
            .map(|(t, m)| t + TimeDelta::minutes(m));
        job["interval_minutes"] = json!(interval);
        job["next_due"] = json!(next);
        jobs.insert(name, job);
    }
    Ok(Value::Object(jobs))
}

async fn parser_changes(conn: &mut PgConnection) -> Result<Vec<Value>, ServiceError> {
    Ok(sqlx::query_scalar!(
        "SELECT change FROM data_health.parser_changes ORDER BY detected_at DESC LIMIT 500"
    )
    .fetch_all(&mut *conn)
    .await?)
}

async fn latest_change(
    conn: &mut PgConnection,
    id: &str,
) -> Result<Option<ParserChange>, ServiceError> {
    sqlx::query_scalar!(
        "SELECT change FROM data_health.parser_changes WHERE id = $1 ORDER BY detected_at DESC LIMIT 1",
        id
    )
    .fetch_optional(&mut *conn)
    .await?
    .map(|v| serde_json::from_value(v).map_err(undecodable))
    .transpose()
}

struct VerificationRow {
    id: Uuid,
    kind: String,
    target: String,
    status: String,
    requested_by: Option<String>,
    requested_at: DateTime<Utc>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    result: Option<Value>,
    error: Option<String>,
}

impl VerificationRow {
    fn into_json(self) -> Value {
        json!({"id": self.id.simple().to_string(), "kind": self.kind, "target": self.target,
               "status": self.status, "requested_by": self.requested_by, "requested_at": self.requested_at,
               "started_at": self.started_at, "finished_at": self.finished_at, "result": self.result,
               "error": self.error})
    }
}

impl Service {
    /// Job status, open and recently resolved findings, watched parsers and recent parser changes.
    pub async fn data_health_dashboard(&self, actor: &Actor) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_dashboard", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let config = document(tx.conn(), "config").await?.unwrap_or_else(|| json!({}));
                    let report = document(tx.conn(), "health_report").await?;
                    let mut all = findings(tx.conn()).await?;
                    all.sort_by_key(finding_order);
                    let by_status =
                        |status: &str| all.iter().filter(|f| f["status"] == status).cloned().collect::<Vec<_>>();
                    let resolved = sqlx::query_scalar!(
                        "SELECT finding FROM data_health.resolved_findings ORDER BY resolved_at DESC LIMIT 1000"
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let parser_docs = sqlx::query!(
                        "SELECT key, value FROM data_health.documents WHERE key LIKE 'parsers_report:%' ORDER BY key"
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let mut platforms = Map::new();
                    let mut watched = Vec::new();
                    for doc in parser_docs {
                        let platform = doc.key.trim_start_matches("parsers_report:").to_owned();
                        watched.extend(doc.value["watched"].as_array().cloned().unwrap_or_default());
                        platforms.insert(
                            platform,
                            json!({"checked_at": doc.value["checked_at"], "census_checked_at": doc.value["census_checked_at"],
                                   "errors": doc.value["errors"]}),
                        );
                    }
                    let changes: Vec<Value> = parser_changes(tx.conn())
                        .await?
                        .into_iter()
                        .map(|mut c| {
                            let has_diff = c["diff"].as_str().is_some_and(|d| !d.is_empty());
                            if let Some(map) = c.as_object_mut() {
                                map.remove("diff");
                                map.insert("has_diff".to_owned(), json!(has_diff));
                            }
                            c
                        })
                        .collect();
                    let mut verifications = Map::new();
                    for r in sqlx::query_as!(
                        VerificationRow,
                        "SELECT DISTINCT ON (kind, target) id, kind, target, status, requested_by, requested_at,
                                started_at, finished_at, result, error
                         FROM data_health.verifications ORDER BY kind, target, requested_at DESC"
                    )
                    .fetch_all(tx.conn())
                    .await?
                    {
                        verifications.insert(format!("{}:{}", r.kind, r.target), r.into_json());
                    }
                    let mut tuning_sent = Map::new();
                    for r in sqlx::query!(
                        "SELECT key, sent_at, detail FROM data_health.sent WHERE key LIKE 'tuning:%'
                         ORDER BY sent_at DESC LIMIT 2000"
                    )
                    .fetch_all(tx.conn())
                    .await?
                    {
                        let mut entry = r.detail;
                        entry["at"] = json!(r.sent_at);
                        tuning_sent.insert(r.key.trim_start_matches("tuning:").to_owned(), entry);
                    }
                    let health = report.as_ref().map(|r| {
                        json!({"checked_at": r["checked_at"], "summary": r["summary"], "alerts": r["alerts"],
                               "sources_checked": r["sources"].as_array().map_or(0, Vec::len)})
                    });
                    let senders = report.as_ref().filter(|r| r["senders"].is_object()).map(|r| {
                        let feeds: Vec<Value> = r["senders"]["feeds"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|f| {
                                let mut brief = Map::new();
                                for key in ["feed_id", "name", "tier", "status", "severity", "counts"] {
                                    brief.insert(key.to_owned(), f[key].clone());
                                }
                                Value::Object(brief)
                            })
                            .collect();
                        json!({"checked_at": r["senders"]["checked_at"], "summary": r["senders"]["summary"], "feeds": feeds})
                    });
                    Ok(json!({
                        "jobs": jobs(tx.conn(), &config).await?,
                        "health": health,
                        "senders": senders,
                        "track_severity": config["track_severity"],
                        "findings": {"open": by_status("open"), "pending": by_status("pending"), "resolved": resolved},
                        "parsers": {"platforms": platforms, "watched": watched},
                        "parser_changes": changes,
                        "verifications": verifications,
                        "tuning_sent": tuning_sent,
                        "routing": document(tx.conn(), "routing").await?,
                    }))
                })
            })
            .await
    }

    /// Every source the last full check sampled, worst first.
    pub async fn data_health_sources(&self, actor: &Actor) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_sources", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let report = document(tx.conn(), "health_report")
                        .await?
                        .ok_or_else(|| ServiceError::NotFound("no health check has completed yet".to_owned()))?;
                    let mut sources: Vec<Value> = report["sources"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|s| {
                            let findings: Vec<Value> = s["findings"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .map(|f| json!({"rule": f["rule"], "severity": f["severity"], "score": f["score"],
                                                "message": f["message"]}))
                                .collect();
                            let checked_at = if s["checked_at"].is_null() { &report["checked_at"] } else { &s["checked_at"] };
                            let mut row = Map::new();
                            for key in ["source_id", "backend", "status", "severity", "score", "sample_count",
                                        "lookback_minutes", "query_scope", "dependent_hunts", "missing_fields",
                                        "errors", "type", "pipe", "pipe_alive"] {
                                row.insert(key.to_owned(), s[key].clone());
                            }
                            row.insert("findings".to_owned(), Value::Array(findings));
                            row.insert("checked_at".to_owned(), checked_at.clone());
                            Value::Object(row)
                        })
                        .collect();
                    sources.sort_by_key(finding_order);
                    Ok(json!({"checked_at": report["checked_at"], "sources": sources}))
                })
            })
            .await
    }

    /// The last full check's sender census.
    pub async fn data_health_senders(&self, actor: &Actor) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_senders", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    document(tx.conn(), "health_report")
                        .await?
                        .map(|mut r| r["senders"].take())
                        .filter(Value::is_object)
                        .ok_or_else(|| {
                            ServiceError::NotFound(
                                "no health check with a sender census has completed yet".to_owned(),
                            )
                        })
                })
            })
            .await
    }

    /// One summary per full check over the last two weeks, oldest first.
    pub async fn data_health_history(&self, actor: &Actor) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_history", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let runs = sqlx::query_scalar!(
                        "SELECT summary FROM data_health.runs ORDER BY checked_at DESC LIMIT 500"
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(json!({"runs": runs.into_iter().rev().collect::<Vec<_>>()}))
                })
            })
            .await
    }

    /// The definition diff recorded for one parser change.
    pub async fn data_health_parser_diff(
        &self,
        actor: &Actor,
        change: &str,
    ) -> Result<String, ServiceError> {
        self.gate
            .read(actor, "data_health_parser_diff", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    latest_change(tx.conn(), change)
                        .await?
                        .and_then(|c| c.diff)
                        .filter(|d| !d.is_empty())
                        .ok_or_else(|| {
                            ServiceError::NotFound(
                                "no diff was recorded for that change".to_owned(),
                            )
                        })
                })
            })
            .await
    }

    /// Queues a fresh check of one parser change or source, or returns the one already queued or
    /// running. It spends query budget but changes no signature, so it needs `signature:read`.
    pub async fn data_health_request_verification(
        &self,
        actor: &Actor,
        kind: VerificationKind,
        target: &str,
    ) -> Result<Value, ServiceError> {
        let requested_by = actor_name(actor);
        let requested_by = requested_by.as_str();
        let id = Uuid::new_v4();
        let found = self
            .gate
            .write(actor, "data_health_request_verification", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let known = match kind {
                        VerificationKind::Parser => {
                            let (platform, parser) = target.split_once('/').unwrap_or(("", target));
                            sqlx::query_scalar!(
                                r#"SELECT EXISTS (SELECT FROM data_health.parser_changes
                                   WHERE platform = $1 AND change->>'parser' = $2) AS "e!""#,
                                platform,
                                parser
                            )
                            .fetch_one(tx.conn())
                            .await?
                        }
                        VerificationKind::Source => document(tx.conn(), "health_report").await?.is_some_and(|r| {
                            r["sources"].as_array().into_iter().flatten().any(|s| s["source_id"] == target)
                        }),
                    };
                    if !known {
                        return Err(ServiceError::NotFound(match kind {
                            VerificationKind::Parser => format!("no recorded change for parser {target}"),
                            VerificationKind::Source => format!("{target} is not a source the last check sampled"),
                        }));
                    }
                    let inserted = sqlx::query_scalar!(
                        "INSERT INTO data_health.verifications (id, kind, target, status, requested_by)
                         VALUES ($1, $2, $3, 'queued', $4)
                         ON CONFLICT (kind, target) WHERE status IN ('queued', 'running') DO NOTHING
                         RETURNING id",
                        id,
                        kind.as_str(),
                        target,
                        requested_by
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    match inserted {
                        Some(id) => {
                            let change = Change::added(
                                Target::data_health_verification(id),
                                &Asked { kind: kind.as_str(), target },
                            )?;
                            Ok(Audited::changed(id, change))
                        }
                        None => {
                            let open = sqlx::query_scalar!(
                                "SELECT id FROM data_health.verifications
                                 WHERE kind = $1 AND target = $2 AND status IN ('queued', 'running')",
                                kind.as_str(),
                                target
                            )
                            .fetch_one(tx.conn())
                            .await?;
                            Ok(Audited::unchanged(open))
                        }
                    }
                })
            })
            .await?;
        self.data_health_verification(actor, found).await
    }

    pub async fn data_health_verification(
        &self,
        actor: &Actor,
        id: Uuid,
    ) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_verification", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let r = sqlx::query_as!(
                        VerificationRow,
                        "SELECT id, kind, target, status, requested_by, requested_at, started_at, finished_at,
                                result, error
                         FROM data_health.verifications WHERE id = $1",
                        id
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| ServiceError::NotFound("no such verification".to_owned()))?;
                    Ok(r.into_json())
                })
            })
            .await
    }

    /// Queues one hunt for tuning because of one problem, with the evidence as the request's
    /// comment. It needs `alert:write`, as an analyst's own tuning request does. The same problem and
    /// hunt again adds no request.
    pub async fn data_health_send_to_tuning(
        &self,
        actor: &Actor,
        kind: TuningKind,
        problem: &str,
        hunt_uuid: &str,
    ) -> Result<Value, ServiceError> {
        let (hunt_name, comment, revision) = self
            .gate
            .read(actor, "data_health_send_to_tuning", &ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    let not_affected = || {
                        ServiceError::NotFound(format!("hunt {hunt_uuid} is not one this problem affects"))
                    };
                    let revision = document(tx.conn(), "revision")
                        .await?
                        .and_then(|v| v.as_str().map(str::to_owned));
                    match kind {
                        TuningKind::Parser => {
                            let change = latest_change(tx.conn(), problem)
                                .await?
                                .ok_or_else(|| ServiceError::NotFound(format!("no recorded parser change {problem}")))?;
                            let hunt = change
                                .hunts
                                .iter()
                                .find(|h| h.uuid.as_deref() == Some(hunt_uuid))
                                .ok_or_else(not_affected)?;
                            if hunt.at_risk.is_empty() {
                                return Err(ServiceError::InvalidRequest(
                                    "the change alters no field this hunt uses".to_owned(),
                                ));
                            }
                            Ok((hunt.name.clone(), parser_evidence(&change, hunt), revision))
                        }
                        TuningKind::Finding => {
                            let finding = sqlx::query_scalar!(
                                "SELECT finding FROM data_health.findings WHERE id = $1 AND status = 'open'",
                                problem
                            )
                            .fetch_optional(tx.conn())
                            .await?
                            .ok_or_else(|| ServiceError::NotFound(format!("no open finding {problem}")))?;
                            let finding: Tracked = serde_json::from_value(finding).map_err(undecodable)?;
                            if !TUNABLE_RULES.contains(&finding.rule.as_str()) {
                                return Err(ServiceError::InvalidRequest(format!(
                                    "a {} finding is not fixed by changing a hunt",
                                    finding.rule
                                )));
                            }
                            let hunt = finding
                                .hunt_refs
                                .iter()
                                .find(|h| h.uuid.as_deref() == Some(hunt_uuid))
                                .ok_or_else(not_affected)?;
                            Ok((hunt.name.clone(), finding_evidence(&finding, hunt), revision))
                        }
                    }
                })
            })
            .await?;
        let reference = format!("{}:{problem}", kind.as_str());
        let (item, created) = self
            .request_monitor_tuning(
                actor,
                hunt_uuid,
                Some("hunt"),
                revision.as_deref().map(|r| &r[..r.len().min(64)]),
                TUNING_MONITOR,
                &reference,
                Some(&comment),
            )
            .await?;
        let entry = json!({"item_id": item, "created": created, "by": actor_name(actor)});
        self.data_health_store()
            .record_sent(&format!("tuning:{reference}:{hunt_uuid}"), &entry)
            .await?;
        let mut answer = encode(&entry)?;
        answer["hunt"] = json!(hunt_name);
        Ok(answer)
    }

    /// Submits the alert a route asks for, in `queue`. It needs `alert:create`.
    pub async fn data_health_submit_alert(
        &self,
        actor: &Actor,
        bucket: &Bucket,
        queue: &str,
        description: &str,
        details: Value,
    ) -> Result<Uuid, ServiceError> {
        let submission = Submission {
            description: description.to_owned(),
            analysis_mode: Some("correlation".to_owned()),
            event_time: None,
            observables: Vec::new(),
            file_yara_meta: BTreeMap::new(),
        };
        let origin = Origin {
            queue: Some(queue.to_owned()),
            details: Some(details),
            ..Origin::default()
        };
        let (submission, origin) = (&submission, &origin);
        let submitted = self
            .gate
            .write(actor, "data_health_submit_alert", &ALERT_CREATE, &|tx| {
                Box::pin(async move {
                    let (submitted, change) = submit_in(
                        tx,
                        self,
                        bucket,
                        actor,
                        submission,
                        origin,
                        &[],
                        StampedBy::Submitter,
                        None,
                    )
                    .await?;
                    Ok(Audited::changed(submitted, change))
                })
            })
            .await?;
        Ok(submitted.uuid)
    }
}

fn actor_name(actor: &Actor) -> String {
    match actor {
        Actor::User { name, .. } | Actor::ApiKey { name, .. } => name.clone(),
        Actor::Internal { id } => id.as_str().to_owned(),
    }
}
