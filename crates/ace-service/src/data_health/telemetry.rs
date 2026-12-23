//! The telemetry store: every measurement of every source's fields, from the checkout's docs and
//! each check's samples (ace3's `data_health_monitor/telemetry.py`).

use std::collections::{BTreeMap, BTreeSet};

use ace_data_health::profile::ProfileRecord;
use ace_data_health::signatures::Signatures;
use ace_data_health::source::Source;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;

use super::store::{DataHealthStore, encode};
use crate::permission::PermissionName;
use crate::{Actor, Service, ServiceError};

const ORIGIN_DOC: &str = "doc";
const ORIGIN_CHECK: &str = "check";
/// The measurement a source is shown with: its newest with at least this many events, else its
/// newest.
const CURRENT_MIN_SAMPLE: i64 = 50;
const MAX_SEARCH_RESULTS: i64 = 500;
/// The keys of a field's entry that have columns of their own.
const COLUMNS: [&str; 6] = [
    "populated",
    "distinct",
    "shape",
    "purpose",
    "used_by",
    "used_by_more",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryKind {
    Source,
    /// An event a sensor catalog lists.
    CatalogEvent,
}

impl TelemetryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TelemetryKind::Source => "source",
            TelemetryKind::CatalogEvent => "catalog_event",
        }
    }

    pub fn parse(text: &str) -> Option<TelemetryKind> {
        [TelemetryKind::Source, TelemetryKind::CatalogEvent]
            .into_iter()
            .find(|k| k.as_str() == text)
    }
}

/// Which sources a list shows.
#[derive(Debug, Clone, Default)]
pub struct TelemetryFilter {
    pub kind: Option<TelemetryKind>,
    pub backend: Option<String>,
    /// Part of the source id, any case.
    pub q: Option<String>,
    /// Only sources a hunt uses a field of.
    pub used: bool,
    /// Only sources with a measurement.
    pub measured: bool,
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim();
    DateTime::parse_from_rfc3339(&text.replace('Z', "+00:00"))
        .map(|t| t.to_utc())
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f")
                .ok()
                .map(|t| t.and_utc())
        })
        .or_else(|| {
            NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|t| t.and_utc())
        })
}

/// Hunt names from a doc's `used_by: ["Hunt (referenced in query text)", ...]`.
fn uses_from_doc(entry: &Value) -> BTreeSet<String> {
    entry["used_by"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(
            |text| match text.strip_suffix(')').and_then(|t| t.rsplit_once(" (")) {
                Some((hunt, _)) => hunt.to_owned(),
                None => text.to_owned(),
            },
        )
        .filter(|hunt| !hunt.is_empty())
        .collect()
}

fn detail(entry: &Value) -> Option<Value> {
    let rest: Map<String, Value> = entry
        .as_object()?
        .iter()
        .filter(|(k, _)| !COLUMNS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (!rest.is_empty()).then(|| Value::Object(rest))
}

struct Measurement<'a> {
    origin: &'a str,
    taken_at: DateTime<Utc>,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
    sample_count: i64,
    query: Option<&'a str>,
}

/// Adds one measurement; false when the source already has one from that origin and time.
async fn insert_profile<'a>(
    conn: &mut PgConnection,
    source_id: &str,
    m: Measurement<'_>,
    fields: impl Iterator<Item = (&'a str, &'a Value)>,
) -> Result<bool, ServiceError> {
    let id = sqlx::query_scalar!(
        "INSERT INTO data_health.profiles (source_id, origin, taken_at, window_start, window_end, sample_count, query)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (source_id, origin, taken_at) DO NOTHING RETURNING id",
        source_id,
        m.origin,
        m.taken_at,
        m.window_start,
        m.window_end,
        m.sample_count,
        m.query,
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    let (mut names, mut populated, mut distinct, mut shapes, mut details) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (name, entry) in fields.filter(|(_, e)| e.is_object()) {
        names.push(name.to_owned());
        populated.push(entry["populated"].as_f64().unwrap_or(0.0));
        distinct.push(entry["distinct"].as_i64());
        shapes.push(entry["shape"].as_str().map(str::to_owned));
        details.push(detail(entry));
    }
    sqlx::query!(
        r#"INSERT INTO data_health.fields (profile_id, name, populated, distinct_count, shape, detail)
           SELECT $1, f.name, f.populated, f.distinct_count, f.shape, f.detail
           FROM unnest($2::text[], $3::float8[], $4::bigint[], $5::text[], $6::jsonb[])
                AS f (name, populated, distinct_count, shape, detail)
           ON CONFLICT DO NOTHING"#,
        id,
        &names,
        &populated,
        &distinct as &[Option<i64>],
        &shapes as &[Option<String>],
        &details as &[Option<Value>],
    )
    .execute(&mut *conn)
    .await?;
    Ok(true)
}

struct Use {
    name: String,
    hunt: String,
    uuid: Option<String>,
    role: String,
}

async fn replace_uses(
    conn: &mut PgConnection,
    source_id: &str,
    origin: &str,
    uses: &[Use],
) -> Result<(), ServiceError> {
    sqlx::query!(
        "DELETE FROM data_health.field_uses WHERE source_id = $1",
        source_id
    )
    .execute(&mut *conn)
    .await?;
    for u in uses {
        sqlx::query!(
            "INSERT INTO data_health.field_uses (source_id, name, hunt, uuid, role, origin)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (source_id, name, hunt) DO UPDATE SET uuid = $4, role = $5, origin = $6",
            source_id,
            u.name,
            u.hunt,
            u.uuid,
            u.role,
            origin
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

struct SourceColumns<'a> {
    source_id: &'a str,
    backend: &'a str,
    kind: TelemetryKind,
    scope: Value,
    query_scope: Option<String>,
    doc_path: Option<&'a str>,
    context: Option<String>,
    meta: Value,
}

async fn upsert_doc_source(
    conn: &mut PgConnection,
    s: SourceColumns<'_>,
) -> Result<(), ServiceError> {
    sqlx::query!(
        "INSERT INTO data_health.sources
             (source_id, backend, kind, scope, query_scope, doc_path, context, meta, in_docs)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true)
         ON CONFLICT (source_id) DO UPDATE SET
             backend = $2, kind = $3, scope = $4, query_scope = COALESCE($5, data_health.sources.query_scope),
             doc_path = $6, context = $7, meta = $8, in_docs = true, updated_at = now()",
        s.source_id,
        s.backend,
        s.kind.as_str(),
        s.scope,
        s.query_scope,
        s.doc_path,
        s.context,
        s.meta,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

fn scope_json(source: &Source) -> Value {
    Value::Object(source.scope.clone().into_iter().collect())
}

fn backend_of(source_id: &str) -> &str {
    source_id.split(':').next().unwrap_or("")
}

impl DataHealthStore {
    /// Loads the checkout's docs and catalog. A doc's measurement is added once; its context and
    /// field purposes are refreshed every time; its usage only fills a source no check has profiled.
    /// Returns how many measurements were new.
    pub async fn ingest_docs(&self, signatures: &Signatures) -> Result<u64, ServiceError> {
        let mut tx = self.db.begin().await?;
        sqlx::query!("UPDATE data_health.sources SET in_docs = false")
            .execute(tx.conn())
            .await?;
        let mut added = 0;
        for (source_id, (source, meta)) in &signatures.catalog {
            let has_doc = signatures.docs.contains_key(source_id);
            if !has_doc {
                upsert_doc_source(
                    tx.conn(),
                    SourceColumns {
                        source_id,
                        backend: &source.backend,
                        kind: TelemetryKind::CatalogEvent,
                        scope: scope_json(source),
                        query_scope: None,
                        doc_path: None,
                        context: None,
                        meta: meta.clone(),
                    },
                )
                .await?;
            }
        }
        for (source_id, doc) in &signatures.docs {
            let catalog = signatures.catalog.get(source_id);
            let scope = doc.meta.get("scope").cloned().unwrap_or_else(|| json!({}));
            let context = doc.meta["context"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            upsert_doc_source(
                tx.conn(),
                SourceColumns {
                    source_id,
                    backend: catalog
                        .map_or_else(|| backend_of(source_id), |(s, _)| s.backend.as_str()),
                    kind: if catalog.is_some() {
                        TelemetryKind::CatalogEvent
                    } else {
                        TelemetryKind::Source
                    },
                    scope,
                    query_scope: doc.meta["query_scope"].as_str().map(str::to_owned),
                    doc_path: Some(&doc.path),
                    context: context.map(str::to_owned),
                    meta: catalog.map(|(_, m)| m.clone()).unwrap_or_else(|| json!({})),
                },
            )
            .await?;
            sqlx::query!(
                "DELETE FROM data_health.field_notes WHERE source_id = $1",
                source_id
            )
            .execute(tx.conn())
            .await?;
            for (name, field) in &doc.fields {
                if let Some(purpose) = field.entry["purpose"]
                    .as_str()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                {
                    sqlx::query!(
                        "INSERT INTO data_health.field_notes (source_id, name, purpose) VALUES ($1, $2, $3)",
                        source_id,
                        name,
                        purpose
                    )
                    .execute(tx.conn())
                    .await?;
                }
            }
            let window = &doc.meta["profiled_window"];
            let taken_at = window["end"]
                .as_str()
                .and_then(parse_time)
                .or_else(|| doc.meta["profiled_until"].as_str().and_then(parse_time));
            if let Some(taken_at) = taken_at
                && !doc.fields.is_empty()
            {
                let measurement = Measurement {
                    origin: ORIGIN_DOC,
                    taken_at,
                    window_start: window["start"].as_str().and_then(parse_time),
                    window_end: Some(taken_at),
                    sample_count: doc.sample_count as i64,
                    query: doc.meta["sampling_query"].as_str(),
                };
                let fields = doc.fields.iter().map(|(n, f)| (n.as_str(), &f.entry));
                if insert_profile(tx.conn(), source_id, measurement, fields).await? {
                    added += 1;
                }
            }
            let checked = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT FROM data_health.field_uses WHERE source_id = $1 AND origin = 'check') AS "e!""#,
                source_id
            )
            .fetch_one(tx.conn())
            .await?;
            if !checked {
                let uses: Vec<Use> = doc
                    .fields
                    .iter()
                    .flat_map(|(name, f)| {
                        uses_from_doc(&f.entry).into_iter().map(|hunt| Use {
                            name: name.clone(),
                            hunt,
                            uuid: None,
                            role: String::new(),
                        })
                    })
                    .collect();
                replace_uses(tx.conn(), source_id, ORIGIN_DOC, &uses).await?;
            }
        }
        tx.commit().await?;
        Ok(added)
    }

    /// Adds a check's profiles; the check knows the hunts as they are now, so its usage replaces what
    /// the source had. Returns how many were new.
    pub async fn ingest_profiles(&self, records: &[ProfileRecord]) -> Result<u64, ServiceError> {
        let mut added = 0;
        for record in records {
            let Some(taken_at) = parse_time(&record.taken_at) else {
                tracing::warn!(source = %record.source_id, taken_at = %record.taken_at, "data health profile without a time");
                continue;
            };
            let mut tx = self.db.begin().await?;
            let kind = if record.scope.contains_key("event_simple_name") {
                TelemetryKind::CatalogEvent
            } else {
                TelemetryKind::Source
            };
            sqlx::query!(
                "INSERT INTO data_health.sources (source_id, backend, kind, scope, query_scope)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (source_id) DO UPDATE SET
                     scope = CASE WHEN data_health.sources.scope = '{}' THEN $4 ELSE data_health.sources.scope END,
                     query_scope = $5, updated_at = now()",
                record.source_id,
                record.backend,
                kind.as_str(),
                Value::Object(record.scope.clone()),
                record.query_scope,
            )
            .execute(tx.conn())
            .await?;
            let measurement = Measurement {
                origin: ORIGIN_CHECK,
                taken_at,
                window_start: record.window_start.as_deref().and_then(parse_time),
                window_end: record.window_end.as_deref().and_then(parse_time),
                sample_count: record.sample_count as i64,
                query: Some(&record.query),
            };
            let fields = record.fields.iter().map(|(n, e)| (n.as_str(), e));
            if insert_profile(tx.conn(), &record.source_id, measurement, fields).await? {
                added += 1;
            }
            let uses: Vec<Use> = record
                .used
                .iter()
                .flat_map(|(name, uses)| {
                    uses.iter().filter_map(move |u| {
                        Some(Use {
                            name: name.clone(),
                            hunt: u["hunt"].as_str()?.to_owned(),
                            uuid: u["uuid"].as_str().map(str::to_owned),
                            role: u["role"].as_str().unwrap_or("").to_owned(),
                        })
                    })
                })
                .collect();
            replace_uses(tx.conn(), &record.source_id, ORIGIN_CHECK, &uses).await?;
            tx.commit().await?;
        }
        Ok(added)
    }

    /// Thins check measurements: all of the last 7 days, then the last of each day up to 400 days,
    /// with examples and values dropped from those. Docs are kept.
    pub async fn prune_profiles(&self) -> Result<u64, ServiceError> {
        let removed = sqlx::query!(
            "DELETE FROM data_health.profiles WHERE id IN (
                 SELECT id FROM (
                     SELECT id, taken_at, row_number() OVER (
                         PARTITION BY source_id, (taken_at AT TIME ZONE 'UTC')::date ORDER BY taken_at DESC) AS rn
                     FROM data_health.profiles WHERE origin = 'check') p
                 WHERE taken_at < now() - interval '400 days' OR (taken_at < now() - interval '7 days' AND rn > 1)
                 LIMIT 5000)"
        )
        .execute(self.db.pool())
        .await?
        .rows_affected();
        sqlx::query!(
            "UPDATE data_health.fields SET detail = NULL WHERE detail IS NOT NULL AND profile_id IN (
                 SELECT id FROM data_health.profiles WHERE origin = 'check' AND taken_at < now() - interval '7 days'
                 AND taken_at > now() - interval '14 days')"
        )
        .execute(self.db.pool())
        .await?;
        Ok(removed)
    }
}

/// Each source's status in the last health check.
async fn last_health(
    conn: &mut PgConnection,
) -> Result<(BTreeMap<String, Value>, Value), ServiceError> {
    let report =
        sqlx::query_scalar!("SELECT value FROM data_health.documents WHERE key = 'health_report'")
            .fetch_optional(&mut *conn)
            .await?
            .unwrap_or_else(|| json!({}));
    let health = report["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let findings: Vec<Value> = s["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| json!({"severity": f["severity"], "rule": f["rule"], "message": f["message"]}))
                .collect();
            Some((
                s["source_id"].as_str()?.to_owned(),
                json!({"status": s["status"], "severity": s["severity"], "findings": findings}),
            ))
        })
        .collect();
    Ok((health, report["checked_at"].clone()))
}

fn profile_json(
    id: i64,
    origin: &str,
    taken_at: DateTime<Utc>,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
    sample_count: i64,
) -> Value {
    json!({"id": id, "origin": origin, "taken_at": taken_at, "window_start": window_start,
           "window_end": window_end, "sample_count": sample_count})
}

impl Service {
    /// Every source matching `filter`, with its current measurement and its health.
    pub async fn data_health_telemetry_sources(
        &self,
        actor: &Actor,
        permission: &PermissionName,
        filter: &TelemetryFilter,
    ) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_telemetry_sources", permission, &|tx| {
                Box::pin(async move {
                    let (health, checked_at) = last_health(tx.conn()).await?;
                    let rows = sqlx::query!(
                        r#"SELECT s.source_id, s.backend, s.kind, s.scope, s.query_scope, s.doc_path, s.context,
                                  s.meta, s.in_docs, c.id AS "current_id?", c.origin AS "origin?",
                                  c.taken_at AS "taken_at?", c.window_start, c.window_end,
                                  c.sample_count AS "sample_count?",
                                  (SELECT count(*) FROM data_health.fields f WHERE f.profile_id = c.id) AS "field_count!",
                                  (SELECT max(taken_at) FROM data_health.profiles p WHERE p.source_id = s.source_id)
                                      AS newest,
                                  (SELECT count(*) FROM data_health.profiles p WHERE p.source_id = s.source_id)
                                      AS "profile_count!",
                                  u.used_fields AS "used_fields!", u.hunts AS "hunts!"
                           FROM data_health.sources s
                           LEFT JOIN LATERAL (
                               SELECT * FROM data_health.profiles p WHERE p.source_id = s.source_id
                               ORDER BY (p.sample_count >= $4) DESC, p.taken_at DESC LIMIT 1) c ON true
                           LEFT JOIN LATERAL (
                               SELECT count(DISTINCT name) AS used_fields, count(DISTINCT hunt) AS hunts
                               FROM data_health.field_uses f WHERE f.source_id = s.source_id) u ON true
                           WHERE ($1::text IS NULL OR s.kind = $1) AND ($2::text IS NULL OR s.backend = $2)
                             AND ($3::text IS NULL OR position(lower($3) IN lower(s.source_id)) > 0)
                           ORDER BY s.source_id"#,
                        filter.kind.map(TelemetryKind::as_str),
                        filter.backend,
                        filter.q,
                        CURRENT_MIN_SAMPLE,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let sources: Vec<Value> = rows
                        .into_iter()
                        .filter(|r| (!filter.used || r.hunts > 0) && (!filter.measured || r.current_id.is_some()))
                        .map(|r| {
                            let current = match (r.current_id, r.origin, r.taken_at, r.sample_count) {
                                (Some(id), Some(origin), Some(taken_at), Some(count)) => {
                                    profile_json(id, &origin, taken_at, r.window_start, r.window_end, count)
                                }
                                _ => Value::Null,
                            };
                            let verdict = health.get(&r.source_id).map(|h| {
                                json!({"status": h["status"], "severity": h["severity"]})
                            });
                            json!({
                                "source_id": r.source_id, "backend": r.backend, "kind": r.kind, "scope": r.scope,
                                "query_scope": r.query_scope, "doc_path": r.doc_path, "context": r.context,
                                "meta": r.meta, "in_docs": r.in_docs, "current": current,
                                "field_count": r.field_count, "newest_profile_at": r.newest,
                                "profile_count": r.profile_count, "used_field_count": r.used_fields,
                                "hunt_count": r.hunts, "health": verdict,
                            })
                        })
                        .collect();
                    Ok(json!({"health_checked_at": checked_at, "count": sources.len(), "sources": sources}))
                })
            })
            .await
    }

    /// One source: its current fields, the hunt fields that measurement did not see, and every
    /// measurement.
    pub async fn data_health_telemetry_source(
        &self,
        actor: &Actor,
        permission: &PermissionName,
        source_id: &str,
    ) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_telemetry_source", permission, &|tx| {
                Box::pin(async move {
                    let s = sqlx::query!(
                        "SELECT source_id, backend, kind, scope, query_scope, doc_path, context, meta, in_docs
                         FROM data_health.sources WHERE source_id = $1",
                        source_id
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| ServiceError::NotFound(format!("no source {source_id}")))?;
                    let current = sqlx::query!(
                        "SELECT id, origin, taken_at, window_start, window_end, sample_count
                         FROM data_health.profiles WHERE source_id = $1
                         ORDER BY (sample_count >= $2) DESC, taken_at DESC LIMIT 1",
                        source_id,
                        CURRENT_MIN_SAMPLE
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let notes: BTreeMap<String, String> = sqlx::query!(
                        "SELECT name, purpose FROM data_health.field_notes WHERE source_id = $1",
                        source_id
                    )
                    .fetch_all(tx.conn())
                    .await?
                    .into_iter()
                    .map(|r| (r.name, r.purpose))
                    .collect();
                    let mut uses: BTreeMap<String, Vec<Value>> = BTreeMap::new();
                    for u in sqlx::query!(
                        "SELECT name, hunt, uuid, role FROM data_health.field_uses WHERE source_id = $1 ORDER BY hunt",
                        source_id
                    )
                    .fetch_all(tx.conn())
                    .await?
                    {
                        uses.entry(u.name).or_default().push(json!({"hunt": u.hunt, "uuid": u.uuid, "role": u.role}));
                    }
                    let mut fields = Vec::new();
                    if let Some(current) = &current {
                        for f in sqlx::query!(
                            "SELECT name, populated, distinct_count, shape, detail FROM data_health.fields
                             WHERE profile_id = $1 ORDER BY populated DESC, name",
                            current.id
                        )
                        .fetch_all(tx.conn())
                        .await?
                        {
                            let mut entry = json!({"name": f.name, "populated": f.populated,
                                                   "distinct": f.distinct_count, "shape": f.shape});
                            if let (Some(Value::Object(rest)), Some(map)) = (f.detail, entry.as_object_mut()) {
                                map.extend(rest);
                            }
                            entry["purpose"] = json!(notes.get(&f.name));
                            entry["used_by"] = json!(uses.get(&f.name).cloned().unwrap_or_default());
                            fields.push(entry);
                        }
                    }
                    let seen: BTreeSet<&str> = fields.iter().filter_map(|f| f["name"].as_str()).collect();
                    let unseen: Vec<Value> = uses
                        .iter()
                        .filter(|(name, _)| !seen.contains(name.as_str()))
                        .map(|(name, hunts)| json!({"name": name, "purpose": notes.get(name), "used_by": hunts}))
                        .collect();
                    let profiles: Vec<Value> = sqlx::query!(
                        "SELECT id, origin, taken_at, window_start, window_end, sample_count
                         FROM data_health.profiles WHERE source_id = $1 ORDER BY taken_at DESC LIMIT 500",
                        source_id
                    )
                    .fetch_all(tx.conn())
                    .await?
                    .into_iter()
                    .map(|p| profile_json(p.id, &p.origin, p.taken_at, p.window_start, p.window_end, p.sample_count))
                    .collect();
                    let (health, checked_at) = last_health(tx.conn()).await?;
                    Ok(json!({
                        "source_id": s.source_id, "backend": s.backend, "kind": s.kind, "scope": s.scope,
                        "query_scope": s.query_scope, "doc_path": s.doc_path, "context": s.context,
                        "meta": s.meta, "in_docs": s.in_docs,
                        "current": current.map(|p| profile_json(p.id, &p.origin, p.taken_at, p.window_start,
                                                                p.window_end, p.sample_count)),
                        "fields": fields, "unseen_used_fields": unseen, "profiles": profiles,
                        "health": health.get(&s.source_id), "health_checked_at": checked_at,
                    }))
                })
            })
            .await
    }

    /// The field in every measurement of the source, oldest first: absent from one is population 0.
    pub async fn data_health_field_history(
        &self,
        actor: &Actor,
        permission: &PermissionName,
        source_id: &str,
        name: &str,
    ) -> Result<Value, ServiceError> {
        self.gate
            .read(actor, "data_health_field_history", permission, &|tx| {
                Box::pin(async move {
                    let rows = sqlx::query!(
                        r#"SELECT p.taken_at, p.origin, p.sample_count, f.populated AS "populated?",
                                  f.distinct_count, f.shape
                           FROM data_health.profiles p
                           LEFT JOIN data_health.fields f ON f.profile_id = p.id AND f.name = $1
                           WHERE p.source_id = $2 ORDER BY p.taken_at DESC LIMIT 2000"#,
                        name,
                        source_id
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    if rows.is_empty() {
                        return Err(ServiceError::NotFound(format!("no measurement of {source_id}")));
                    }
                    let measurements: Vec<Value> = rows
                        .into_iter()
                        .rev()
                        .map(|r| {
                            json!({"taken_at": r.taken_at, "origin": r.origin, "sample_count": r.sample_count,
                                   "populated": r.populated.unwrap_or(0.0), "present": r.populated.is_some(),
                                   "distinct": r.distinct_count, "shape": r.shape})
                        })
                        .collect();
                    Ok(json!({"source_id": source_id, "name": name, "measurements": measurements}))
                })
            })
            .await
    }

    /// Fields named like `q` in any source's current measurement, or that a hunt uses there.
    pub async fn data_health_search_fields(
        &self,
        actor: &Actor,
        permission: &PermissionName,
        q: &str,
        limit: u32,
    ) -> Result<Value, ServiceError> {
        if q.chars().count() < 2 {
            return Err(ServiceError::InvalidRequest(
                "search for at least two characters".to_owned(),
            ));
        }
        let limit = i64::from(limit).clamp(1, MAX_SEARCH_RESULTS);
        self.gate
            .read(actor, "data_health_search_fields", permission, &|tx| {
                Box::pin(async move {
                    let mut found: BTreeMap<(String, String), Value> = BTreeMap::new();
                    for f in sqlx::query!(
                        r#"SELECT c.source_id AS "source_id!", f.name, f.populated, f.shape, f.detail,
                                  c.taken_at AS "taken_at!"
                           FROM data_health.fields f
                           JOIN (SELECT DISTINCT ON (source_id) id, source_id, taken_at FROM data_health.profiles
                                 ORDER BY source_id, (sample_count >= $2) DESC, taken_at DESC) c ON c.id = f.profile_id
                           WHERE position(lower($1) IN lower(f.name)) > 0
                           ORDER BY lower(f.name), c.source_id LIMIT $3"#,
                        q,
                        CURRENT_MIN_SAMPLE,
                        limit
                    )
                    .fetch_all(tx.conn())
                    .await?
                    {
                        let examples = f.detail.as_ref().map(|d| d["examples"].clone()).filter(|e| !e.is_null());
                        found.insert(
                            (f.name.to_lowercase(), f.source_id.clone()),
                            json!({"source_id": f.source_id, "name": f.name, "populated": f.populated, "shape": f.shape,
                                   "examples": examples.unwrap_or_else(|| json!([])), "used_by": [],
                                   "measured_at": f.taken_at}),
                        );
                    }
                    for u in sqlx::query!(
                        "SELECT source_id, name, hunt, uuid, role FROM data_health.field_uses
                         WHERE position(lower($1) IN lower(name)) > 0 ORDER BY lower(name), source_id LIMIT 2000",
                        q
                    )
                    .fetch_all(tx.conn())
                    .await?
                    {
                        let entry = found.entry((u.name.to_lowercase(), u.source_id.clone())).or_insert_with(|| {
                            json!({"source_id": u.source_id, "name": u.name, "populated": null, "shape": null,
                                   "examples": [], "used_by": [], "measured_at": null})
                        });
                        if let Some(list) = entry["used_by"].as_array_mut() {
                            list.push(json!({"hunt": u.hunt, "uuid": u.uuid, "role": u.role}));
                        }
                    }
                    let fields: Vec<Value> = found.into_values().take(limit as usize).collect();
                    Ok(json!({"q": q, "count": fields.len(), "fields": encode(&fields)?}))
                })
            })
            .await
    }
}
