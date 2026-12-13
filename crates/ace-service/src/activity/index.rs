//! The core indexes an alert's activity once for all readers. A batch advances the
//! backfill cursor and claims no roots. Changes arriving while we compute a
//! fingerprint advance its generation, so a late result cannot overwrite them.

use super::Definitions;
use crate::permission::SEARCH_INDEX;
use crate::{Actor, Service, ServiceError};
use serde_json::{Value, json};

const BATCH: i64 = 32;
// At most 8 MiB of source text per batch. Parse one alert at a time so
// deeply nested input fails that alert instead of the whole batch.
const MAX_DETAILS: i32 = 256 * 1024;
const LIMITS: &str = "SET LOCAL lock_timeout = '250ms'; SET LOCAL statement_timeout = '2s'";

fn fingerprint(
    definitions: &Definitions,
    root_id: uuid::Uuid,
    details: Option<&str>,
    version: i32,
) -> Result<super::Fingerprint, String> {
    let text = details.ok_or("activity details exceed the size limit")?;
    let details: Value = serde_json::from_str(text).map_err(|error| {
        tracing::error!(%root_id, %error, "unreadable activity details");
        "unreadable activity details"
    })?;
    let fingerprint = definitions
        .fingerprint(&details, version as u32)
        .map_err(|reason| reason.to_string())?;
    // One page can carry the current and two previous fingerprints per alert.
    if fingerprint
        .key
        .anchors
        .values()
        .chain(fingerprint.attributes.values())
        .map(|field| match field {
            super::Attribute::Text(text) => text.len(),
            super::Attribute::InWindow(_) => 1,
        })
        .sum::<usize>()
        > 8192
    {
        return Err("activity fields exceed the size limit".into());
    }
    Ok(fingerprint)
}

impl Service {
    /// Use the binary's rules for both backfill and refresh.
    pub fn with_activity_definitions(mut self, definitions: std::sync::Arc<Definitions>) -> Self {
        self.activity_definitions = definitions;
        self
    }

    /// Index one batch under the search indexer's grant. The count includes
    /// alerts with insufficient evidence. Zero means no more work was visible.
    pub async fn index_activity(&self, actor: &Actor) -> Result<usize, ServiceError> {
        let mut tx = self.gate.db().begin().await?;
        sqlx::raw_sql(LIMITS).execute(tx.conn()).await?;
        crate::gate::require(tx.conn(), actor, &SEARCH_INDEX, "index_activity").await?;

        // Advance the cursor even if a concurrent trigger already enqueued
        // every alert in this batch. Drop the cursor at the end of the scan.
        let advanced = sqlx::query_scalar!(
            r#"WITH cursor AS (
                   SELECT until_time, until_id FROM analysis.activity_backfill FOR UPDATE SKIP LOCKED
               ), batch AS MATERIALIZED (
                   SELECT r.id, r.alerted_at FROM analysis.roots r
                   WHERE r.alerted_at IS NOT NULL AND (r.alerted_at, r.id) <
                       (SELECT until_time, until_id FROM cursor)
                   ORDER BY r.alerted_at DESC, r.id DESC LIMIT $1
               ), queued AS (
                   INSERT INTO analysis.activity(root_id, alerted_at)
                   SELECT id, alerted_at FROM batch ON CONFLICT DO NOTHING
               ), advance AS (
                   UPDATE analysis.activity_backfill
                   SET (until_time, until_id) = (SELECT alerted_at, id FROM batch
                       ORDER BY alerted_at, id LIMIT 1)
                   WHERE (SELECT count(*) FROM batch) = $1
               ), finish AS (
                   DELETE FROM analysis.activity_backfill
                   WHERE EXISTS (SELECT FROM cursor) AND (SELECT count(*) FROM batch) < $1
               )
               SELECT count(*) AS "count!" FROM batch"#, BATCH
        ).fetch_one(tx.conn()).await?;
        let entries = sqlx::query!(
            r#"SELECT a.root_id, a.generation, a.version,
                      CASE WHEN octet_length((r.origin -> 'details')::text) > $2 THEN NULL
                           ELSE COALESCE((r.origin -> 'details')::text, 'null') END AS details
               FROM analysis.activity a JOIN analysis.roots r ON r.id = a.root_id
               WHERE a.pending
               ORDER BY a.alerted_at DESC, a.root_id LIMIT $1"#,
            BATCH,
            MAX_DETAILS
        )
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        if entries.is_empty() {
            return Ok(advanced as usize);
        }

        let mut batch = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut row = json!({"id":entry.root_id, "generation":entry.generation});
            match fingerprint(
                &self.activity_definitions,
                entry.root_id,
                entry.details.as_deref(),
                entry.version,
            ) {
                Ok(fingerprint) => {
                    row["rule"] = json!(fingerprint.key.rule);
                    row["anchors"] = json!(fingerprint.key.anchors);
                    row["attributes"] = json!(fingerprint.attributes);
                }
                Err(reason) => row["reason"] = Value::String(reason),
            }
            batch.push(row);
        }
        let mut tx = self.gate.db().begin().await?;
        sqlx::raw_sql(LIMITS).execute(tx.conn()).await?;
        crate::gate::require(tx.conn(), actor, &SEARCH_INDEX, "index_activity").await?;
        sqlx::query!(
            "UPDATE analysis.activity a SET pending = false, rule = b.rule, anchors = b.anchors,
                 attributes = b.attributes, reason = b.reason
             FROM jsonb_to_recordset($1) AS b(id uuid, generation bigint, rule text,
                 anchors jsonb, attributes jsonb, reason text)
             WHERE a.root_id = b.id AND a.generation = b.generation AND a.pending",
            json!(batch)
        )
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(batch.len())
    }
}

/// The index is derived data. Losing a batch leaves it pending for the next
/// poll. Cancelling the worker never requires draining the backlog.
pub async fn run_worker(service: Service, stop: tokio_util::sync::CancellationToken) {
    use std::time::Duration;
    let actor = crate::search::indexer_actor();
    loop {
        let result = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            result = tokio::time::timeout(Duration::from_secs(4), service.index_activity(&actor)) => result,
        };
        match result {
            Ok(Ok(0)) => {}
            Ok(Ok(count)) => {
                tracing::debug!(count, "indexed alert activity");
                continue;
            }
            Ok(Err(error)) => tracing::error!(
                error = &error as &dyn std::error::Error,
                "activity indexing failed"
            ),
            Err(_) => tracing::error!(%actor, "activity indexing timed out"),
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
}
