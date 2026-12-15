//! The newly registered domains list (PLAN.md 7.4): ace3's `saq/nrd/`, in Postgres.
//!
//! ace3 keeps the list in a SQLite file on each node, `data/external/nrd/nrd_index.db`, which its
//! `nrd-refresh` cron job builds from the configured feeds and swaps in whole with `os.replace`, and
//! which `NRDAnalyzer` opens read-only.
//!
//! Here the list is stored by generation in migration 0121's `nrd.generations` and
//! `nrd.generation_domains`, with the live pointer and feed metadata in `nrd.state`. Each rebuild
//! streams normalized domains in bounded short transactions into its own unpublished generation,
//! validates the count, and atomically flips `nrd.state.active_generation_id` in one short
//! transaction. Readers resolve the pointer and membership in a single SQL statement, seeing only
//! complete generations and never a partial build. Retired and abandoned generations are reclaimed
//! outside publication in bounded, restartable batches (`reclaim`).
//!
//! **Cutover and rollback.** Migration 0121 leaves migration 0039's `nrd.domains` intact without
//! rewriting it. While `nrd.state.active_generation_id IS NULL` (before the first generational
//! publication, or when a test populates `nrd.domains` directly), readers fall back to
//! `nrd.domains`. On AWS, deploy compatible readers (`core`) before the new writer (`scheduler`).
//!
//! After migration 0121 is applied, `ace serve --mode core`, `ace serve --mode web`, and
//! `ace serve-ai` check the database schema version at startup, so a pre-0121 binary aborts with
//! `MigrateError::VersionMissing(121)` or a schema-version mismatch. Only `ace lambda scheduler`
//! skips migration checks and can revert directly to a pre-0121 image while `core`, `web`, and
//! `serve-ai` stay on a 0121-aware build. To roll back writes to `nrd.domains` without serving
//! stale legacy rows, deploy the previous `ace lambda scheduler`, truncate `nrd.domains` and clear
//! `nrd.state.config_hash` while the 0121-aware `core` continues reading the active generation,
//! run `nrd_refresh` on the previous `scheduler` to repopulate `nrd.domains`, and set
//! `nrd.state.active_generation_id = NULL` so 0121-aware readers fall back to `nrd.domains`. To
//! also downgrade `core`, `web`, or `serve-ai` to a pre-0121 binary, drain those services first,
//! drop `nrd.state.active_generation_id`, `nrd.generation_domains`, and `nrd.generations`, and
//! delete version `121` from `public._sqlx_migrations` before starting the older image.
//!
//! The names are normalized as ace3 normalizes them, by `ace_sdk::nrd`, which the module uses too:
//! a feed's line with `normalize_line`, and a value the module asks about with `normalize_lookup`
//! and `candidates`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::{Db, DbError, Isolation, Retryable, Tx};

pub use ace_sdk::nrd::{candidates, normalize_line, normalize_lookup, registrable_domain};

// ---- the list ----

/// ace3's meta table: what the last rebuild recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListState {
    /// The SHA-256 of the configured primary URLs, sorted (`_compute_config_hash`).
    pub config_hash: String,
    pub last_refreshed_at: DateTime<Utc>,
    pub row_count: i64,
    /// One per configured list, as ace3's `sources`.
    pub sources: Vec<Source>,
}

/// What one list's fetch recorded, ace3's per-source meta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// The list's primary URL.
    pub url: String,
    /// The URL it came from: the primary or a backup.
    pub fetched_from: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_length: Option<i64>,
    /// The distinct domains the list gave.
    pub row_count: i64,
}

/// Errors returned while staging or publishing an NRD generation.
#[derive(Debug, thiserror::Error)]
pub enum RebuildError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("NRD generation {generation_id} is no longer building (status: {status})")]
    NotBuilding { generation_id: i64, status: String },
    #[error(
        "another NRD rebuild already advanced the live list (expected generation {expected:?}, found {current:?})"
    )]
    StalePublisher {
        generation_id: i64,
        expected: Option<i64>,
        current: Option<i64>,
    },
    #[error("NRD generation {generation_id} count validation failed: {detail}")]
    CountMismatch { generation_id: i64, detail: String },
    #[error("NRD generation {generation_id} still has an uncommitted feed attempt")]
    OpenAttempt { generation_id: i64 },
}

impl Retryable for RebuildError {
    fn is_retryable(&self) -> bool {
        match self {
            RebuildError::Db(err) => err.is_retryable(),
            _ => false,
        }
    }
}

/// Per-generation reclamation counts logged and returned by [`reclaim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimedGeneration {
    pub generation_id: i64,
    pub status: String,
    pub rows_deleted: u64,
    pub batches: u64,
    pub completed: bool,
    pub duration_ms: u64,
}

/// Summary of one bounded [`reclaim`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimReport {
    /// Stale `building` generations transitioned to `abandoned` in this pass.
    pub stale_abandoned: Vec<i64>,
    /// Per-generation deletion totals for generations touched in this pass.
    pub generations: Vec<ReclaimedGeneration>,
    pub rows_deleted: u64,
    pub batches: u64,
    /// True when the pass hit its batch bound with more retired/abandoned rows remaining.
    pub more: bool,
}

/// The list's state, or None before the first rebuild (ace3's missing database).
pub async fn state(db: &Db) -> Result<Option<ListState>, DbError> {
    let row = sqlx::query!(
        "SELECT config_hash, last_refreshed_at, row_count, sources FROM nrd.state WHERE id"
    )
    .fetch_optional(db.pool())
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    // sources that don't read are none, as ace3 reads an unparseable `sources` as []
    let sources = serde_json::from_value(row.sources).unwrap_or_default();
    Ok(Some(ListState {
        config_hash: row.config_hash,
        last_refreshed_at: row.last_refreshed_at,
        row_count: row.row_count,
        sources,
    }))
}

/// The currently published generation id, or `None` while still reading legacy `nrd.domains`.
pub async fn active_generation(db: &Db) -> Result<Option<i64>, DbError> {
    let row = sqlx::query_scalar!("SELECT active_generation_id FROM nrd.state WHERE id")
        .fetch_optional(db.pool())
        .await?;
    Ok(row.flatten())
}

/// Whether any of `names` is in the live list.
pub async fn listed(db: &Db, names: &[String]) -> Result<bool, DbError> {
    listed_in(db.pool(), names).await
}

/// `listed`, on any connection, such as the transaction that makes an analysis cache key
/// (`crate::cache`). Resolves `nrd.state.active_generation_id` and membership in one SQL statement
/// so readers always observe a consistent generation snapshot, falling back to legacy
/// `nrd.domains` until the first generational publication.
pub async fn listed_in<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    names: &[String],
) -> Result<bool, DbError> {
    let found = sqlx::query_scalar!(
        r#"SELECT CASE
               WHEN active.generation_id IS NOT NULL THEN
                   EXISTS (
                       SELECT 1
                       FROM nrd.generation_domains
                       WHERE generation_id = active.generation_id
                         AND domain = ANY($1)
                   )
               ELSE
                   EXISTS (
                       SELECT 1
                       FROM nrd.domains
                       WHERE domain = ANY($1)
                   )
           END AS "listed!"
           FROM (
               SELECT (SELECT active_generation_id FROM nrd.state WHERE id) AS generation_id
           ) AS active"#,
        names,
    )
    .fetch_one(executor)
    .await?;
    Ok(found)
}

/// The `newly-registered` read's answer for an observable of `kind` and `value`, as
/// `ace_core::reads` gives it to the task, without its checks of who asks: false for a value that
/// normalizes to nothing.
pub async fn answer_for<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    value: &str,
) -> Result<bool, DbError> {
    let normalized = ace_sdk::nrd::normalize_lookup(value);
    if normalized.is_empty() {
        return Ok(false);
    }
    listed_in(executor, &ace_sdk::nrd::candidates(&normalized)).await
}

/// The live list's domains, sorted, for tests and checks. Resolves the active pointer and rows in
/// one SQL statement, falling back to legacy `nrd.domains` while `active_generation_id IS NULL`.
pub async fn domains(db: &Db) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH active AS (
               SELECT (SELECT active_generation_id FROM nrd.state WHERE id) AS generation_id
           )
           SELECT domain AS "domain!"
           FROM (
               SELECT d.domain
               FROM active
               JOIN nrd.generation_domains d
                 ON active.generation_id IS NOT NULL
                AND d.generation_id = active.generation_id
               UNION ALL
               SELECT d.domain
               FROM active
               JOIN nrd.domains d
                 ON active.generation_id IS NULL
           ) AS current_list
           ORDER BY domain COLLATE "C""#
    )
    .fetch_all(db.pool())
    .await?)
}

/// How many domains go in one insert batch, ace3's `INSERT_BATCH_SIZE`.
pub const INSERT_BATCH: usize = 10_000;

/// How many domain rows one bounded cleanup or initial failed-attempt discard transaction deletes.
pub const CLEANUP_BATCH: i64 = 25_000;

/// Heap pages scanned per `Tid Range Scan` transaction when discarding a large failed feed attempt
/// past the first [`CLEANUP_BATCH`] rows (~1 MB of heap, ~12k-15k rows per transaction).
const ABANDON_TID_BLOCK_SLICE: i64 = 128;

/// Maximum bounded delete batches per [`reclaim`] call so each run stays bounded and restartable
/// while still covering a full ~14M-row generation (800 * 25,000 = 20,000,000 rows).
pub const MAX_CLEANUP_BATCHES: usize = 800;

/// Wall-clock budget for one [`reclaim`] pass so pre-rebuild or post-run reclamation cannot
/// consume an entire `nrd_refresh` scheduler or Lambda timeout on a slow database.
pub const RECLAIM_TIME_BUDGET: Duration = Duration::from_secs(120);

/// Timeout on best-effort generation abandonment when `commit` fails with an error.
const ABANDON_BEST_EFFORT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a `building` generation may go without a batch heartbeat before [`reclaim`] marks it
/// `abandoned`. Exceeds `nrd_refresh`'s 25-minute scheduler timeout so live writers are protected.
pub const STALE_GENERATION_AGE: Duration = Duration::from_secs(30 * 60);

/// Maximum stale `building` generations marked `abandoned` per [`reclaim`] call.
const ABANDON_STALE_BATCH: i64 = 100;

/// A rebuild of the list into its own unpublished generation.
///
/// Each batch insert runs in a short transaction so network downloads never hold a database
/// transaction open and never delete the live list. Dropping without `commit` leaves the live list
/// untouched; call [`Rebuild::abort`] on known error paths so the generation is marked `abandoned`
/// immediately rather than waiting for [`STALE_GENERATION_AGE`].
pub struct Rebuild {
    db: Db,
    generation_id: i64,
    /// `(active_generation_id, last_refreshed_at)` observed at `begin`, or `None` if no
    /// `nrd.state` row existed. Checked under lock in `commit` to reject stale publishers.
    base_state: Option<(Option<i64>, DateTime<Utc>)>,
    next_attempt_id: i64,
    current_attempt_id: Option<i64>,
    inserted_rows: i64,
    attempt_inserted: i64,
}

impl Rebuild {
    /// Allocates a fresh `building` generation without touching the live list.
    pub async fn begin(db: &Db) -> Result<Rebuild, DbError> {
        let (generation_id, base_state) = db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let current = sqlx::query!(
                        "SELECT active_generation_id, last_refreshed_at FROM nrd.state WHERE id"
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let base = current.map(|r| (r.active_generation_id, r.last_refreshed_at));
                    let generation_id = sqlx::query_scalar!(
                        "INSERT INTO nrd.generations (status) VALUES ('building') RETURNING id"
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    Ok::<_, DbError>((generation_id, base))
                })
            })
            .await?;
        tracing::info!(
            generation_id,
            base_generation_id = ?base_state.and_then(|(g, _)| g),
            "started NRD generation rebuild"
        );
        Ok(Rebuild {
            db: db.clone(),
            generation_id,
            base_state,
            next_attempt_id: 1,
            current_attempt_id: None,
            inserted_rows: 0,
            attempt_inserted: 0,
        })
    }

    /// The unpublished generation id allocated for this rebuild.
    pub fn generation_id(&self) -> i64 {
        self.generation_id
    }

    /// Starts one attempt at one list's URL, which `abandon` discards and `keep` keeps.
    pub async fn attempt(&mut self) -> Result<(), RebuildError> {
        if self.current_attempt_id.is_some() {
            return Err(RebuildError::OpenAttempt {
                generation_id: self.generation_id,
            });
        }
        let generation_id = self.generation_id;
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move { touch_building_generation(tx, generation_id).await })
            })
            .await?;
        let attempt_id = self.next_attempt_id;
        self.next_attempt_id += 1;
        self.current_attempt_id = Some(attempt_id);
        self.attempt_inserted = 0;
        Ok(())
    }

    /// Adds normalized domains in bounded short transactions; duplicates within the generation are
    /// ignored while preserving the `attempt_id` of the first feed that inserted them.
    pub async fn add(&mut self, domains: &[String]) -> Result<(), RebuildError> {
        if domains.is_empty() {
            return Ok(());
        }
        let generation_id = self.generation_id;
        let attempt_id = self.current_attempt_id.unwrap_or(0);
        // Bounded batch insert: each chunk of INSERT_BATCH rows commits in its own short
        // transaction so large feeds never exceed statement_timeout or hold a transaction open.
        for batch in domains.chunks(INSERT_BATCH) {
            let added = self
                .db
                .transaction(Isolation::ReadCommitted, |tx| {
                    Box::pin(async move {
                        touch_building_generation(tx, generation_id).await?;
                        let res = sqlx::query!(
                            "INSERT INTO nrd.generation_domains (generation_id, domain, attempt_id)
                             SELECT $1, unnest($2::text[]), $3
                             ON CONFLICT (generation_id, domain) DO NOTHING",
                            generation_id,
                            batch,
                            attempt_id,
                        )
                        .execute(tx.conn())
                        .await
                        .map_err(DbError::from)?;
                        Ok::<_, RebuildError>(res.rows_affected() as i64)
                    })
                })
                .await?;
            if self.current_attempt_id.is_some() {
                self.attempt_inserted += added;
            } else {
                self.inserted_rows += added;
            }
        }
        Ok(())
    }

    /// Discards rows added by the open attempt in bounded short transactions without touching rows
    /// loaded by earlier feeds.
    pub async fn abandon(&mut self) -> Result<(), RebuildError> {
        let Some(attempt_id) = self.current_attempt_id.take() else {
            return Ok(());
        };
        let expected = self.attempt_inserted;
        self.attempt_inserted = 0;
        if expected == 0 {
            return Ok(());
        }
        let generation_id = self.generation_id;
        let started = Instant::now();
        let mut total_deleted: i64 = 0;
        let mut batches: u64 = 0;

        // First batch uses the BRIN index on (generation_id, attempt_id) so small failed attempts
        // finish in one statement.
        let first_deleted = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    touch_building_generation(tx, generation_id).await?;
                    let res = sqlx::query!(
                        "DELETE FROM nrd.generation_domains
                         WHERE ctid = ANY(ARRAY(
                             SELECT ctid
                             FROM nrd.generation_domains
                             WHERE generation_id = $1 AND attempt_id = $2
                             LIMIT $3
                         ))",
                        generation_id,
                        attempt_id,
                        CLEANUP_BATCH,
                    )
                    .execute(tx.conn())
                    .await
                    .map_err(DbError::from)?;
                    Ok::<_, RebuildError>(res.rows_affected() as i64)
                })
            })
            .await?;
        total_deleted += first_deleted;
        batches += 1;

        // When batch 1 hit CLEANUP_BATCH, read the remaining heap block span once and delete in
        // disjoint Tid Range Scan slices so dead tuples from earlier batches are never rescanned.
        if first_deleted >= CLEANUP_BATCH {
            let bounds = sqlx::query!(
                "SELECT
                     split_part(btrim(min(ctid)::text, '()'), ',', 1)::bigint AS min_block,
                     split_part(btrim(max(ctid)::text, '()'), ',', 1)::bigint AS max_block
                 FROM nrd.generation_domains
                 WHERE generation_id = $1 AND attempt_id = $2",
                generation_id,
                attempt_id,
            )
            .fetch_one(self.db.pool())
            .await
            .map_err(DbError::from)?;

            if let (Some(min_block), Some(max_block)) = (bounds.min_block, bounds.max_block) {
                let mut start_block = min_block;
                // Bounded Tid Range Scan slice delete: each transaction scans at most
                // ABANDON_TID_BLOCK_SLICE heap pages and visits every page in
                // [min_block, max_block] once so large failed attempts delete in O(N) total work.
                while start_block <= max_block {
                    let next_block = (start_block + ABANDON_TID_BLOCK_SLICE).min(max_block + 1);
                    let deleted = self
                        .db
                        .transaction(Isolation::ReadCommitted, |tx| {
                            Box::pin(async move {
                                touch_building_generation(tx, generation_id).await?;
                                let res = sqlx::query!(
                                    "DELETE FROM nrd.generation_domains
                                     WHERE generation_id = $1
                                       AND attempt_id = $2
                                       AND ctid >= format('(%s,1)', $3::bigint)::tid
                                       AND ctid < format('(%s,1)', $4::bigint)::tid",
                                    generation_id,
                                    attempt_id,
                                    start_block,
                                    next_block,
                                )
                                .execute(tx.conn())
                                .await
                                .map_err(DbError::from)?;
                                Ok::<_, RebuildError>(res.rows_affected() as i64)
                            })
                        })
                        .await?;
                    total_deleted += deleted;
                    batches += 1;
                    start_block = next_block;
                }
            }
        }

        tracing::info!(
            generation_id,
            attempt_id,
            rows_deleted = total_deleted,
            batches,
            duration_ms = started.elapsed().as_millis() as u64,
            "discarded failed NRD feed stream attempt"
        );
        Ok(())
    }

    /// Keeps what the open attempt added.
    pub async fn keep(&mut self) -> Result<(), RebuildError> {
        if self.current_attempt_id.take().is_some() {
            self.inserted_rows += self.attempt_inserted;
            self.attempt_inserted = 0;
        }
        Ok(())
    }

    /// Marks this unpublished generation `abandoned` so [`reclaim`] can delete its staged rows
    /// immediately. Leaves the live list untouched.
    pub async fn abort(self) -> Result<(), DbError> {
        mark_abandoned(&self.db, self.generation_id).await?;
        tracing::info!(
            generation_id = self.generation_id,
            "abandoned NRD generation"
        );
        Ok(())
    }

    /// Validates the generation's domain count and atomically publishes the generation pointer,
    /// timestamps, configuration hash, and source metadata in one short transaction.
    ///
    /// Rejects publication if another rebuild has already advanced `nrd.state` since `begin`, or
    /// if this generation is no longer `building`.
    pub async fn commit(
        self,
        config_hash: &str,
        sources: Vec<Source>,
    ) -> Result<ListState, RebuildError> {
        let generation_id = self.generation_id;
        if self.current_attempt_id.is_some() {
            abandon_best_effort(&self.db, generation_id).await;
            return Err(RebuildError::OpenAttempt { generation_id });
        }

        // Validate source metadata bounds before touching the live pointer.
        let (max_source, sum_sources) = match validate_source_counts(&sources) {
            Ok(bounds) => bounds,
            Err(detail) => {
                abandon_best_effort(&self.db, generation_id).await;
                return Err(RebuildError::CountMismatch {
                    generation_id,
                    detail,
                });
            }
        };

        // Count staged rows outside the nrd.state lock so the publication transaction stays
        // sub-millisecond. Because `self` is consumed and only `building` generations accept
        // writes, confirming `status = 'building'` under lock in the publish transaction proves
        // no rows were added or removed between this count and publication.
        let row_count = match sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!"
               FROM nrd.generation_domains
               WHERE generation_id = $1"#,
            generation_id,
        )
        .fetch_one(self.db.pool())
        .await
        {
            Ok(count) => count,
            Err(err) => {
                abandon_best_effort(&self.db, generation_id).await;
                return Err(DbError::from(err).into());
            }
        };

        if let Err(detail) = validate_generation_count(
            row_count,
            self.inserted_rows,
            !sources.is_empty(),
            max_source,
            sum_sources,
        ) {
            abandon_best_effort(&self.db, generation_id).await;
            return Err(RebuildError::CountMismatch {
                generation_id,
                detail,
            });
        }

        let sources_json: Value = match serde_json::to_value(&sources) {
            Ok(value) => value,
            Err(e) => {
                abandon_best_effort(&self.db, generation_id).await;
                return Err(DbError::Decode(e.to_string()).into());
            }
        };
        let base_state = self.base_state;
        let config_hash_owned = config_hash.to_owned();

        let publish_started = Instant::now();
        let outcome = match self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                let config_hash = config_hash_owned.clone();
                let sources_json = sources_json.clone();
                Box::pin(async move {
                    // Lock nrd.state first (canonical lock order: nrd.state -> nrd.generations by id).
                    let current = sqlx::query!(
                        "SELECT active_generation_id, last_refreshed_at
                         FROM nrd.state
                         WHERE id
                         FOR UPDATE"
                    )
                    .fetch_optional(tx.conn())
                    .await
                    .map_err(DbError::from)?;

                    // Lock our generation and any currently published generation(s) in ascending
                    // id order so concurrent transactions never invert lock order.
                    let locked = sqlx::query!(
                        "SELECT id, status
                         FROM nrd.generations
                         WHERE id = $1 OR status = 'published'
                         ORDER BY id
                         FOR UPDATE",
                        generation_id,
                    )
                    .fetch_all(tx.conn())
                    .await
                    .map_err(DbError::from)?;

                    let our_status = locked
                        .iter()
                        .find(|r| r.id == generation_id)
                        .map(|r| r.status.as_str());
                    match our_status {
                        Some("building") => {}
                        Some(other) => {
                            return Err(RebuildError::NotBuilding {
                                generation_id,
                                status: other.to_owned(),
                            });
                        }
                        None => {
                            return Err(RebuildError::NotBuilding {
                                generation_id,
                                status: "missing".to_owned(),
                            });
                        }
                    }

                    // Compare-and-swap against the nrd.state observed at begin().
                    let current_pair =
                        current.map(|r| (r.active_generation_id, r.last_refreshed_at));
                    let expected_gen = base_state.and_then(|(g, _)| g);
                    let stale_current = match (base_state, current_pair) {
                        (None, Some((cur_gen, _))) => Some(cur_gen),
                        (Some(_), None) => Some(None),
                        (Some((exp_gen, exp_at)), Some((cur_gen, cur_at)))
                            if cur_gen != exp_gen || (exp_gen.is_none() && cur_at != exp_at) =>
                        {
                            Some(cur_gen)
                        }
                        _ => None,
                    };
                    if let Some(current_gen) = stale_current {
                        mark_abandoned_in(tx, generation_id).await?;
                        return Ok(PublishOutcome::Stale {
                            expected: expected_gen,
                            current: current_gen,
                        });
                    }

                    // Atomically insert or update nrd.state with the new generation pointer.
                    let refreshed = if base_state.is_none() {
                        let inserted = sqlx::query_scalar!(
                            "INSERT INTO nrd.state
                                 (id, config_hash, last_refreshed_at, row_count, sources, active_generation_id)
                             VALUES (true, $1, now(), $2, $3, $4)
                             ON CONFLICT (id) DO NOTHING
                             RETURNING last_refreshed_at",
                            config_hash,
                            row_count,
                            sources_json,
                            generation_id,
                        )
                        .fetch_optional(tx.conn())
                        .await
                        .map_err(DbError::from)?;
                        match inserted {
                            Some(ts) => ts,
                            None => {
                                // A concurrent first-time publisher inserted nrd.state first.
                                let winner = sqlx::query_scalar!(
                                    "SELECT active_generation_id FROM nrd.state WHERE id"
                                )
                                .fetch_optional(tx.conn())
                                .await
                                .map_err(DbError::from)?
                                .flatten();
                                mark_abandoned_in(tx, generation_id).await?;
                                return Ok(PublishOutcome::Stale {
                                    expected: None,
                                    current: winner,
                                });
                            }
                        }
                    } else {
                        sqlx::query_scalar!(
                            "UPDATE nrd.state
                             SET config_hash = $1,
                                 last_refreshed_at = now(),
                                 row_count = $2,
                                 sources = $3,
                                 active_generation_id = $4
                             WHERE id
                             RETURNING last_refreshed_at",
                            config_hash,
                            row_count,
                            sources_json,
                            generation_id,
                        )
                        .fetch_one(tx.conn())
                        .await
                        .map_err(DbError::from)?
                    };

                    // Retire every previously published generation and mark ours published.
                    sqlx::query!(
                        "UPDATE nrd.generations
                         SET status = 'retired', retired_at = now(), updated_at = now()
                         WHERE status = 'published' AND id <> $1",
                        generation_id,
                    )
                    .execute(tx.conn())
                    .await
                    .map_err(DbError::from)?;

                    sqlx::query!(
                        "UPDATE nrd.generations
                         SET status = 'published', published_at = now(), updated_at = now()
                         WHERE id = $1",
                        generation_id,
                    )
                    .execute(tx.conn())
                    .await
                    .map_err(DbError::from)?;

                    Ok::<_, RebuildError>(PublishOutcome::Published(refreshed))
                })
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                // `mark_abandoned` filters `AND status = 'building'`, so it is a safe no-op if a
                // network drop occurred after the server already committed the publication.
                if !matches!(err, RebuildError::NotBuilding { .. }) {
                    abandon_best_effort(&self.db, generation_id).await;
                }
                return Err(err);
            }
        };

        match outcome {
            PublishOutcome::Published(refreshed) => {
                tracing::info!(
                    generation_id,
                    row_count,
                    sources = sources.len(),
                    publish_ms = publish_started.elapsed().as_millis() as u64,
                    "published NRD generation"
                );
                Ok(ListState {
                    config_hash: config_hash_owned,
                    last_refreshed_at: refreshed,
                    row_count,
                    sources,
                })
            }
            PublishOutcome::Stale { expected, current } => {
                tracing::warn!(
                    generation_id,
                    ?expected,
                    ?current,
                    "rejected stale NRD generation publisher and marked generation abandoned"
                );
                Err(RebuildError::StalePublisher {
                    generation_id,
                    expected,
                    current,
                })
            }
        }
    }
}

enum PublishOutcome {
    Published(DateTime<Utc>),
    Stale {
        expected: Option<i64>,
        current: Option<i64>,
    },
}

fn validate_source_counts(sources: &[Source]) -> Result<(i64, i64), String> {
    let mut max_source: i64 = 0;
    let mut sum: i64 = 0;
    for source in sources {
        if source.row_count < 0 {
            return Err(format!(
                "source {} reported negative row_count {}",
                source.url, source.row_count
            ));
        }
        max_source = max_source.max(source.row_count);
        sum = sum
            .checked_add(source.row_count)
            .ok_or_else(|| "source row_count sum overflowed i64".to_owned())?;
    }
    Ok((max_source, sum))
}

fn validate_generation_count(
    row_count: i64,
    inserted_rows: i64,
    has_sources: bool,
    max_source: i64,
    sum_sources: i64,
) -> Result<(), String> {
    if row_count != inserted_rows {
        return Err(format!(
            "staged table holds {row_count} rows but kept feed inserts added {inserted_rows}"
        ));
    }
    if has_sources {
        if row_count < max_source {
            return Err(format!(
                "generation holds {row_count} rows, fewer than largest source ({max_source})"
            ));
        }
        if row_count > sum_sources {
            return Err(format!(
                "generation holds {row_count} rows, more than sum of sources ({sum_sources})"
            ));
        }
    }
    Ok(())
}

async fn touch_building_generation(
    tx: &mut Tx<'_>,
    generation_id: i64,
) -> Result<(), RebuildError> {
    let status = sqlx::query_scalar!(
        "SELECT status FROM nrd.generations WHERE id = $1 FOR UPDATE",
        generation_id,
    )
    .fetch_optional(tx.conn())
    .await
    .map_err(DbError::from)?;
    match status.as_deref() {
        Some("building") => {
            sqlx::query!(
                "UPDATE nrd.generations SET updated_at = now() WHERE id = $1",
                generation_id,
            )
            .execute(tx.conn())
            .await
            .map_err(DbError::from)?;
            Ok(())
        }
        Some(other) => Err(RebuildError::NotBuilding {
            generation_id,
            status: other.to_owned(),
        }),
        None => Err(RebuildError::NotBuilding {
            generation_id,
            status: "missing".to_owned(),
        }),
    }
}

async fn mark_abandoned_in(tx: &mut Tx<'_>, generation_id: i64) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE nrd.generations
         SET status = 'abandoned', abandoned_at = now(), updated_at = now()
         WHERE id = $1 AND status = 'building'",
        generation_id,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn mark_abandoned(db: &Db, generation_id: i64) -> Result<(), DbError> {
    db.transaction(Isolation::ReadCommitted, |tx| {
        Box::pin(async move { mark_abandoned_in(tx, generation_id).await })
    })
    .await
}

async fn abandon_best_effort(db: &Db, generation_id: i64) {
    match tokio::time::timeout(
        ABANDON_BEST_EFFORT_TIMEOUT,
        mark_abandoned(db, generation_id),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                generation_id,
                error = %format!("{err:#}"),
                "failed to mark rejected NRD generation abandoned"
            );
        }
        Err(_) => {
            tracing::warn!(
                generation_id,
                timeout_secs = ABANDON_BEST_EFFORT_TIMEOUT.as_secs(),
                "timed out marking rejected NRD generation abandoned"
            );
        }
    }
}

// ---- bounded, restartable reclamation ----

/// Reclaims retired and abandoned generations in bounded short transactions using the default
/// batch size, batch cap, wall-clock budget, and stale-writer threshold.
pub async fn reclaim(db: &Db) -> Result<ReclaimReport, DbError> {
    reclaim_with_budget(
        db,
        CLEANUP_BATCH,
        MAX_CLEANUP_BATCHES,
        STALE_GENERATION_AGE,
        Some(RECLAIM_TIME_BUDGET),
    )
    .await
}

/// Reclaims retired and abandoned generations in bounded short transactions, first marking any
/// `building` generation older than `stale_after` without a heartbeat as `abandoned`.
///
/// Every batch rechecks that the generation is `retired` or `abandoned`, is not yet cleaned, and
/// is not `nrd.state.active_generation_id`, taking `FOR UPDATE SKIP LOCKED` on the generation row
/// so active generations and live writers are never touched.
pub async fn reclaim_with(
    db: &Db,
    batch_size: i64,
    max_batches: usize,
    stale_after: Duration,
) -> Result<ReclaimReport, DbError> {
    reclaim_with_budget(db, batch_size, max_batches, stale_after, None).await
}

/// Like [`reclaim_with`], additionally capping total wall time spent in the delete loop to
/// `max_duration` when `Some`.
pub async fn reclaim_with_budget(
    db: &Db,
    batch_size: i64,
    max_batches: usize,
    stale_after: Duration,
    max_duration: Option<Duration>,
) -> Result<ReclaimReport, DbError> {
    let pass_started = Instant::now();
    let batch_size = batch_size.max(1);
    let mut report = ReclaimReport::default();

    let stale_abandoned = abandon_stale_generations(db, stale_after).await?;
    for &generation_id in &stale_abandoned {
        tracing::warn!(
            generation_id,
            stale_after_secs = stale_after.as_secs(),
            "marked stale NRD building generation abandoned"
        );
    }
    report.stale_abandoned = stale_abandoned;

    if max_batches == 0 {
        report.more = has_pending_cleanup(db).await?;
        return Ok(report);
    }

    struct GenAccum {
        status: String,
        rows_deleted: u64,
        batches: u64,
        completed: bool,
        started: Instant,
    }
    let mut per_gen: BTreeMap<i64, GenAccum> = BTreeMap::new();
    let mut budget_hit = false;

    for _ in 0..max_batches {
        if let Some(limit) = max_duration
            && pass_started.elapsed() >= limit
        {
            budget_hit = true;
            break;
        }
        let batch_started = Instant::now();
        let step = match reclaim_one_batch(db, batch_size).await {
            Ok(Some(step)) => step,
            Ok(None) => break,
            Err((generation_id, err)) => {
                tracing::error!(
                    generation_id,
                    rows_deleted = report.rows_deleted,
                    batches = report.batches,
                    duration_ms = batch_started.elapsed().as_millis() as u64,
                    error = %format!("{err:#}"),
                    "reclaiming NRD generation batch failed"
                );
                return Err(err);
            }
        };
        report.rows_deleted += step.rows_deleted;
        report.batches += 1;
        let entry = per_gen
            .entry(step.generation_id)
            .or_insert_with(|| GenAccum {
                status: step.status,
                rows_deleted: 0,
                batches: 0,
                completed: false,
                started: batch_started,
            });
        entry.rows_deleted += step.rows_deleted;
        entry.batches += 1;
        if step.completed {
            entry.completed = true;
        }
    }

    if budget_hit || report.batches as usize >= max_batches {
        report.more = has_pending_cleanup(db).await?;
    }

    for (generation_id, acc) in per_gen {
        let duration_ms = acc.started.elapsed().as_millis() as u64;
        tracing::info!(
            generation_id,
            status = %acc.status,
            rows_deleted = acc.rows_deleted,
            batches = acc.batches,
            completed = acc.completed,
            duration_ms,
            "reclaimed NRD generation"
        );
        report.generations.push(ReclaimedGeneration {
            generation_id,
            status: acc.status,
            rows_deleted: acc.rows_deleted,
            batches: acc.batches,
            completed: acc.completed,
            duration_ms,
        });
    }

    Ok(report)
}

async fn abandon_stale_generations(db: &Db, stale_after: Duration) -> Result<Vec<i64>, DbError> {
    let stale_secs = stale_after.as_secs_f64();
    db.transaction(Isolation::ReadCommitted, |tx| {
        Box::pin(async move {
            let ids = sqlx::query_scalar!(
                "UPDATE nrd.generations g
                 SET status = 'abandoned', abandoned_at = now(), updated_at = now()
                 WHERE g.id IN (
                     SELECT id
                     FROM nrd.generations
                     WHERE status = 'building'
                       AND cleaned_at IS NULL
                       AND updated_at < now() - make_interval(secs => $1)
                       AND id IS DISTINCT FROM (SELECT active_generation_id FROM nrd.state WHERE id)
                     ORDER BY id
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
                 )
                 RETURNING g.id",
                stale_secs,
                ABANDON_STALE_BATCH,
            )
            .fetch_all(tx.conn())
            .await?;
            Ok(ids)
        })
    })
    .await
}

struct BatchStep {
    generation_id: i64,
    status: String,
    rows_deleted: u64,
    completed: bool,
}

async fn reclaim_one_batch(
    db: &Db,
    batch_size: i64,
) -> Result<Option<BatchStep>, (Option<i64>, DbError)> {
    let mut tx = db.begin().await.map_err(|e| (None, e))?;
    let target = sqlx::query!(
        "SELECT g.id, g.status, g.cleanup_cursor
         FROM nrd.generations g
         WHERE g.status IN ('retired', 'abandoned')
           AND g.cleaned_at IS NULL
           AND g.id IS DISTINCT FROM (SELECT active_generation_id FROM nrd.state WHERE id)
         ORDER BY g.id
         LIMIT 1
         FOR UPDATE OF g SKIP LOCKED"
    )
    .fetch_optional(tx.conn())
    .await
    .map_err(|e| (None, DbError::from(e)))?;

    let Some(target) = target else {
        tx.commit().await.map_err(|e| (None, e))?;
        return Ok(None);
    };

    let generation_id = target.id;
    let (rows_deleted, last_domain) = match target.cleanup_cursor.as_deref() {
        Some(after) => {
            let row = sqlx::query!(
                r#"WITH deleted AS (
                       DELETE FROM nrd.generation_domains
                       WHERE ctid = ANY(ARRAY(
                           SELECT ctid
                           FROM nrd.generation_domains
                           WHERE generation_id = $1 AND domain > $2
                           ORDER BY domain
                           LIMIT $3
                       ))
                       RETURNING domain
                   )
                   SELECT count(*) AS "deleted!", max(domain) AS last_domain
                   FROM deleted"#,
                generation_id,
                after,
                batch_size,
            )
            .fetch_one(tx.conn())
            .await
            .map_err(|e| (Some(generation_id), DbError::from(e)))?;
            (row.deleted as u64, row.last_domain)
        }
        None => {
            let row = sqlx::query!(
                r#"WITH deleted AS (
                       DELETE FROM nrd.generation_domains
                       WHERE ctid = ANY(ARRAY(
                           SELECT ctid
                           FROM nrd.generation_domains
                           WHERE generation_id = $1
                           ORDER BY domain
                           LIMIT $2
                       ))
                       RETURNING domain
                   )
                   SELECT count(*) AS "deleted!", max(domain) AS last_domain
                   FROM deleted"#,
                generation_id,
                batch_size,
            )
            .fetch_one(tx.conn())
            .await
            .map_err(|e| (Some(generation_id), DbError::from(e)))?;
            (row.deleted as u64, row.last_domain)
        }
    };

    // `cleanup_cursor` advances monotonically from NULL via `max(domain)` under `FOR UPDATE OF g`,
    // and `touch_building_generation` forbids inserts once retired or abandoned, so a short batch
    // proves zero live rows remain without rescanning unvacuumed dead B-tree entries.
    let completed = if rows_deleted < batch_size as u64 {
        sqlx::query!(
            "UPDATE nrd.generations
             SET cleaned_at = now(), cleanup_cursor = NULL, updated_at = now()
             WHERE id = $1",
            generation_id,
        )
        .execute(tx.conn())
        .await
        .map_err(|e| (Some(generation_id), DbError::from(e)))?;
        true
    } else {
        sqlx::query!(
            "UPDATE nrd.generations
             SET cleanup_cursor = $2, updated_at = now()
             WHERE id = $1",
            generation_id,
            last_domain,
        )
        .execute(tx.conn())
        .await
        .map_err(|e| (Some(generation_id), DbError::from(e)))?;
        false
    };

    tx.commit().await.map_err(|e| (Some(generation_id), e))?;
    Ok(Some(BatchStep {
        generation_id,
        status: target.status,
        rows_deleted,
        completed,
    }))
}

async fn has_pending_cleanup(db: &Db) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1
               FROM nrd.generations g
               WHERE g.status IN ('retired', 'abandoned')
                 AND g.cleaned_at IS NULL
                 AND g.id IS DISTINCT FROM (SELECT active_generation_id FROM nrd.state WHERE id)
           ) AS "exists!""#
    )
    .fetch_one(db.pool())
    .await?)
}
