//! `/api/cache/v1`: analysis cache inspection and safe invalidation (issue #79).
//!
//! `GET /api/cache/v1/summary` and `GET /api/cache/v1/entries` require `cache:read`.
//! `POST /api/cache/v1/invalidate` requires `cache:write` and audits every non-empty batch.

use std::collections::BTreeMap;

use ace_service::{
    CACHE_WRITE, CacheEntriesPage, CacheEntriesQuery, CacheEntry, CacheInvalidation,
    CacheInvalidationResult, CacheModuleStats, CacheSummary, DEFAULT_CACHE_ENTRIES_PAGE,
    MAX_CACHE_ENTRIES_PAGE,
};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::Web;
use crate::auth::Authenticated;
use crate::error::{ApiError, ErrorBody};

/// Per-module cache counts, cumulative activity, and pool probe versions.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CacheModuleStatsBody {
    module: String,
    /// Rows with `expires_at > now()`.
    active_entries: i64,
    /// Approximate on-disk storage size of active envelopes, in bytes.
    active_bytes: i64,
    /// Cumulative cache hits recorded in `cache.activity`.
    hits: i64,
    /// Cumulative cache misses recorded in `cache.activity`.
    misses: i64,
    /// Cumulative cache writes recorded in `cache.activity`.
    writes: i64,
    /// Cumulative compressed bytes written recorded in `cache.activity`.
    write_bytes: i64,
    /// Last probe versions reported by a pool for this module.
    probes: BTreeMap<String, String>,
    /// When `probes` were last updated, or null if none have been reported.
    probes_reported_at: Option<DateTime<Utc>>,
}

impl From<CacheModuleStats> for CacheModuleStatsBody {
    fn from(stats: CacheModuleStats) -> Self {
        CacheModuleStatsBody {
            module: stats.module,
            active_entries: stats.active_entries,
            active_bytes: stats.active_bytes,
            hits: stats.hits,
            misses: stats.misses,
            writes: stats.writes,
            write_bytes: stats.write_bytes,
            probes: stats.probes,
            probes_reported_at: stats.probes_reported_at,
        }
    }
}

/// Overall and per-module analysis cache summary.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CacheSummaryBody {
    total_active_entries: i64,
    total_active_bytes: i64,
    total_hits: i64,
    total_misses: i64,
    modules: Vec<CacheModuleStatsBody>,
}

impl From<CacheSummary> for CacheSummaryBody {
    fn from(summary: CacheSummary) -> Self {
        CacheSummaryBody {
            total_active_entries: summary.total_active_entries,
            total_active_bytes: summary.total_active_bytes,
            total_hits: summary.total_hits,
            total_misses: summary.total_misses,
            modules: summary.modules.into_iter().map(Into::into).collect(),
        }
    }
}

/// Active analysis cache summary: per-module counts, hit/miss totals, and current probe versions.
#[utoipa::path(
    get,
    path = "/api/cache/v1/summary",
    tag = "cache",
    responses(
        (status = 200, description = "Per-module and aggregate cache statistics and probe versions", body = CacheSummaryBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold cache:read", body = ErrorBody),
    )
)]
pub(crate) async fn summary(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
) -> Result<Json<CacheSummaryBody>, ApiError> {
    let summary = web.service.cache_summary(&actor).await?;
    Ok(Json(CacheSummaryBody::from(summary)))
}

/// One active analysis cache entry.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CacheEntryBody {
    id: i64,
    /// Hex-encoded 32-byte cache key.
    key: String,
    module: String,
    observable_type: String,
    observable_value: String,
    /// Approximate on-disk storage size of the cached envelope, in bytes.
    payload_bytes: i64,
    /// Number of files held by this cached result.
    file_count: i32,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl From<CacheEntry> for CacheEntryBody {
    fn from(entry: CacheEntry) -> Self {
        CacheEntryBody {
            id: entry.id,
            key: entry.key,
            module: entry.module,
            observable_type: entry.observable_type,
            observable_value: entry.observable_value,
            payload_bytes: entry.payload_bytes,
            file_count: entry.file_count,
            created_at: entry.created_at,
            expires_at: entry.expires_at,
        }
    }
}

/// One keyset-paged slice of active cache entries.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CacheEntriesPageBody {
    entries: Vec<CacheEntryBody>,
    /// Opaque keyset cursor to pass as `after` for the next page, or null when no more rows match.
    next_cursor: Option<String>,
}

impl From<CacheEntriesPage> for CacheEntriesPageBody {
    fn from(page: CacheEntriesPage) -> Self {
        CacheEntriesPageBody {
            entries: page.entries.into_iter().map(Into::into).collect(),
            next_cursor: page.next_cursor,
        }
    }
}

fn default_limit() -> i64 {
    DEFAULT_CACHE_ENTRIES_PAGE
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct EntriesQuery {
    /// Exact module or component key filter.
    module: Option<String>,
    /// Exact observable type filter (for example `fqdn`, `url`, `file`).
    observable_type: Option<String>,
    /// Case-insensitive substring matched against `observable_value`.
    observable_value: Option<String>,
    /// Keyset cursor returned as `next_cursor` by the previous page.
    after: Option<String>,
    /// Page size: 1 to 200.
    #[serde(default = "default_limit")]
    #[param(default = 50, minimum = 1, maximum = 200)]
    limit: i64,
}

/// Keyset-paged active entries in the analysis cache, newest first.
#[utoipa::path(
    get,
    path = "/api/cache/v1/entries",
    tag = "cache",
    params(EntriesQuery),
    responses(
        (status = 200, description = "One page of active cached entries", body = CacheEntriesPageBody),
        (status = 400, description = "Limit outside 1 to 200, malformed cursor, or invalid filter", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold cache:read", body = ErrorBody),
    )
)]
pub(crate) async fn entries(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    query: Result<Query<EntriesQuery>, QueryRejection>,
) -> Result<Json<CacheEntriesPageBody>, ApiError> {
    let Query(query) = query?;
    if !(1..=MAX_CACHE_ENTRIES_PAGE).contains(&query.limit) {
        return Err(ApiError::bad_request(format!(
            "limit is 1 to {MAX_CACHE_ENTRIES_PAGE}, not {}",
            query.limit
        )));
    }
    let page = web
        .service
        .cache_entries(
            &actor,
            &CacheEntriesQuery {
                module: query.module,
                observable_type: query.observable_type,
                observable_value: query.observable_value,
                after: query.after,
                limit: query.limit,
            },
        )
        .await?;
    Ok(Json(CacheEntriesPageBody::from(page)))
}

/// Which active analysis cache entries to expire.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InvalidateCacheRequest {
    /// Expire one cached row by its numeric id.
    Entry { id: i64 },
    /// Expire all active rows for one `(module, observable_type, observable_value)` tuple.
    ModuleObservable {
        module: String,
        observable_type: String,
        observable_value: String,
    },
    /// Expire all active rows for one `(observable_type, observable_value)` across all modules.
    Observable {
        observable_type: String,
        observable_value: String,
    },
    /// Expire all active rows for one module/component (batched).
    Module { module: String },
}

impl From<InvalidateCacheRequest> for CacheInvalidation {
    fn from(req: InvalidateCacheRequest) -> Self {
        match req {
            InvalidateCacheRequest::Entry { id } => CacheInvalidation::Entry { id },
            InvalidateCacheRequest::ModuleObservable {
                module,
                observable_type,
                observable_value,
            } => CacheInvalidation::ModuleObservable {
                module,
                observable_type,
                observable_value,
            },
            InvalidateCacheRequest::Observable {
                observable_type,
                observable_value,
            } => CacheInvalidation::Observable {
                observable_type,
                observable_value,
            },
            InvalidateCacheRequest::Module { module } => CacheInvalidation::Module { module },
        }
    }
}

/// Result of invalidating active entries in the analysis cache.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InvalidateCacheResponse {
    /// Number of active cache entries expired by this request.
    invalidated: u64,
    /// True when the per-request batch cap was reached and more matching active rows may remain.
    has_more: bool,
}

impl From<CacheInvalidationResult> for InvalidateCacheResponse {
    fn from(result: CacheInvalidationResult) -> Self {
        InvalidateCacheResponse {
            invalidated: result.invalidated,
            has_more: result.has_more,
        }
    }
}

/// Expire active entries in the analysis cache by entry id, module+observable, observable, or
/// module.
#[utoipa::path(
    post,
    path = "/api/cache/v1/invalidate",
    tag = "cache",
    request_body = InvalidateCacheRequest,
    responses(
        (status = 200, description = "Matching active entries expired", body = InvalidateCacheResponse),
        (status = 400, description = "Malformed body or invalid scope parameters", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold cache:write", body = ErrorBody),
    )
)]
pub(crate) async fn invalidate(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    body: Result<Json<InvalidateCacheRequest>, JsonRejection>,
) -> Result<Json<InvalidateCacheResponse>, ApiError> {
    web.service
        .require(&actor, &CACHE_WRITE, "api:invalidate_cache")
        .await?;
    let Json(body) = body?;
    let scope = CacheInvalidation::from(body);
    let result = web.service.invalidate_cache(&actor, &scope).await?;
    Ok(Json(InvalidateCacheResponse::from(result)))
}
