//! Analysis cache inspection and safe batched invalidation (issue #79, docs/decisions/0004).
//!
//! Reads require `cache:read` and run in a read-only snapshot transaction (`Gate::read`).
//! Invalidations require `cache:write`, expire matching active rows (`expires_at = now()`) in
//! bounded batches via `Gate::write`, and record an audit row per batch that expires at least one
//! entry. A no-op invalidation writes no audit row.

use std::collections::BTreeMap;

use ace_core::cache::{
    self, EntryCursor, EntryFilter, INVALIDATE_BATCH_SIZE, InvalidationScope, MAX_ENTRIES_PAGE,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::gate::{Audited, Change, Recorded, TITLE_LIMIT, Target};
use crate::permission::{CACHE_READ, CACHE_WRITE};
use crate::{Actor, Service, ServiceError};

/// Default page size for [`Service::cache_entries`].
pub const DEFAULT_CACHE_ENTRIES_PAGE: i64 = 50;
/// Maximum page size for [`Service::cache_entries`].
pub const MAX_CACHE_ENTRIES_PAGE: i64 = MAX_ENTRIES_PAGE;
/// Maximum byte length of an observable value filter or invalidation value.
pub const MAX_CACHE_VALUE_BYTES: usize = 8192;
/// Maximum batches executed by one [`Service::invalidate_cache`] call (`100 * 1000 = 100,000`
/// rows), bounding wall-clock work per request.
pub const MAX_INVALIDATE_BATCHES: usize = 100;

/// Whether `name` is a syntactically valid cache module/component key: 1 to 128 ASCII letters,
/// digits, `_`, `-`, `.`, or `:`.
pub fn valid_cache_module(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Whether `name` is a syntactically valid observable type name: 1 to 128 ASCII letters, digits,
/// `_`, `-`, or `.`.
pub fn valid_cache_observable_type(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Per-module statistics, cumulative activity, and last reported pool probe versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheModuleStats {
    pub module: String,
    pub active_entries: i64,
    pub active_bytes: i64,
    pub hits: i64,
    pub misses: i64,
    pub writes: i64,
    pub write_bytes: i64,
    pub probes: BTreeMap<String, String>,
    pub probes_reported_at: Option<DateTime<Utc>>,
}

/// Overall analysis cache summary across all modules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheSummary {
    pub modules: Vec<CacheModuleStats>,
    pub total_active_entries: i64,
    pub total_active_bytes: i64,
    pub total_hits: i64,
    pub total_misses: i64,
}

/// One active cached result row (metadata only, without its envelope JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub id: i64,
    pub key: String,
    pub module: String,
    pub observable_type: String,
    pub observable_value: String,
    pub payload_bytes: i64,
    pub file_count: i32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Query filters and pagination parameters for [`Service::cache_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntriesQuery {
    pub module: Option<String>,
    pub observable_type: Option<String>,
    pub observable_value: Option<String>,
    pub after: Option<String>,
    pub limit: i64,
}

impl Default for CacheEntriesQuery {
    fn default() -> Self {
        CacheEntriesQuery {
            module: None,
            observable_type: None,
            observable_value: None,
            after: None,
            limit: DEFAULT_CACHE_ENTRIES_PAGE,
        }
    }
}

/// One keyset-paged slice of active analysis cache entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheEntriesPage {
    pub entries: Vec<CacheEntry>,
    pub next_cursor: Option<String>,
}

/// Scope for [`Service::invalidate_cache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheInvalidation {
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

impl CacheInvalidation {
    fn scope_name(&self) -> &'static str {
        match self {
            CacheInvalidation::Entry { .. } => "entry",
            CacheInvalidation::ModuleObservable { .. } => "module_observable",
            CacheInvalidation::Observable { .. } => "observable",
            CacheInvalidation::Module { .. } => "module",
        }
    }

    fn target_id(&self) -> String {
        match self {
            CacheInvalidation::Entry { id } => format!("entry/{id}"),
            CacheInvalidation::ModuleObservable {
                module,
                observable_type,
                ..
            } => format!("module/{module}/{observable_type}"),
            CacheInvalidation::Observable {
                observable_type, ..
            } => format!("observable/{observable_type}"),
            CacheInvalidation::Module { module } => format!("module/{module}"),
        }
    }

    fn validate_and_core(&self) -> Result<InvalidationScope, ServiceError> {
        match self {
            CacheInvalidation::Entry { id } => {
                if *id <= 0 {
                    return Err(ServiceError::InvalidRequest(
                        "a cache entry id must be positive".to_owned(),
                    ));
                }
                Ok(InvalidationScope::Entry { id: *id })
            }
            CacheInvalidation::ModuleObservable {
                module,
                observable_type,
                observable_value,
            } => {
                if !valid_cache_module(module) {
                    return Err(ServiceError::InvalidRequest(
                        "a module name is 1 to 128 ASCII letters, digits, _, -, . or :".to_owned(),
                    ));
                }
                if !valid_cache_observable_type(observable_type) {
                    return Err(ServiceError::InvalidRequest(
                        "an observable type is 1 to 128 ASCII letters, digits, _, - or ."
                            .to_owned(),
                    ));
                }
                if observable_value.is_empty() || observable_value.len() > MAX_CACHE_VALUE_BYTES {
                    return Err(ServiceError::InvalidRequest(format!(
                        "observable_value must be 1 to {MAX_CACHE_VALUE_BYTES} bytes"
                    )));
                }
                Ok(InvalidationScope::ModuleObservable {
                    module: module.clone(),
                    observable_type: observable_type.clone(),
                    observable_value: observable_value.clone(),
                })
            }
            CacheInvalidation::Observable {
                observable_type,
                observable_value,
            } => {
                if !valid_cache_observable_type(observable_type) {
                    return Err(ServiceError::InvalidRequest(
                        "an observable type is 1 to 128 ASCII letters, digits, _, - or ."
                            .to_owned(),
                    ));
                }
                if observable_value.is_empty() || observable_value.len() > MAX_CACHE_VALUE_BYTES {
                    return Err(ServiceError::InvalidRequest(format!(
                        "observable_value must be 1 to {MAX_CACHE_VALUE_BYTES} bytes"
                    )));
                }
                Ok(InvalidationScope::Observable {
                    observable_type: observable_type.clone(),
                    observable_value: observable_value.clone(),
                })
            }
            CacheInvalidation::Module { module } => {
                if !valid_cache_module(module) {
                    return Err(ServiceError::InvalidRequest(
                        "a module name is 1 to 128 ASCII letters, digits, _, -, . or :".to_owned(),
                    ));
                }
                Ok(InvalidationScope::Module {
                    module: module.clone(),
                })
            }
        }
    }
}

/// Outcome of [`Service::invalidate_cache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheInvalidationResult {
    /// Total active rows expired by this call.
    pub invalidated: u64,
    /// True when the per-call batch cap (`MAX_INVALIDATE_BATCHES`) was reached and more active
    /// rows may still match; repeat the request to continue.
    pub has_more: bool,
}

#[derive(Serialize)]
struct CacheInvalidated<'a> {
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    module: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observable_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observable_value: Option<String>,
    invalidated: u64,
}

impl Recorded for CacheInvalidated<'_> {}

fn cap_audit_value(value: &str) -> String {
    let limit = usize::try_from(TITLE_LIMIT).unwrap_or(1024);
    if value.chars().count() <= limit {
        value.to_owned()
    } else {
        value.chars().take(limit).collect()
    }
}

fn encode_cursor(cursor: EntryCursor) -> String {
    format!("{}.{}", cursor.created_at.timestamp_micros(), cursor.id)
}

fn decode_cursor(raw: &str) -> Result<EntryCursor, ServiceError> {
    let bad = || ServiceError::InvalidRequest(format!("{raw:?} isn't a cache entries cursor"));
    let (micros, id) = raw.split_once('.').ok_or_else(bad)?;
    let micros: i64 = micros.parse().map_err(|_| bad())?;
    let id: i64 = id.parse().map_err(|_| bad())?;
    if id <= 0 {
        return Err(bad());
    }
    let created_at = DateTime::from_timestamp_micros(micros).ok_or_else(bad)?;
    Ok(EntryCursor { created_at, id })
}

impl Service {
    /// Per-module and aggregate analysis cache stats, cumulative activity, and probe versions.
    /// Requires `cache:read`.
    pub async fn cache_summary(&self, actor: &Actor) -> Result<CacheSummary, ServiceError> {
        self.gate
            .read(actor, "cache_summary", &CACHE_READ, &|tx| {
                Box::pin(async move {
                    let rows = cache::summary(tx.conn()).await?;
                    let mut total_active_entries = 0i64;
                    let mut total_active_bytes = 0i64;
                    let mut total_hits = 0i64;
                    let mut total_misses = 0i64;
                    let modules = rows
                        .into_iter()
                        .map(|m| {
                            total_active_entries =
                                total_active_entries.saturating_add(m.active_entries);
                            total_active_bytes = total_active_bytes.saturating_add(m.active_bytes);
                            total_hits = total_hits.saturating_add(m.hits);
                            total_misses = total_misses.saturating_add(m.misses);
                            CacheModuleStats {
                                module: m.module,
                                active_entries: m.active_entries,
                                active_bytes: m.active_bytes,
                                hits: m.hits,
                                misses: m.misses,
                                writes: m.writes,
                                write_bytes: m.write_bytes,
                                probes: m.probes,
                                probes_reported_at: m.probes_reported_at,
                            }
                        })
                        .collect();
                    Ok(CacheSummary {
                        modules,
                        total_active_entries,
                        total_active_bytes,
                        total_hits,
                        total_misses,
                    })
                })
            })
            .await
    }

    /// Keyset-paged active entries in `cache.results`, newest first, optionally filtered by module,
    /// observable type, and/or observable value substring. Requires `cache:read`.
    pub async fn cache_entries(
        &self,
        actor: &Actor,
        query: &CacheEntriesQuery,
    ) -> Result<CacheEntriesPage, ServiceError> {
        self.gate
            .read(actor, "cache_entries", &CACHE_READ, &|tx| {
                Box::pin(async move {
                    let module = query.module.as_deref().filter(|s| !s.is_empty());
                    if let Some(module) = module
                        && !valid_cache_module(module)
                    {
                        return Err(ServiceError::InvalidRequest(
                            "a module name is 1 to 128 ASCII letters, digits, _, -, . or :"
                                .to_owned(),
                        ));
                    }
                    let observable_type =
                        query.observable_type.as_deref().filter(|s| !s.is_empty());
                    if let Some(observable_type) = observable_type
                        && !valid_cache_observable_type(observable_type)
                    {
                        return Err(ServiceError::InvalidRequest(
                            "an observable type is 1 to 128 ASCII letters, digits, _, - or ."
                                .to_owned(),
                        ));
                    }
                    let observable_value =
                        query.observable_value.as_deref().filter(|s| !s.is_empty());
                    if let Some(value) = observable_value
                        && value.len() > MAX_CACHE_VALUE_BYTES
                    {
                        return Err(ServiceError::InvalidRequest(format!(
                            "observable_value must be at most {MAX_CACHE_VALUE_BYTES} bytes"
                        )));
                    }
                    let after = match query.after.as_deref().filter(|s| !s.is_empty()) {
                        Some(raw) => Some(decode_cursor(raw)?),
                        None => None,
                    };
                    let limit = query.limit.clamp(1, MAX_CACHE_ENTRIES_PAGE);
                    let page = cache::list_entries(
                        tx.conn(),
                        &EntryFilter {
                            module,
                            observable_type,
                            observable_value,
                        },
                        after,
                        limit,
                    )
                    .await?;
                    Ok(CacheEntriesPage {
                        entries: page
                            .entries
                            .into_iter()
                            .map(|e| CacheEntry {
                                id: e.id,
                                key: e.key_hex,
                                module: e.module,
                                observable_type: e.observable_type,
                                observable_value: e.observable_value,
                                payload_bytes: e.payload_bytes,
                                file_count: e.file_count,
                                created_at: e.created_at,
                                expires_at: e.expires_at,
                            })
                            .collect(),
                        next_cursor: page.next_cursor.map(encode_cursor),
                    })
                })
            })
            .await
    }

    /// Safely invalidates active analysis cache entries matching `scope` by expiring them
    /// (`expires_at = now()`) in bounded batches. Requires `cache:write`. Every batch that expires
    /// at least one row writes an audit row; a no-op writes none.
    pub async fn invalidate_cache(
        &self,
        actor: &Actor,
        scope: &CacheInvalidation,
    ) -> Result<CacheInvalidationResult, ServiceError> {
        let mut total_invalidated = 0u64;
        let mut has_more = false;
        let batch_limit = u64::try_from(INVALIDATE_BATCH_SIZE).unwrap_or(u64::MAX);

        for batch in 0..MAX_INVALIDATE_BATCHES {
            let expired = self
                .gate
                .write(actor, "invalidate_cache", &CACHE_WRITE, &|tx| {
                    Box::pin(async move {
                        let core_scope = scope.validate_and_core()?;
                        let count =
                            cache::invalidate_batch_in(tx, &core_scope, INVALIDATE_BATCH_SIZE)
                                .await?;
                        if count == 0 {
                            return Ok(Audited::unchanged(0));
                        }
                        let recorded = match scope {
                            CacheInvalidation::Entry { id } => CacheInvalidated {
                                scope: scope.scope_name(),
                                entry_id: Some(*id),
                                module: None,
                                observable_type: None,
                                observable_value: None,
                                invalidated: count,
                            },
                            CacheInvalidation::ModuleObservable {
                                module,
                                observable_type,
                                observable_value,
                            } => CacheInvalidated {
                                scope: scope.scope_name(),
                                entry_id: None,
                                module: Some(module.as_str()),
                                observable_type: Some(observable_type.as_str()),
                                observable_value: Some(cap_audit_value(observable_value)),
                                invalidated: count,
                            },
                            CacheInvalidation::Observable {
                                observable_type,
                                observable_value,
                            } => CacheInvalidated {
                                scope: scope.scope_name(),
                                entry_id: None,
                                module: None,
                                observable_type: Some(observable_type.as_str()),
                                observable_value: Some(cap_audit_value(observable_value)),
                                invalidated: count,
                            },
                            CacheInvalidation::Module { module } => CacheInvalidated {
                                scope: scope.scope_name(),
                                entry_id: None,
                                module: Some(module.as_str()),
                                observable_type: None,
                                observable_value: None,
                                invalidated: count,
                            },
                        };
                        let change =
                            Change::removed(Target::analysis_cache(&scope.target_id()), &recorded)?;
                        Ok(Audited::changed(count, change))
                    })
                })
                .await?;
            total_invalidated = total_invalidated.saturating_add(expired);
            if expired < batch_limit {
                break;
            }
            if batch + 1 == MAX_INVALIDATE_BATCHES {
                has_more = true;
            }
        }

        if total_invalidated > 0 {
            tracing::info!(
                %actor,
                scope = scope.scope_name(),
                target = %scope.target_id(),
                invalidated = total_invalidated,
                has_more,
                "invalidated analysis cache entries"
            );
        }
        Ok(CacheInvalidationResult {
            invalidated: total_invalidated,
            has_more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_and_rejects_malformed_input() {
        let now = DateTime::from_timestamp_micros(1_765_308_395_123_456).expect("ts");
        let cursor = EntryCursor {
            created_at: now,
            id: 42,
        };
        let encoded = encode_cursor(cursor);
        assert_eq!(encoded, "1765308395123456.42");
        assert_eq!(decode_cursor(&encoded).expect("decodes"), cursor);
        for bad in ["", "notacursor", "123.0", "123.-5", "abc.1", "123.abc"] {
            assert!(decode_cursor(bad).is_err(), "{bad:?}");
        }
    }
}
