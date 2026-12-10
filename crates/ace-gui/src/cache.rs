//! Administration's Analysis Cache page (issue #79): per-module cache statistics, hit/miss
//! totals, pool probe versions, keyset-paged active entry search, and safe invalidation.
//!
//! `admin:read` gates every route here, matching `crate::admin` and `crate::monitoring`.
//! `cache:read` gates viewing `/admin/cache`; `cache:write` gates invalidating an entry or module.
//! The admin hub shows the Analysis Cache tile to anyone holding `cache:read`.

use ace_service::{
    ADMIN_READ, Actor, CACHE_READ, CACHE_WRITE, CacheEntriesQuery, CacheEntry, CacheInvalidation,
    CacheModuleStats, CacheSummary, DEFAULT_CACHE_ENTRIES_PAGE, MAX_CACHE_ENTRIES_PAGE,
    ServiceError, valid_cache_module, valid_cache_observable_type,
};
use askama::Template;
use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::Gui;
use crate::list::{one, pairs};
use crate::session::{Failure, SignedIn, SignedInActor, render, see_other};
use crate::templates::Layout;

/// The page's path.
pub const PAGE: &str = "/admin/cache";

/// One reported probe version key/value pair for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRow {
    pub name: String,
    pub version: String,
}

/// One module's row in the cache summary table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRow {
    pub module: String,
    /// Link filtering active entries to this module.
    pub filter_href: String,
    /// Link to the per-module invalidation confirmation page.
    pub invalidate_href: String,
    pub active_entries: i64,
    pub active_size: String,
    pub hits: i64,
    pub misses: i64,
    pub hit_rate: String,
    pub writes: i64,
    pub probes: Vec<ProbeRow>,
    pub probes_reported: String,
}

/// One active entry row in the entries table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    pub id: i64,
    pub module: String,
    pub observable_type: String,
    pub observable_value: String,
    pub payload_size: String,
    pub file_count: i32,
    pub created: String,
    pub expires: String,
    pub invalidate_action: String,
}

/// What `/admin/cache` renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheView {
    pub total_active_entries: i64,
    pub total_active_size: String,
    pub total_hits: i64,
    pub total_misses: i64,
    pub total_hit_rate: String,
    pub modules: Vec<ModuleRow>,
    pub entries: Vec<EntryRow>,
    pub filter_module: String,
    pub filter_observable_type: String,
    pub filter_observable_value: String,
    pub limit: i64,
    pub next_href: Option<String>,
    /// Whether the viewer holds `cache:write` and sees invalidation controls.
    pub can_write: bool,
    pub notice: Option<String>,
    pub problem: Option<String>,
}

/// `/admin/cache`.
#[derive(Debug, Template)]
#[template(path = "admin/cache.html")]
pub struct CachePage {
    pub layout: Layout,
    pub view: CacheView,
}

/// `/admin/cache/modules/{module}/invalidate` (GET): confirmation before expiring a module's
/// active cache entries.
#[derive(Debug, Template)]
#[template(path = "admin/confirm_cache_invalidate.html")]
pub struct ConfirmModuleInvalidatePage {
    pub layout: Layout,
    pub module: String,
    pub active_entries: Option<i64>,
    pub active_size: Option<String>,
    pub action: String,
    pub back: String,
}

fn format_time(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn format_bytes(bytes: i64) -> String {
    let b = bytes.max(0) as u64;
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if b >= GIB {
        format!("{:.1} GiB", b as f64 / GIB as f64)
    } else if b >= MIB {
        format!("{:.1} MiB", b as f64 / MIB as f64)
    } else if b >= KIB {
        format!("{:.1} KiB", b as f64 / KIB as f64)
    } else {
        format!("{b} B")
    }
}

fn format_hit_rate(hits: i64, misses: i64) -> String {
    let total = hits.saturating_add(misses);
    if total <= 0 {
        "—".to_owned()
    } else {
        format!("{:.1}%", (hits as f64 / total as f64) * 100.0)
    }
}

fn module_row(stats: CacheModuleStats) -> ModuleRow {
    let filter_href = format!(
        "{PAGE}?{}",
        serde_urlencoded::to_string([("module", stats.module.as_str())]).unwrap_or_default()
    );
    let invalidate_href = format!("{PAGE}/modules/{}/invalidate", stats.module);
    let probes = stats
        .probes
        .into_iter()
        .map(|(name, version)| ProbeRow { name, version })
        .collect();
    ModuleRow {
        filter_href,
        invalidate_href,
        active_entries: stats.active_entries,
        active_size: format_bytes(stats.active_bytes),
        hits: stats.hits,
        misses: stats.misses,
        hit_rate: format_hit_rate(stats.hits, stats.misses),
        writes: stats.writes,
        probes,
        probes_reported: stats
            .probes_reported_at
            .map(format_time)
            .unwrap_or_default(),
        module: stats.module,
    }
}

fn entry_row(entry: CacheEntry) -> EntryRow {
    let invalidate_action = format!("{PAGE}/entries/{}/invalidate", entry.id);
    EntryRow {
        id: entry.id,
        module: entry.module,
        observable_type: entry.observable_type,
        observable_value: entry.observable_value,
        payload_size: format_bytes(entry.payload_bytes),
        file_count: entry.file_count,
        created: format_time(entry.created_at),
        expires: format_time(entry.expires_at),
        invalidate_action,
    }
}

fn page_href(
    module: Option<&str>,
    observable_type: Option<&str>,
    observable_value: Option<&str>,
    after: Option<&str>,
    limit: i64,
    done: Option<(&str, u64, bool)>,
) -> String {
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(module) = module.filter(|s| !s.is_empty()) {
        query.push(("module", module.to_owned()));
    }
    if let Some(kind) = observable_type.filter(|s| !s.is_empty()) {
        query.push(("observable_type", kind.to_owned()));
    }
    if let Some(value) = observable_value.filter(|s| !s.is_empty()) {
        query.push(("observable_value", value.to_owned()));
    }
    if let Some(after) = after.filter(|s| !s.is_empty()) {
        query.push(("after", after.to_owned()));
    }
    if limit != DEFAULT_CACHE_ENTRIES_PAGE {
        query.push(("limit", limit.to_string()));
    }
    if let Some((kind, count, has_more)) = done {
        query.push(("done", kind.to_owned()));
        query.push(("invalidated", count.to_string()));
        if has_more {
            query.push(("has_more", "1".to_owned()));
        }
    }
    if query.is_empty() {
        PAGE.to_owned()
    } else {
        format!(
            "{PAGE}?{}",
            serde_urlencoded::to_string(&query).unwrap_or_default()
        )
    }
}

fn build_notice(done: Option<&str>, invalidated: Option<u64>, has_more: bool) -> Option<String> {
    let kind = done?;
    let count = invalidated.unwrap_or(0);
    let subject = match kind {
        "entry" => "entry",
        "module" => "module",
        _ => return None,
    };
    if count == 0 {
        Some(format!(
            "No active cached entries matched the {subject} invalidation."
        ))
    } else if has_more {
        Some(format!(
            "Invalidated {count} active cached entries; more active entries remain for this {subject}."
        ))
    } else if count == 1 {
        Some("Invalidated 1 active cached entry.".to_owned())
    } else {
        Some(format!("Invalidated {count} active cached entries."))
    }
}

/// Builds the page view from service data.
#[allow(clippy::too_many_arguments)]
pub fn cache_view(
    summary: CacheSummary,
    entries: Vec<CacheEntry>,
    next_cursor: Option<String>,
    filter_module: Option<&str>,
    filter_observable_type: Option<&str>,
    filter_observable_value: Option<&str>,
    limit: i64,
    can_write: bool,
) -> CacheView {
    let next_href = next_cursor.as_deref().map(|cursor| {
        page_href(
            filter_module,
            filter_observable_type,
            filter_observable_value,
            Some(cursor),
            limit,
            None,
        )
    });
    CacheView {
        total_active_entries: summary.total_active_entries,
        total_active_size: format_bytes(summary.total_active_bytes),
        total_hits: summary.total_hits,
        total_misses: summary.total_misses,
        total_hit_rate: format_hit_rate(summary.total_hits, summary.total_misses),
        modules: summary.modules.into_iter().map(module_row).collect(),
        entries: entries.into_iter().map(entry_row).collect(),
        filter_module: filter_module.unwrap_or_default().to_owned(),
        filter_observable_type: filter_observable_type.unwrap_or_default().to_owned(),
        filter_observable_value: filter_observable_value.unwrap_or_default().to_owned(),
        limit,
        next_href,
        can_write,
        notice: None,
        problem: None,
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PageQuery {
    module: Option<String>,
    observable_type: Option<String>,
    observable_value: Option<String>,
    after: Option<String>,
    limit: Option<String>,
    done: Option<String>,
    invalidated: Option<String>,
    has_more: Option<String>,
}

fn parse_limit(raw: Option<&str>) -> i64 {
    raw.and_then(|s| s.parse::<i64>().ok())
        .map_or(DEFAULT_CACHE_ENTRIES_PAGE, |n| {
            n.clamp(1, MAX_CACHE_ENTRIES_PAGE)
        })
}

async fn enter(
    gui: &Gui,
    actor: &Actor,
    parts: &Parts,
    action: &'static str,
) -> Result<(), Failure> {
    crate::session::require(
        gui,
        actor,
        &ADMIN_READ,
        action,
        "The administration area needs admin:read. Ask an administrator.",
        parts,
    )
    .await
}

/// `GET /admin/cache`.
pub(crate) async fn page(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:cache").await {
        return failure.into_response();
    }
    let query = query.map(|Query(q)| q).unwrap_or_default();
    let limit = parse_limit(query.limit.as_deref());
    let raw_module = query
        .module
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_type = query
        .observable_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_value = query
        .observable_value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_after = query
        .after
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let summary = match gui.service.cache_summary(&viewer.actor).await {
        Ok(summary) => summary,
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };
    let can_write = match gui.service.allowed(&viewer.actor, &CACHE_WRITE).await {
        Ok(allowed) => allowed,
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };

    let entries_query = CacheEntriesQuery {
        module: raw_module.map(str::to_owned),
        observable_type: raw_type.map(str::to_owned),
        observable_value: raw_value.map(str::to_owned),
        after: raw_after.map(str::to_owned),
        limit,
    };
    let (entries, next_cursor, problem) = match gui
        .service
        .cache_entries(&viewer.actor, &entries_query)
        .await
    {
        Ok(page) => (page.entries, page.next_cursor, None),
        Err(ServiceError::InvalidRequest(why)) => (Vec::new(), None, Some(why)),
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };

    let mut view = cache_view(
        summary,
        entries,
        next_cursor,
        raw_module,
        raw_type,
        raw_value,
        limit,
        can_write,
    );
    let invalidated = query
        .invalidated
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok());
    let has_more = query.has_more.as_deref() == Some("1");
    view.notice = build_notice(query.done.as_deref(), invalidated, has_more);
    view.problem = problem;

    render(&CachePage {
        layout: viewer.layout,
        view,
    })
}

/// `GET /admin/cache/modules/{module}/invalidate`: confirmation page before expiring all active
/// entries for a module.
pub(crate) async fn confirm_module(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    module: Result<Path<String>, PathRejection>,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:cache_confirm_module").await {
        return failure.into_response();
    }
    if let Err(failure) = crate::session::require(
        &gui,
        &viewer.actor,
        &CACHE_WRITE,
        "gui:cache_confirm_module",
        "Invalidating cached analysis results needs cache:write.",
        &parts,
    )
    .await
    {
        return failure.into_response();
    }
    let Ok(Path(module)) = module else {
        return Failure::new(StatusCode::BAD_REQUEST, "Invalid module name.", &parts)
            .into_response();
    };
    if !valid_cache_module(&module) {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "A module name is 1 to 128 ASCII letters, digits, _, -, . or :.",
            &parts,
        )
        .into_response();
    }

    let (active_entries, active_size) = match gui.service.allowed(&viewer.actor, &CACHE_READ).await
    {
        Ok(true) => match gui
            .service
            .cache_module_active_stats(&viewer.actor, &module)
            .await
        {
            Ok(stats) => (
                Some(stats.active_entries),
                Some(format_bytes(stats.active_bytes)),
            ),
            Err(ServiceError::Unavailable(_)) => (None, None),
            Err(error) => return Failure::from_service(error, &parts).into_response(),
        },
        Ok(false) => (None, None),
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };

    let action = format!("{PAGE}/modules/{module}/invalidate");
    render(&ConfirmModuleInvalidatePage {
        layout: viewer.layout,
        module,
        active_entries,
        active_size,
        action,
        back: PAGE.to_owned(),
    })
}

/// `POST /admin/cache/modules/{module}/invalidate`: expires all active entries for one module
/// after explicit confirmation (`confirm=yes`).
pub(crate) async fn invalidate_module(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    module: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:cache_invalidate_module").await {
        return failure.into_response();
    }
    let Ok(Path(module)) = module else {
        return Failure::new(StatusCode::BAD_REQUEST, "Invalid module name.", &parts)
            .into_response();
    };
    if !valid_cache_module(&module) {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "A module name is 1 to 128 ASCII letters, digits, _, -, . or :.",
            &parts,
        )
        .into_response();
    }
    let form = pairs(&body);
    if one(&form, "confirm") != Some("yes") {
        if let Err(failure) = crate::session::require(
            &gui,
            &viewer.actor,
            &CACHE_WRITE,
            "gui:cache_invalidate_module",
            "Invalidating cached analysis results needs cache:write.",
            &parts,
        )
        .await
        {
            return failure.into_response();
        }
        return see_other(&format!("{PAGE}/modules/{module}/invalidate"), None);
    }
    match gui
        .service
        .invalidate_cache(&viewer.actor, &CacheInvalidation::Module { module })
        .await
    {
        Ok(result) => see_other(
            &page_href(
                None,
                None,
                None,
                None,
                DEFAULT_CACHE_ENTRIES_PAGE,
                Some(("module", result.invalidated, result.has_more)),
            ),
            None,
        ),
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}

/// `POST /admin/cache/entries/{id}/invalidate`: expires a single cached entry by id.
pub(crate) async fn invalidate_entry(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    id: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:cache_invalidate_entry").await {
        return failure.into_response();
    }
    let Ok(Path(raw_id)) = id else {
        return Failure::new(StatusCode::BAD_REQUEST, "Invalid cache entry id.", &parts)
            .into_response();
    };
    let Ok(id) = raw_id.parse::<i64>() else {
        return Failure::new(StatusCode::BAD_REQUEST, "Invalid cache entry id.", &parts)
            .into_response();
    };
    if id <= 0 {
        return Failure::new(StatusCode::BAD_REQUEST, "Invalid cache entry id.", &parts)
            .into_response();
    }
    let form = pairs(&body);
    let filter_module = one(&form, "module").filter(|s| valid_cache_module(s));
    let filter_type = one(&form, "observable_type").filter(|s| valid_cache_observable_type(s));
    let filter_value = one(&form, "observable_value").filter(|s| !s.is_empty());
    let limit = parse_limit(one(&form, "limit"));

    match gui
        .service
        .invalidate_cache(&viewer.actor, &CacheInvalidation::Entry { id })
        .await
    {
        Ok(result) => see_other(
            &page_href(
                filter_module,
                filter_type,
                filter_value,
                None,
                limit,
                Some(("entry", result.invalidated, result.has_more)),
            ),
            None,
        ),
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}
