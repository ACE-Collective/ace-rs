//! `/api/signature-tuning/v1`: the signature tuning queue (PLAN.md 5.17), ace3's
//! `aceapi_v2/signature_tuning` router, over `ace_service`'s `signature_tuning`. The queue is read with
//! `signature:read`, an item's requests with `alert:read` too, a state is changed with `signature:tune`,
//! and a request is withdrawn with `alert:write` by its requester or a holder of `signature:tune`.
//!
//! From ace3: a page is `{items, next}` and `{requests, next}`, as the API's other pages, where ace3's is
//! `{data, next_cursor}`; a refused parameter or body is 400 where ace3 answers 422; a request's
//! `signature_version` may be null, since an ace-rs detection may have none; and ace3's trailing-slash
//! `GET /items/` has no twin, since axum routes the path as it is written.

use ace_service::filters::{FilterScreen, decode};
use ace_service::{TuningItem, TuningQuery, TuningRequest, TuningState};
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, RawQuery, State};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::Web;
use crate::auth::Authenticated;
use crate::error::{ApiError, ErrorBody};
use crate::export::{self, EXPORT_PAGE, ExportRow, Format, time_cell};
use crate::params::Params;
use crate::svs_run_reads::cell;

/// One signature in the queue, with the requests that arrived while it was open or in progress. Times
/// are UTC.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TuningItemBody {
    id: i64,
    signature_uuid: String,
    /// yara, hunt, observable_modifier or builtin, from the detection that opened it.
    signature_family: Option<String>,
    /// open, in_progress, tuned or declined.
    state: String,
    opened_at: DateTime<Utc>,
    /// When the last request joined it.
    last_requested_at: DateTime<Utc>,
    /// When it last changed: the `changed_since` key. A request going dead because its alert was
    /// dispositioned again doesn't move it.
    updated_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
    /// The username of whoever closed it.
    closed_by: Option<String>,
    /// Its requests whose alert's disposition is still in the FP class.
    live_requests: i64,
    total_requests: i64,
    /// The distinct signature versions requested.
    versions: Vec<String>,
    /// The version it was tuned at.
    resolution_version: Option<String>,
    resolution_comment: Option<String>,
}

impl From<TuningItem> for TuningItemBody {
    fn from(item: TuningItem) -> Self {
        TuningItemBody {
            id: item.id,
            signature_uuid: item.signature_uuid,
            signature_family: item.signature_family,
            state: item.state.as_str().to_owned(),
            opened_at: item.opened_at,
            last_requested_at: item.last_requested_at,
            updated_at: item.updated_at,
            closed_at: item.closed_at,
            closed_by: item.closed_by,
            live_requests: item.live_requests,
            total_requests: item.total_requests,
            versions: item.versions,
            resolution_version: item.resolution_version,
            resolution_comment: item.resolution_comment,
        }
    }
}

impl ExportRow for TuningItemBody {
    const HEADER: &'static [&'static str] = &[
        "id",
        "signature_uuid",
        "signature_family",
        "state",
        "opened_at",
        "last_requested_at",
        "updated_at",
        "closed_at",
        "closed_by",
        "live_requests",
        "total_requests",
        "versions",
        "resolution_version",
        "resolution_comment",
    ];

    fn cells(&self) -> Vec<String> {
        vec![
            self.id.to_string(),
            self.signature_uuid.clone(),
            cell(&self.signature_family),
            self.state.clone(),
            time_cell(Some(self.opened_at)),
            time_cell(Some(self.last_requested_at)),
            time_cell(Some(self.updated_at)),
            time_cell(self.closed_at),
            cell(&self.closed_by),
            self.live_requests.to_string(),
            self.total_requests.to_string(),
            // joined with ",", as ace3's CSV writes them
            self.versions.join(","),
            cell(&self.resolution_version),
            cell(&self.resolution_comment),
        ]
    }
}

/// A page of items.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TuningItemPageBody {
    items: Vec<TuningItemBody>,
    /// Pass it as `cursor`, with the same filters and `changed_since`, for the next page; null on the last.
    next: Option<String>,
}

/// One analyst's request that the item's signature be tuned because of one alert.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TuningRequestBody {
    id: i64,
    /// Null for a monitor's request.
    alert_uuid: Option<Uuid>,
    monitor: Option<String>,
    monitor_reference: Option<String>,
    /// The version that fired on the alert.
    signature_version: Option<String>,
    /// The requester's username; null once that user is deleted.
    requested_by: Option<String>,
    requested_at: DateTime<Utc>,
    /// The disposition comment, if there was one.
    comment: Option<String>,
    /// The alert's disposition is still in the FP class.
    live: bool,
    /// Whether the caller may withdraw it now.
    can_withdraw: bool,
}

impl From<TuningRequest> for TuningRequestBody {
    fn from(request: TuningRequest) -> Self {
        TuningRequestBody {
            id: request.id,
            alert_uuid: request.alert,
            monitor: request.monitor,
            monitor_reference: request.monitor_reference,
            signature_version: request.signature_version,
            requested_by: request.requested_by,
            requested_at: request.requested_at,
            comment: request.comment,
            live: request.live,
            can_withdraw: request.can_withdraw,
        }
    }
}

/// A page of an item's requests.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TuningRequestPageBody {
    requests: Vec<TuningRequestBody>,
    /// Pass it as `cursor` for the next page; null on the last.
    next: Option<String>,
}

/// A state change.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StateChangeRequest {
    /// open, in_progress, tuned or declined. Tuned and declined are final; open and in_progress may
    /// become each other or either final state.
    state: String,
    /// Why it was tuned or declined; only with tuned or declined. At most 65535 characters.
    comment: Option<String>,
    /// The version the signature was tuned at (for a git-backed signature, the commit); only with tuned.
    /// At most 64 characters.
    version: Option<String>,
}

/// The list's parameters.
#[derive(Debug, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub(crate) struct TuningItemsQuery {
    /// A filter in the share-link encoding (`[!]slug:v1,v2`) with the tuning screen's slugs: signature,
    /// family, state, has_live_requests, last_requested, closed. Repeat it for more; filters are ANDed,
    /// the values of one ORed. With none, the queue: open and in-progress items with a live request.
    #[param(style = Form, explode)]
    f: Option<Vec<String>>,
    /// Only items changed at or after this time, paged by (updated_at, id); a change shows once it has
    /// settled for a few seconds.
    changed_since: Option<String>,
    /// How many, 1 to 1000; 100 when left out.
    limit: Option<u32>,
    /// The `next` of the previous page, from the same order: a cursor of a `changed_since` pull is
    /// refused without one, and the other way around.
    cursor: Option<String>,
}

/// An export's parameters: the list's, with no paging.
#[derive(Debug, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub(crate) struct TuningItemsExportQuery {
    /// A filter, as the list takes it; repeat it for more.
    #[param(style = Form, explode)]
    f: Option<Vec<String>>,
    changed_since: Option<String>,
}

/// The requests' parameters.
#[derive(Debug, IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub(crate) struct TuningRequestsQuery {
    /// How many, 1 to 1000; 100 when left out.
    limit: Option<u32>,
    /// The `next` of the previous page.
    cursor: Option<String>,
}

fn item_query(params: &Params) -> Result<TuningQuery, ApiError> {
    let (filters, _) = decode(FilterScreen::SignatureTuning, &params.all("f"), true)?;
    Ok(TuningQuery {
        filters,
        changed_since: params.time("changed_since")?,
        ..TuningQuery::default()
    })
}

/// The queue's items by id, or with `changed_since` by (updated_at, id), a page at a time. Follow `next`
/// with the same parameters until it's null.
#[utoipa::path(
    get,
    path = "/api/signature-tuning/v1/items",
    tag = "signature_tuning",
    params(TuningItemsQuery),
    responses(
        (status = 200, description = "A page of items", body = TuningItemPageBody),
        (status = 400, description = "A filter, time, limit or cursor that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
    )
)]
pub(crate) async fn items(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    raw: RawQuery,
) -> Result<Json<TuningItemPageBody>, ApiError> {
    let params = Params::of(raw)?;
    let query = item_query(&params)?;
    let page = web
        .service
        .signature_tuning_items(
            &actor,
            &query,
            params.one("cursor")?,
            params.parsed("limit", "a number from 1 to 1000")?,
        )
        .await?;
    Ok(Json(TuningItemPageBody {
        items: page.items.into_iter().map(TuningItemBody::from).collect(),
        next: page.next_cursor,
    }))
}

async fn export_items(
    format: Format,
    actor: ace_service::Actor,
    web: Web,
    raw: RawQuery,
) -> Result<Response, ApiError> {
    let (service, max) = (web.service, web.config.max_export_rows);
    let params = Params::of(raw)?;
    let query = item_query(&params)?;
    let total = service
        .signature_tuning_item_count(&actor, &query, max)
        .await?;
    let first = service
        .signature_tuning_items(&actor, &query, None, Some(EXPORT_PAGE))
        .await?;
    let first = (
        first.items.into_iter().map(TuningItemBody::from).collect(),
        first.next_cursor,
    );
    export::respond(
        format,
        "signature-tuning",
        max,
        total,
        first,
        move |cursor: String| {
            let (service, actor, query) = (service.clone(), actor.clone(), query.clone());
            async move {
                let page = service
                    .signature_tuning_items(&actor, &query, Some(&cursor), Some(EXPORT_PAGE))
                    .await?;
                Ok((
                    page.items.into_iter().map(TuningItemBody::from).collect(),
                    page.next_cursor,
                ))
            }
        },
    )
}

/// Every item the list's parameters match, in the list's order, as CSV, its versions joined with `,`. A
/// failure part-way ends the file there.
#[utoipa::path(
    get,
    path = "/api/signature-tuning/v1/items/export/csv",
    tag = "signature_tuning",
    params(TuningItemsExportQuery),
    responses(
        (status = 200, description = "The items", content_type = "text/csv", body = String),
        (status = 400, description = "A filter or time that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 413, description = "More items than an export holds", body = ErrorBody),
    )
)]
pub(crate) async fn export_csv(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    raw: RawQuery,
) -> Result<Response, ApiError> {
    export_items(Format::Csv, actor, web, raw).await
}

/// Every item the list's parameters match, in the list's order, as NDJSON: one as the list gives it on
/// each line. A failure part-way ends it with an `{"error": ...}` line.
#[utoipa::path(
    get,
    path = "/api/signature-tuning/v1/items/export/ndjson",
    tag = "signature_tuning",
    params(TuningItemsExportQuery),
    responses(
        (status = 200, description = "The items", content_type = "application/x-ndjson", body = String),
        (status = 400, description = "A filter or time that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 413, description = "More items than an export holds", body = ErrorBody),
    )
)]
pub(crate) async fn export_ndjson(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    raw: RawQuery,
) -> Result<Response, ApiError> {
    export_items(Format::Ndjson, actor, web, raw).await
}

/// One item.
#[utoipa::path(
    get,
    path = "/api/signature-tuning/v1/items/{id}",
    tag = "signature_tuning",
    params(("id" = i64, Path, description = "The item's id")),
    responses(
        (status = 200, description = "The item", body = TuningItemBody),
        (status = 400, description = "An id that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No such item", body = ErrorBody),
    )
)]
pub(crate) async fn item(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<i64>, PathRejection>,
) -> Result<Json<TuningItemBody>, ApiError> {
    let Path(id) = path?;
    let item = web.service.signature_tuning_item(&actor, id).await?;
    Ok(Json(item.into()))
}

/// An item's requests by id, a page at a time, each with whether it's live and whether the caller may
/// withdraw it: they hold alert:write, the item is open or in progress, and they made it or hold
/// signature:tune.
#[utoipa::path(
    get,
    path = "/api/signature-tuning/v1/items/{id}/requests",
    tag = "signature_tuning",
    params(("id" = i64, Path, description = "The item's id"), TuningRequestsQuery),
    responses(
        (status = 200, description = "A page of requests", body = TuningRequestPageBody),
        (status = 400, description = "An id, limit or cursor that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read and alert:read", body = ErrorBody),
        (status = 404, description = "No such item", body = ErrorBody),
    )
)]
pub(crate) async fn requests(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<i64>, PathRejection>,
    raw: RawQuery,
) -> Result<Json<TuningRequestPageBody>, ApiError> {
    let Path(id) = path?;
    let params = Params::of(raw)?;
    let page = web
        .service
        .signature_tuning_requests(
            &actor,
            id,
            params.one("cursor")?,
            params.parsed("limit", "a number from 1 to 1000")?,
        )
        .await?;
    Ok(Json(TuningRequestPageBody {
        requests: page
            .requests
            .into_iter()
            .map(TuningRequestBody::from)
            .collect(),
        next: page.next_cursor,
    }))
}

/// Moves an item to a state, audited. Closing it (tuned or declined) records when, by whom, the version
/// and the comment.
#[utoipa::path(
    post,
    path = "/api/signature-tuning/v1/items/{id}/state",
    tag = "signature_tuning",
    params(("id" = i64, Path, description = "The item's id")),
    request_body = StateChangeRequest,
    responses(
        (status = 200, description = "The item as it is now", body = TuningItemBody),
        (status = 400, description = "An unknown state, a comment or version the state doesn't record, one too long, or a body that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:tune, or a session's request came from another site", body = ErrorBody),
        (status = 404, description = "No such item", body = ErrorBody),
        (status = 409, description = "The item's state doesn't allow the change: tuned and declined are final", body = ErrorBody),
        (status = 413, description = "The body is too large", body = ErrorBody),
    )
)]
pub(crate) async fn set_state(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<i64>, PathRejection>,
    body: Result<Json<StateChangeRequest>, JsonRejection>,
) -> Result<Json<TuningItemBody>, ApiError> {
    let Path(id) = path?;
    let Json(body) = body?;
    let state = TuningState::parse(&body.state).ok_or_else(|| {
        ace_service::ServiceError::InvalidRequest(format!(
            "{:?} isn't a state: open, in_progress, tuned or declined",
            body.state
        ))
    })?;
    let item = web
        .service
        .set_signature_tuning_state(
            &actor,
            id,
            state,
            body.comment.as_deref(),
            body.version.as_deref(),
        )
        .await?;
    Ok(Json(item.into()))
}

/// Withdraws a request, audited, and answers its item as it is after. The requester may withdraw their
/// own, a holder of signature:tune anyone's. The last request withdrawn declines its item, "all requests
/// withdrawn".
#[utoipa::path(
    delete,
    path = "/api/signature-tuning/v1/requests/{id}",
    tag = "signature_tuning",
    params(("id" = i64, Path, description = "The request's id")),
    responses(
        (status = 200, description = "The request's item as it is now", body = TuningItemBody),
        (status = 400, description = "An id that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold alert:write, the request is another analyst's and they don't hold signature:tune, or a session's request came from another site", body = ErrorBody),
        (status = 404, description = "No such request", body = ErrorBody),
        (status = 409, description = "The request's item is tuned or declined: its requests are its history", body = ErrorBody),
    )
)]
pub(crate) async fn withdraw(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<i64>, PathRejection>,
) -> Result<Json<TuningItemBody>, ApiError> {
    let Path(id) = path?;
    let (item, _) = web
        .service
        .withdraw_signature_tuning_request(&actor, id)
        .await?;
    Ok(Json(item.into()))
}
