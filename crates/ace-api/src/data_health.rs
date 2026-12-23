//! `/api/data-health/v1`: data health's pages' reads and requests for API clients, ace3's
//! `data_health_monitor` API, over `ace_service`'s `data_health`. Reads need `signature:read`, a
//! verification `signature:read` too (it changes no signature), and a tuning request `alert:write`.
//! The answers are the service's JSON, as the data health process wrote it.

use ace_service::SIGNATURE_READ;
use ace_service::data_health::{
    FieldHistoryQuery, FieldSearchQuery, TelemetrySourceQuery, TelemetrySourcesQuery,
    tuning_target, verification_target,
};
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::Web;
use crate::auth::Authenticated;
use crate::error::{ApiError, ErrorBody};

/// What to check again.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerificationRequest {
    /// `parser`, a parser's newest change replayed, or `source`, a source sampled again.
    kind: String,
    /// `<platform>/<parser>` for a parser, the source id for a source.
    target: String,
}

/// A hunt to send to the signature tuning queue because of one problem.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TuningSend {
    /// `parser` or `finding`.
    kind: String,
    /// The parser change's or the open finding's id.
    problem_id: String,
    hunt_uuid: String,
}

/// Job status, open and recently resolved findings, watched parsers, recent parser changes and the
/// suppressions in force.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/dashboard",
    tag = "data_health",
    responses(
        (status = 200, description = "The dashboard", body = Object),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
    )
)]
pub(crate) async fn dashboard(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(web.service.data_health_dashboard(&actor).await?))
}

/// Every source the last full health check sampled, worst first.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/sources",
    tag = "data_health",
    responses(
        (status = 200, description = "The sources", body = Object),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No health check has completed yet", body = ErrorBody),
    )
)]
pub(crate) async fn sources(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(web.service.data_health_sources(&actor).await?))
}

/// The last full check's sender census: every feed with each sender's events per slot.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/senders",
    tag = "data_health",
    responses(
        (status = 200, description = "The feeds", body = Object),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No check with a sender census has completed yet", body = ErrorBody),
    )
)]
pub(crate) async fn senders(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(web.service.data_health_senders(&actor).await?))
}

/// A summary of each full health check in the last two weeks, oldest first.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/history",
    tag = "data_health",
    responses(
        (status = 200, description = "The runs", body = Object),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
    )
)]
pub(crate) async fn history(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(web.service.data_health_history(&actor).await?))
}

/// The definition diff recorded for one parser change.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/parsers/changes/{id}/diff",
    tag = "data_health",
    params(("id" = String, Path, description = "The parser change's id")),
    responses(
        (status = 200, description = "A unified diff", body = String, content_type = "text/plain"),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No diff was recorded for that change", body = ErrorBody),
    )
)]
pub(crate) async fn parser_diff(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(id) = path?;
    let diff = web.service.data_health_parser_diff(&actor, &id).await?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], diff).into_response())
}

/// Queues a fresh check of one parser change or one source. A target with one queued or running
/// gets that one back.
#[utoipa::path(
    post,
    path = "/api/data-health/v1/verifications",
    tag = "data_health",
    request_body = VerificationRequest,
    responses(
        (status = 202, description = "The queued or running check", body = Object),
        (status = 400, description = "An unknown kind, a target too long, or a body that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read, or a session's request came from another site", body = ErrorBody),
        (status = 404, description = "No recorded change for that parser, or no such source", body = ErrorBody),
        (status = 413, description = "The body is too large", body = ErrorBody),
    )
)]
pub(crate) async fn request_verification(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    body: Result<Json<VerificationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Json(body) = body?;
    let (kind, target) = verification_target(&body.kind, &body.target)?;
    let record = web
        .service
        .data_health_request_verification(&actor, kind, target)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(record)))
}

/// One verification: queued, running, done with its result, or failed.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/verifications/{id}",
    tag = "data_health",
    params(("id" = String, Path, description = "The verification's id")),
    responses(
        (status = 200, description = "The verification", body = Object),
        (status = 400, description = "An id that isn't a uuid", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No such verification", body = ErrorBody),
    )
)]
pub(crate) async fn verification(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Value>, ApiError> {
    let Path(id) = path?;
    Ok(Json(
        web.service.data_health_verification(&actor, id).await?,
    ))
}

/// Queues one hunt for tuning because of one problem, with the evidence as the request's comment.
/// The same problem and hunt again adds no request (`created` is false).
#[utoipa::path(
    post,
    path = "/api/data-health/v1/tuning-requests",
    tag = "data_health",
    request_body = TuningSend,
    responses(
        (status = 201, description = "The tuning item the hunt is on", body = Object),
        (status = 400, description = "A problem a hunt change doesn't fix, a field out of range, or a body that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold alert:write, or a session's request came from another site", body = ErrorBody),
        (status = 404, description = "No such problem, or the hunt isn't one it affects", body = ErrorBody),
        (status = 413, description = "The body is too large", body = ErrorBody),
    )
)]
pub(crate) async fn send_to_tuning(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    body: Result<Json<TuningSend>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Json(body) = body?;
    let (kind, problem, hunt) = tuning_target(&body.kind, &body.problem_id, &body.hunt_uuid)?;
    let entry = web
        .service
        .data_health_send_to_tuning(&actor, kind, problem, hunt)
        .await?;
    Ok((StatusCode::CREATED, Json(entry)))
}

/// Every source with its current measurement, how many hunts use it and its last verdict.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/telemetry/sources",
    tag = "data_health",
    params(
        ("kind" = Option<String>, Query, description = "`source`, or `catalog_event`: a sensor catalog's event"),
        ("backend" = Option<String>, Query, description = "The backend's id"),
        ("q" = Option<String>, Query, description = "Part of the source id"),
        ("used" = Option<bool>, Query, description = "Only sources a hunt uses a field of"),
        ("measured" = Option<bool>, Query, description = "Only sources with a measurement"),
    ),
    responses(
        (status = 200, description = "The sources", body = Object),
        (status = 400, description = "A parameter that isn't one", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
    )
)]
pub(crate) async fn telemetry_sources(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    query: Result<Query<TelemetrySourcesQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let Query(query) = query?;
    let filter = query.filter()?;
    Ok(Json(
        web.service
            .data_health_telemetry_sources(&actor, &SIGNATURE_READ, &filter)
            .await?,
    ))
}

/// One source: each field's population, shape and examples in its current measurement, the hunts
/// using it, and every measurement.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/telemetry/source",
    tag = "data_health",
    params(("source_id" = String, Query, description = "The source id")),
    responses(
        (status = 200, description = "The source", body = Object),
        (status = 400, description = "No source_id, or one too long", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No such source", body = ErrorBody),
    )
)]
pub(crate) async fn telemetry_source(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    query: Result<Query<TelemetrySourceQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let Query(query) = query?;
    let id = query.source_id()?;
    Ok(Json(
        web.service
            .data_health_telemetry_source(&actor, &SIGNATURE_READ, id)
            .await?,
    ))
}

/// One field in every measurement of a source, oldest first.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/telemetry/field-history",
    tag = "data_health",
    params(
        ("source_id" = String, Query, description = "The source id"),
        ("name" = String, Query, description = "The field name"),
    ),
    responses(
        (status = 200, description = "The measurements", body = Object),
        (status = 400, description = "A parameter missing or too long", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
        (status = 404, description = "No measurement of that source", body = ErrorBody),
    )
)]
pub(crate) async fn field_history(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    query: Result<Query<FieldHistoryQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let Query(query) = query?;
    let (source, name) = query.checked()?;
    Ok(Json(
        web.service
            .data_health_field_history(&actor, &SIGNATURE_READ, source, name)
            .await?,
    ))
}

/// Where fields named like `q` are, across every source.
#[utoipa::path(
    get,
    path = "/api/data-health/v1/telemetry/fields",
    tag = "data_health",
    params(
        ("q" = String, Query, description = "Part of a field name, any case, at least 2 characters"),
        ("limit" = Option<u32>, Query, description = "1 to 500, 200 when left out"),
    ),
    responses(
        (status = 200, description = "The fields", body = Object),
        (status = 400, description = "A q or a limit out of range", body = ErrorBody),
        (status = 401, description = "No credential, or one that isn't valid", body = ErrorBody),
        (status = 403, description = "The actor doesn't hold signature:read", body = ErrorBody),
    )
)]
pub(crate) async fn search_fields(
    Authenticated(actor): Authenticated,
    State(web): State<Web>,
    query: Result<Query<FieldSearchQuery>, QueryRejection>,
) -> Result<Json<Value>, ApiError> {
    let Query(query) = query?;
    let (q, limit) = query.checked()?;
    Ok(Json(
        web.service
            .data_health_search_fields(&actor, &SIGNATURE_READ, q, limit)
            .await?,
    ))
}
