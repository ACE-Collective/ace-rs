//! The data health pages of the signatures area (ace3's data health integration): `GET
//! /signatures/data-health`, the last health check's findings, senders, parser changes and sources,
//! and `GET /signatures/telemetry`, every source's measured fields. Both need `signature:read`.
//!
//! The pages are filled by their scripts (`static/data_health.js`, `static/telemetry.js`) from JSON
//! routes under each page's `api/`, which answer as `ace-api`'s `/api/data-health/v1` does, for the
//! session cookie alone: a visitor not signed in gets 401 rather than a redirect, a refusal is
//! `{"error": ...}`, and a post has passed 5.7's same-origin check (`session::ScriptActor`). The
//! service checks each route's permission: `signature:read`, and `alert:write` to send a hunt to
//! the tuning queue. Everything from a source or a parser is placed by the scripts as text.

use ace_service::data_health::{
    FieldHistoryQuery, FieldSearchQuery, TelemetrySourceQuery, TelemetrySourcesQuery,
    tuning_target, verification_target,
};
use ace_service::{SIGNATURE_READ, ServiceError};
use askama::Template;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::Gui;
use crate::assets::{
    Asset, DATA_HEALTH_SCRIPT, DATA_HEALTH_STYLE, DH_CHARTS_SCRIPT, DH_COMMON_SCRIPT,
    SORT_FILTER_TABLE_SCRIPT, TELEMETRY_SCRIPT,
};
use crate::session::{Failure, ScriptActor, SignedIn, render, script_refusal};
use crate::signatures::enter;
use crate::templates::Layout;

/// `/signatures/data-health`.
#[derive(Debug, Template)]
#[template(path = "signatures/data_health.html")]
pub struct DataHealthPage {
    pub layout: Layout,
    pub stylesheet: String,
}

/// `/signatures/telemetry`.
#[derive(Debug, Template)]
#[template(path = "signatures/telemetry.html")]
pub struct TelemetryPage {
    pub layout: Layout,
    pub stylesheet: String,
}

fn with_scripts(mut layout: Layout, scripts: &[&Asset]) -> Layout {
    layout
        .scripts
        .extend(scripts.iter().map(|script| script.url()));
    layout
}

pub(crate) async fn data_health(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts).await {
        return failure.into_response();
    }
    render(&DataHealthPage {
        layout: with_scripts(
            viewer.layout,
            &[&DH_COMMON_SCRIPT, &DH_CHARTS_SCRIPT, &DATA_HEALTH_SCRIPT],
        ),
        stylesheet: DATA_HEALTH_STYLE.url(),
    })
}

pub(crate) async fn telemetry(State(gui): State<Gui>, viewer: SignedIn, parts: Parts) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts).await {
        return failure.into_response();
    }
    render(&TelemetryPage {
        layout: with_scripts(
            viewer.layout,
            &[
                &DH_COMMON_SCRIPT,
                &SORT_FILTER_TABLE_SCRIPT,
                &TELEMETRY_SCRIPT,
            ],
        ),
        stylesheet: DATA_HEALTH_STYLE.url(),
    })
}

fn refused(error: ServiceError, parts: &Parts) -> Response {
    script_refusal(&Failure::from_service(error, parts))
}

fn bad_request(message: impl Into<String>, parts: &Parts) -> Response {
    script_refusal(&Failure::new(StatusCode::BAD_REQUEST, message, parts))
}

fn answer(status: StatusCode, result: Result<Value, ServiceError>, parts: &Parts) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(error) => refused(error, parts),
    }
}

pub(crate) async fn dashboard(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
) -> Response {
    answer(
        StatusCode::OK,
        gui.service.data_health_dashboard(&viewer.actor).await,
        &parts,
    )
}

pub(crate) async fn sources(State(gui): State<Gui>, viewer: ScriptActor, parts: Parts) -> Response {
    answer(
        StatusCode::OK,
        gui.service.data_health_sources(&viewer.actor).await,
        &parts,
    )
}

pub(crate) async fn senders(State(gui): State<Gui>, viewer: ScriptActor, parts: Parts) -> Response {
    answer(
        StatusCode::OK,
        gui.service.data_health_senders(&viewer.actor).await,
        &parts,
    )
}

pub(crate) async fn history(State(gui): State<Gui>, viewer: ScriptActor, parts: Parts) -> Response {
    answer(
        StatusCode::OK,
        gui.service.data_health_history(&viewer.actor).await,
        &parts,
    )
}

pub(crate) async fn parser_diff(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(Path(id)) = path else {
        return bad_request("that isn't a parser change", &parts);
    };
    match gui
        .service
        .data_health_parser_diff(&viewer.actor, &id)
        .await
    {
        Ok(diff) => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], diff).into_response(),
        Err(error) => refused(error, &parts),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerificationForm {
    kind: String,
    target: String,
}

pub(crate) async fn request_verification(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    body: Result<Json<VerificationForm>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return bad_request("the request wasn't complete", &parts);
    };
    let result = match verification_target(&body.kind, &body.target) {
        Ok((kind, target)) => {
            gui.service
                .data_health_request_verification(&viewer.actor, kind, target)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::ACCEPTED, result, &parts)
}

pub(crate) async fn verification(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    path: Result<Path<Uuid>, PathRejection>,
) -> Response {
    let Ok(Path(id)) = path else {
        return bad_request("that isn't a verification", &parts);
    };
    answer(
        StatusCode::OK,
        gui.service
            .data_health_verification(&viewer.actor, id)
            .await,
        &parts,
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TuningForm {
    kind: String,
    problem_id: String,
    hunt_uuid: String,
}

pub(crate) async fn send_to_tuning(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    body: Result<Json<TuningForm>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return bad_request("the request wasn't complete", &parts);
    };
    let result = match tuning_target(&body.kind, &body.problem_id, &body.hunt_uuid) {
        Ok((kind, problem, hunt)) => {
            gui.service
                .data_health_send_to_tuning(&viewer.actor, kind, problem, hunt)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::CREATED, result, &parts)
}

pub(crate) async fn telemetry_sources(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    query: Result<Query<TelemetrySourcesQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return bad_request("the query isn't one", &parts);
    };
    let result = match query.filter() {
        Ok(filter) => {
            gui.service
                .data_health_telemetry_sources(&viewer.actor, &SIGNATURE_READ, &filter)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::OK, result, &parts)
}

pub(crate) async fn telemetry_source(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    query: Result<Query<TelemetrySourceQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return bad_request("name a source_id", &parts);
    };
    let result = match query.source_id() {
        Ok(id) => {
            gui.service
                .data_health_telemetry_source(&viewer.actor, &SIGNATURE_READ, id)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::OK, result, &parts)
}

pub(crate) async fn field_history(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    query: Result<Query<FieldHistoryQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return bad_request("name a source_id and a field name", &parts);
    };
    let result = match query.checked() {
        Ok((source, name)) => {
            gui.service
                .data_health_field_history(&viewer.actor, &SIGNATURE_READ, source, name)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::OK, result, &parts)
}

pub(crate) async fn search_fields(
    State(gui): State<Gui>,
    viewer: ScriptActor,
    parts: Parts,
    query: Result<Query<FieldSearchQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return bad_request("search with q", &parts);
    };
    let result = match query.checked() {
        Ok((q, limit)) => {
            gui.service
                .data_health_search_fields(&viewer.actor, &SIGNATURE_READ, q, limit)
                .await
        }
        Err(error) => Err(error),
    };
    answer(StatusCode::OK, result, &parts)
}
