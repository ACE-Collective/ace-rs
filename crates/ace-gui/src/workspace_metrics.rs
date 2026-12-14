//! Deliberate interactions only. A page load or refresh never calls this handler.

use std::time::Duration;

use ace_service::{
    Actor, ServiceError,
    workspace_metrics::{Event, HistoryVisibility, Interaction, Presentation, Timing},
};
use axum::{
    Json,
    extract::{RawQuery, State, rejection::JsonRejection},
    http::StatusCode,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{Gui, session::SignedInActor, workspace::Workspace};

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Screen {
    #[serde(skip)]
    Shell,
    Queue,
    Preview,
    Investigation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Uuid,
    kind: Interaction,
    timing: Option<Timing>,
    history: Option<HistoryVisibility>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Batch {
    version: u8,
    workspace_version: Option<u32>,
    review_id: Uuid,
    screen: Screen,
    alert: Option<Uuid>,
    events: Vec<Input>,
}

pub(crate) async fn interactions(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    RawQuery(query): RawQuery,
    payload: Result<Json<Batch>, JsonRejection>,
) -> StatusCode {
    if !gui.service.workspace_metrics_enabled() {
        return StatusCode::NOT_FOUND;
    }
    let Json(batch) = match payload {
        Ok(parsed) => parsed,
        Err(error) => return error.status(),
    };
    if batch.version != 1
        || !(1..=32).contains(&batch.events.len())
        || !random_id(batch.review_id)
        || batch.events.iter().any(|e| !random_id(e.id))
        || (batch.alert.is_none() && !matches!(batch.screen, Screen::Queue))
    {
        return StatusCode::BAD_REQUEST;
    }
    let pairs = crate::list::pairs(query.unwrap_or_default().as_bytes());
    // The tab can outlive a preference change. A missing or retired trial
    // must not silently count as use of a different workspace.
    let workspace = match pairs.as_slice() {
        [] if gui.workspaces.enabled.len() == 1 => gui.workspaces.default,
        [(key, id)] if key == "workspace" => {
            let Some(workspace) = gui.workspaces.find(id) else {
                return StatusCode::BAD_REQUEST;
            };
            workspace
        }
        _ => return StatusCode::BAD_REQUEST,
    };
    let mut events = Vec::with_capacity(batch.events.len());
    for event in batch.events {
        events.push(match event.history {
            Some(history) => {
                let (
                    Screen::Preview,
                    Some(alert),
                    Interaction::Exposure,
                    crate::workspace::RECOGNITION,
                ) = (batch.screen, batch.alert, event.kind, workspace.id)
                else {
                    return StatusCode::BAD_REQUEST;
                };
                Event::history_exposure(event.id, alert, event.timing, history)
            }
            None => Event::timed(event.id, batch.alert, event.kind, event.timing),
        });
    }
    gui.record_metrics(
        &viewer.actor,
        workspace,
        batch.workspace_version,
        batch.screen,
        batch.review_id,
        &events,
    )
    .await
}

pub(crate) fn random_id(id: Uuid) -> bool {
    id.get_version() == Some(uuid::Version::Random) && id.get_variant() == uuid::Variant::RFC4122
}

impl Gui {
    pub(crate) fn measure_reviews(&self, layout: &mut crate::templates::Layout) {
        if self.service.workspace_metrics_enabled() {
            layout.scripts.push(crate::assets::REVIEW_SCRIPT.url());
        }
    }

    pub(crate) async fn record_metrics(
        &self,
        actor: &Actor,
        workspace: &'static Workspace,
        page_version: Option<u32>,
        screen: Screen,
        review: Uuid,
        events: &[Event],
    ) -> StatusCode {
        let dropped = events.len();
        // The first Workbench and Recognition pages sent no version.
        let versioned = crate::workspace::REGISTERED
            .iter()
            .any(|entry| entry.id == workspace.id);
        if page_version.map_or(versioned, |v| v != workspace.version) {
            tracing::warn!(
                dropped,
                workspace = workspace.id,
                ?page_version,
                current = workspace.version,
                "dropping measurements from a stale workspace page"
            );
            return StatusCode::BAD_REQUEST;
        }
        let Some(_place) = self.metric_writes.admit(actor) else {
            tracing::error!(dropped, "workspace metrics busy");
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let (screen, renderer) = match screen {
            Screen::Shell => ("shell", &crate::workspace::CLASSIC),
            Screen::Queue => ("queue", workspace.queue().0),
            Screen::Investigation => ("investigation", workspace.investigation().0),
            Screen::Preview => ("preview", workspace.preview().0),
        };
        let page = Presentation {
            workspace: workspace.id,
            workspace_version: workspace.version,
            is_default: self.workspaces.default.id == workspace.id,
            screen,
            renderer: renderer.id,
            renderer_version: renderer.version,
        };
        let write = self
            .service
            .record_workspace_events(actor, page, review, events);
        match tokio::time::timeout(Duration::from_millis(300), write).await {
            Ok(Ok(())) => return StatusCode::NO_CONTENT,
            Ok(Err(ServiceError::InvalidRequest(_))) => return StatusCode::BAD_REQUEST,
            Ok(Err(ServiceError::PermissionDenied { .. })) => return StatusCode::FORBIDDEN,
            // The service logged the failing operation without the rejected row.
            Ok(Err(_)) => return StatusCode::SERVICE_UNAVAILABLE,
            Err(_) => tracing::error!(dropped, "workspace metrics storage timed out"),
        }
        StatusCode::SERVICE_UNAVAILABLE
    }
}
