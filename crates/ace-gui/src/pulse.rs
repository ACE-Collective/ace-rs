//! Pulse orders the alerts on the current page by event time. The service's
//! keyset still determines which alerts belong to the page.
use std::sync::LazyLock;

use askama::Template;
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{StatusCode, request::Parts},
};
use chrono::{DateTime, Utc};

use crate::list::{AlertList, ListView};
use crate::session::{Failure, SignedInActor, request_parts};
use crate::workspace::{Queue, Workspace};
use crate::{Asset, Gui, templates::Layout};

pub(crate) const WORKSPACE: Workspace = Workspace {
    id: "pulse",
    name: "Pulse",
    version: 1,
    stylesheet: Some(&STYLE),
    queue: Some(Queue {
        selection: false,
        page: |page| {
            Pulse {
                session: &page.pulse_session,
                layout: &page.layout,
                view: &page.view,
                list: &page.list,
            }
            .render()
        },
        refresh: |fragment| {
            PulseList {
                list: &fragment.list,
            }
            .render()
        },
    }),
    preview: None,
    investigation: None,
};

static STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "pulse",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/pulse.css")
        )
        .as_bytes(),
    )
});

#[derive(Template)]
#[template(path = "pulse.html")]
struct Pulse<'a> {
    session: &'a str,
    layout: &'a Layout,
    view: &'a ListView,
    list: &'a AlertList,
}

#[derive(Template)]
#[template(path = "pulse_list.html")]
struct PulseList<'a> {
    list: &'a AlertList,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Event {
    pub at: DateTime<Utc>,
    pub source: &'static str,
    pub queue: String,
}

pub(crate) fn populate(page: &ace_service::AlertPage, list: &mut AlertList) {
    for (row, alert) in list.rows.iter_mut().zip(&page.alerts) {
        row.pulse = Some(Event {
            at: alert.event_time.unwrap_or(alert.created_at),
            source: label(&alert.event_time_source),
            queue: alert.queue.clone(),
        });
    }
    list.rows
        .sort_by_key(|row| (std::cmp::Reverse(row.pulse.as_ref().map(|e| e.at)), row.id));
}

fn label(source: &str) -> &'static str {
    match source {
        "arrival" => "Alert created",
        "detection" => "Detection",
        "event" => "Event",
        "query_time" => "Query (fallback)",
        "now" => "Collection (fallback)",
        _ => "Created (fallback)",
    }
}

// A login replaces the session cookie. A tab left open across that change
// cannot preview or copy its old pins with the next user's grants.
pub(crate) fn session_key(gui: &Gui, parts: &Parts) -> String {
    use sha2::{Digest, Sha256};
    let cookie = ace_service::SessionCookie::new(gui.transport);
    request_parts(parts, gui)
        .cookie
        .and_then(|value| cookie.read(value))
        .map(|token| {
            hex::encode(
                Sha256::new()
                    .chain_update(b"pulse:")
                    .chain_update(token)
                    .finalize(),
            )
        })
        .unwrap_or_default()
}

pub(crate) async fn sequence(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    body: Bytes,
) -> Result<Json<Vec<serde_json::Value>>, StatusCode> {
    let actor = &viewer.actor;
    let Some(_place) = gui.previews.admit(actor) else {
        tracing::warn!(%actor, "too many simultaneous previews for a sequence");
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let form = crate::list::pairs(&body);
    let key = session_key(&gui, &parts);
    if key.is_empty()
        || crate::list::one(&form, "session") != Some(key.as_str())
        || gui
            .service
            .workspace_stage(actor, WORKSPACE.id)
            .await
            .is_none()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let ids = crate::list::all(&form, "alert")
        .iter()
        .map(|id| id.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let events = gui
        .service
        .alert_sequence(actor, &ids)
        .await
        .map_err(|error| {
            let span = tracing::error_span!("pulse_sequence", %actor, alerts = ?ids);
            span.in_scope(|| Failure::from_service(error, &parts).status())
        })?;
    Ok(Json(
        events
            .into_iter()
            .map(|event| {
                let mut href = format!("/alerts/{}", event.alert);
                if let Some(id) = event.detection {
                    href.push_str(&format!("#d{id}"));
                }
                serde_json::json!({
                    "alert": event.alert,
                    "href": href,
                    "at": event.at,
                    "source": label(&event.source),
                    "text": event.text,
                })
            })
            .collect(),
    ))
}
