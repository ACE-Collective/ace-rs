//! Adding an observable to an existing alert from the GUI (issue #61): ace3's Add Observable form
//! (`app/analysis/views/edit/observable.py`, `POST /add_observable`, under `alert:write`) on the
//! alert page, and bulk Add Observable on the alert list (`POST /alerts/observables`).
//!
//! - `POST /alerts/{id}/observables` reads type, value, optional UTC time, and optional directives,
//!   calls `Service::add_observable`, and redirects to `/alerts/{id}?tree=full#o<id>`.
//! - `POST /alerts/observables` adds one observable to the ticked alerts through
//!   `Service::bulk_add_observable`, returning to `next` when all succeed or showing a summary page
//!   when any alert was missing or frozen.
//!
//! No inline script is used, preserving the GUI's CSP.

use ace_results::ObservableKind;
use ace_service::{AddObservable, BulkObservableFailure, DirectiveList};
use askama::Template;
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, NaiveDateTime, Utc};
use uuid::Uuid;

use crate::Gui;
use crate::list::{MAX_BULK, all, one, pairs};
use crate::session::{Failure, SignedInActor, local_path, render, see_other};
use crate::templates::Layout;

/// The largest add-observable form: `MAX_BULK` alert ids plus observable value and directives.
pub(crate) const MAX_ADD_OBSERVABLE_FORM_BYTES: usize =
    crate::list::MAX_BULK_FORM_BYTES + 64 * 1024;

/// Choices drawn by the Add Observable form on the alert page and the alert list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddObservableForm {
    /// Where the form posts (`/alerts/{id}/observables` on an alert page, `/alerts/observables` on
    /// the alert list).
    pub action: String,
    /// Non-deprecated observable types known to this process, in name order.
    pub types: Vec<String>,
    /// Analyst-selectable directives `(name, description)`.
    pub directives: Vec<(&'static str, &'static str)>,
}

impl AddObservableForm {
    /// Builds the form choices for one alert page from the binary's installed types and directives.
    pub fn for_alert(gui: &Gui, id: Uuid) -> Self {
        Self::new(
            format!("/alerts/{id}/observables"),
            gui.service.directives(),
        )
    }

    /// Builds the form choices for the alert list's bulk form.
    pub fn for_bulk(gui: &Gui) -> Self {
        Self::new("/alerts/observables".to_owned(), gui.service.directives())
    }

    /// Builds the form choices from a directive list directly (for view tests without a `Gui`).
    pub fn new(action: String, directives: &DirectiveList) -> Self {
        AddObservableForm {
            action,
            types: ObservableKind::all()
                .iter()
                .filter(|kind| !kind.is_deprecated() && !kind.is_subtype_of(ObservableKind::File))
                .map(ToString::to_string)
                .collect(),
            directives: directives
                .iter()
                .map(|directive| (directive.name, directive.description))
                .collect(),
        }
    }
}

/// What bulk Add Observable did when some ticked alerts could not be changed (missing or frozen).
#[derive(Debug, Template)]
#[template(path = "bulk_observables.html")]
pub struct BulkObservablesPage {
    pub layout: Layout,
    pub kind: String,
    pub value: String,
    pub added: Vec<Uuid>,
    pub failed: Vec<BulkObservableFailure>,
    pub next: String,
}

/// Parses an optional UTC timestamp from a form input. Accepts blank (None), RFC 3339, HTML
/// `datetime-local` (`YYYY-MM-DDTHH:MM[:SS]`), and ace3's `YYYY-MM-DD HH:MM[:SS]`.
pub fn parse_utc_time(raw: &str) -> Result<Option<DateTime<Utc>>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(text) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(text, fmt) {
            return Ok(Some(naive.and_utc()));
        }
    }
    let shown: String = text.chars().take(64).collect();
    Err(format!(
        "Time {shown:?} isn't a UTC date and time (expected YYYY-MM-DD HH:MM:SS or YYYY-MM-DDTHH:MM:SS)."
    ))
}

fn read_input(form: &[(String, String)]) -> Result<AddObservable, String> {
    let kind = one(form, "type").unwrap_or("").trim().to_owned();
    let value = one(form, "value").unwrap_or("").to_owned();
    let time = parse_utc_time(one(form, "time").unwrap_or(""))?;
    let directives = all(form, "directive");
    Ok(AddObservable {
        kind,
        value,
        time,
        directives,
    })
}

/// `POST /alerts/{id}/observables`: adds an observable to one alert and redirects to it in the
/// full analysis tree.
pub(crate) async fn add(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Some(id) = path.ok().and_then(|Path(raw)| raw.parse::<Uuid>().ok()) else {
        return Failure::new(StatusCode::NOT_FOUND, "There's no such alert.", &parts)
            .into_response();
    };
    let form = pairs(&body);
    let input = match read_input(&form) {
        Ok(input) => input,
        Err(why) => return Failure::new(StatusCode::BAD_REQUEST, why, &parts).into_response(),
    };
    match gui.service.add_observable(&viewer.actor, id, &input).await {
        Ok(added) => see_other(&format!("/alerts/{id}?tree=full#o{}", added.id), None),
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}

/// `POST /alerts/observables`: adds one observable to the ticked alerts on the alert list.
pub(crate) async fn bulk(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    body: Bytes,
) -> Response {
    let form = pairs(&body);
    let next = one(&form, "next")
        .and_then(local_path)
        .unwrap_or("/")
        .to_owned();
    let raw = all(&form, "alert");
    if raw.is_empty() {
        return Failure::new(StatusCode::BAD_REQUEST, "No alerts were ticked.", &parts)
            .into_response();
    }
    if raw.len() > MAX_BULK {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            format!("At most {MAX_BULK} alerts can be updated at once."),
            &parts,
        )
        .into_response();
    }
    let Ok(ids) = raw
        .iter()
        .map(|id| id.parse::<Uuid>())
        .collect::<Result<Vec<_>, _>>()
    else {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "An alert is named by its id.",
            &parts,
        )
        .into_response();
    };
    let input = match read_input(&form) {
        Ok(input) => input,
        Err(why) => return Failure::new(StatusCode::BAD_REQUEST, why, &parts).into_response(),
    };
    match gui
        .service
        .bulk_add_observable(&viewer.actor, &ids, &input)
        .await
    {
        Ok(done) if done.failed.is_empty() => see_other(&next, None),
        Ok(done) => {
            let layout = viewer.layout(&gui, &parts).await;
            render(&BulkObservablesPage {
                layout,
                kind: input.kind,
                value: input.value,
                added: done.added.into_iter().map(|entry| entry.alert).collect(),
                failed: done.failed,
                next,
            })
        }
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}
