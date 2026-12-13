//! A disposition starts with a review. Without JavaScript the same form gets its own page.

use ace_service::{Actor, EventRef, ServiceError};
use askama::Template;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::Gui;
use crate::list::one;
use crate::session::{Failure, SignedIn, render};
use crate::templates::Layout;

#[derive(Default)]
pub(crate) struct Review {
    pub(crate) disposition: String,
    pub(crate) targets: Vec<(String, String, String)>,
    pub(crate) comment: String,
    pub(crate) take_owned: String,
    pub(crate) tuning_fields: Vec<(&'static str, String)>,
    pub(crate) next: String,
}

#[derive(Template)]
#[template(path = "disposition.html")]
struct ReviewPage {
    layout: Layout,
    review: Review,
}

async fn targets(
    gui: &Gui,
    actor: &Actor,
    ids: &[Uuid],
    next: &str,
) -> Result<std::collections::HashMap<Uuid, (String, String)>, ServiceError> {
    let target = |id, title, disposition: Option<String>, at| {
        let version = ace_service::disposition_version(id, disposition.as_deref(), at);
        (id, (title, version))
    };
    // An event reader can see the titles on that event even without alert:read.
    if let Some(event) = next
        .strip_prefix("/events/")
        .and_then(|id| EventRef::parse(id).ok())
    {
        let event = gui.service.event(actor, event).await?;
        return Ok(event
            .alerts
            .into_iter()
            .map(|a| target(a.id, a.title, a.disposition, a.dispositioned_at))
            .collect());
    }
    let alerts = gui.service.disposition_targets(actor, ids).await?;
    Ok(alerts
        .into_values()
        .map(|a| target(a.id, a.title, a.disposition, a.dispositioned_at))
        .collect())
}

pub(crate) async fn review(
    gui: &Gui,
    viewer: SignedIn,
    form: &[(String, String)],
    parts: &Parts,
    disposition: String,
    raw: Vec<String>,
    next: String,
) -> Response {
    let ids = raw
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect::<Vec<_>>();
    let mut alerts = match targets(gui, &viewer.actor, &ids, &next).await {
        Ok(targets) => targets,
        Err(error) => return Failure::from_service(error, parts).into_response(),
    };
    let targets = raw
        .into_iter()
        .map(|raw| {
            let (title, version) = raw
                .parse::<Uuid>()
                .ok()
                .and_then(|id| alerts.remove(&id))
                .unwrap_or_else(|| ("Alert unavailable".to_owned(), format!("{raw}:missing")));
            (raw, title, version)
        })
        .collect();
    let mut layout = viewer.layout;
    layout.scripts.push(crate::assets::DISPOSITION_SCRIPT.url());
    render(&ReviewPage {
        layout,
        review: Review {
            disposition,
            targets,
            next,
            comment: one(form, "comment").unwrap_or_default().to_owned(),
            take_owned: one(form, "take_owned").unwrap_or_default().to_owned(),
            tuning_fields: crate::signature_tuning::tuning_fields(form),
        },
    })
}
