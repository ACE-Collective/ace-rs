//! A disposition starts with a review. Without JavaScript the same form gets its own page.

use ace_service::EventRef;
use askama::Template;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::Gui;
use crate::list::one;
use crate::session::{Failure, SignedIn, render};
use crate::templates::Layout;

pub(crate) struct Target {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) current: Option<String>,
    pub(crate) version: String,
}

#[derive(Default)]
pub(crate) struct Review {
    pub(crate) pin_days: Option<String>,
    pub(crate) evidence: Option<String>,
    pub(crate) disposition: String,
    pub(crate) targets: Vec<Target>,
    pub(crate) comment: String,
    pub(crate) take_owned: String,
    pub(crate) tuning_fields: Vec<(&'static str, String)>,
    pub(crate) next: String,
}

impl Review {
    // Older writers ignore evidence fields. They must reject this POST even
    // if an open tab submits the form after a rollback.
    pub(crate) fn action(&self, layout: &Layout) -> &'static str {
        if self.pin_days.is_some() {
            return "/alerts/disposition/recognition/pin";
        }
        if self.evidence.is_some()
            || layout
                .renderer
                .is_some_and(|renderer| renderer.id == crate::workspace::RECOGNITION)
        {
            "/alerts/disposition/recognition"
        } else {
            "/alerts/disposition/review"
        }
    }
}

#[derive(Template)]
#[template(path = "disposition.html")]
struct ReviewPage {
    layout: Layout,
    review: Review,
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
    let event = next
        .strip_prefix("/events/")
        .and_then(|id| EventRef::parse(id).ok());
    let mut alerts = match gui
        .service
        .disposition_targets(&viewer.actor, &ids, event)
        .await
    {
        Ok(alerts) => alerts
            .into_iter()
            .map(|alert| (alert.id, alert))
            .collect::<std::collections::HashMap<_, _>>(),
        Err(error) => {
            return tracing::error_span!("disposition_review", actor = %viewer.actor, alerts = ?ids, ?event)
                .in_scope(|| Failure::from_service(error, parts))
                .into_response();
        }
    };
    let targets = raw
        .into_iter()
        .map(|raw| {
            raw.parse::<Uuid>()
                .ok()
                .and_then(|id| alerts.remove(&id))
                .map(|alert| Target {
                    version: ace_service::disposition_version(
                        alert.id,
                        alert.disposition.as_deref(),
                        alert.dispositioned_at,
                    ),
                    id: alert.id.to_string(),
                    title: alert.title,
                    current: Some(alert.disposition.unwrap_or_else(|| "OPEN".to_owned())),
                })
                .unwrap_or_else(|| Target {
                    version: format!("{raw}:missing"),
                    id: raw,
                    title: "Alert unavailable".to_owned(),
                    current: None,
                })
        })
        .collect();
    let mut layout = viewer.layout;
    layout.scripts.push(crate::assets::DISPOSITION_SCRIPT.url());
    if !next.starts_with("/events/") {
        gui.measure_reviews(&mut layout);
    }
    render(&ReviewPage {
        layout,
        review: Review {
            pin_days: one(form, "pin").map(str::to_owned),
            evidence: one(form, "evidence").map(str::to_owned),
            disposition,
            targets,
            next,
            comment: one(form, "comment").unwrap_or_default().to_owned(),
            take_owned: one(form, "take_owned").unwrap_or_default().to_owned(),
            tuning_fields: crate::signature_tuning::tuning_fields(form),
        },
    })
}
