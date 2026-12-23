//! The signature tuning queue's pages and forms (PLAN.md 5.17): ace3's `signatures/tuning.html`, its
//! `signatures_tuning.js` and `signature_tuning.js`, and the disposition dialog's tuning parts, over
//! `ace_service`'s `signature_tuning`.
//!
//! - `signatures.tuning` (`signatures/tuning.html`): `GET /signatures/tuning`, under the area's
//!   `signature:read` (`signatures`' docs). With no filter the list is the queue, the open and in-progress
//!   signatures with a live request; the tuning screen's filters are a `GET` form folded into `f`, the
//!   viewer's quick filters are ace3's `Closed` and `All` the first time
//!   (`crate::saved_filters::quick_filters`), and its pages are First and Next links, with the API's exports
//!   beside them.
//! - ace3's requests modal, which its script fills, is a page here: `GET /signatures/tuning/{id}`
//!   (`signatures/tuning_item.html`), the item's counts, what became of it, and its requests 50 a page.
//!   Listing them needs `alert:read` too, as the API's does; without it the page says so, as ace3's does.
//! - Withdraw, a `fetch` of the API's `DELETE` in ace3, is a form: `POST
//!   /signatures/tuning/requests/{id}/withdraw`, a `SignedIn` post past 5.7's same-origin check, through
//!   `Service::withdraw_signature_tuning_request`, which checks `alert:write` and who may withdraw it and
//!   writes the audit row. It goes back to `next`, a path on this site; from the alert page's dialog
//!   (`from_alert`), with `untune` naming the signature and those the page had unchecked already, which
//!   its form carries as hidden `untune` fields, so the page draws each of those rows unchecked, as ace3's
//!   script unchecks them in place, and Set Disposition doesn't request them again. A refusal is a page that says
//!   "Not withdrawn:" and why, ace3's row error.
//! - The alert page's disposition form (`alert.html`) has ace3's dialog's Request signature tuning box and
//!   its list of the alert's signatures (`tuning_rows`), each checked, with its tuning status, the closed
//!   item's comment as the row's tooltip, and Withdraw where the viewer may withdraw this alert's request.
//!   The list's bulk form has the box alone, which requests every signature on the ticked alerts.
//!   `request_tuning` is what Set Disposition does with them.
//!
//! Without a script the box can't follow the disposition chosen: it's always there, unchecked, and says
//! that only a false-positive disposition queues the signatures, which is the server's rule in ace3 too.
//! Times are UTC, where ace3's list shows the viewer's timezone. An item's state can't be changed here:
//! in ace3 too that's the API's, for the engineers who tune.

use ace_service::filters::FilterScreen;
use ace_service::{
    ALERT_READ, AlertSignature, DispositionClass, ServiceError, TuningItem, TuningQuery,
    TuningRequest, TuningState,
};
use askama::Template;
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use crate::Gui;
use crate::list::{all, one, pairs};
use crate::remediation::{FilterField, filter_fields, list_request};
use crate::session::{Failure, SignedIn, SignedInActor, local_path, render, see_other};
use crate::signatures::enter;
use crate::svs::{failed, when, with_query};
use crate::templates::Layout;

/// Items, and an item's requests, on one page.
pub const TUNING_PER_PAGE: u32 = 50;

/// ace3's help under the box when the page lists the alert's signatures.
pub const CHECKED_HELP: &str = "Queues the signatures checked below for tuning, with your comment.";
/// ace3's help under the box when it lists none: the list's bulk form, and an alert with no signature.
pub const EVERY_HELP: &str =
    "Queues every signature that fired on the alert for tuning, with your comment.";

/// An item's page.
pub fn item_href(id: i64) -> String {
    format!("/signatures/tuning/{id}")
}

/// Where a request's Withdraw posts.
pub fn withdraw_action(request: i64) -> String {
    format!("/signatures/tuning/requests/{request}/withdraw")
}

/// A state as the pages word it, `in progress` for `in_progress`.
fn state_text(state: TuningState) -> String {
    state.as_str().replace('_', " ")
}

fn state_class(state: TuningState) -> &'static str {
    match state {
        TuningState::Open => "info",
        TuningState::InProgress => "warning",
        TuningState::Tuned => "success",
        TuningState::Declined => "secondary",
    }
}

// ---- the alert page's dialog ----

/// One of the alert's signatures in its disposition form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningSignatureRow {
    pub uuid: String,
    pub description: String,
    pub family: String,
    /// Where it stands in the queue (`AlertTuningStatus::text`), empty when it was never queued.
    pub status: String,
    /// The closed item's comment, the row's tooltip.
    pub title: Option<String>,
    /// Each row starts checked, but one whose request was just withdrawn.
    pub checked: bool,
    /// Where Withdraw posts, for a request the viewer may withdraw.
    pub withdraw: Option<String>,
}

/// The alert's signatures as its form lists them; `untune` names those whose request was just withdrawn.
pub fn tuning_rows(signatures: &[AlertSignature], untune: &[String]) -> Vec<TuningSignatureRow> {
    signatures
        .iter()
        .map(|signature| {
            let status = signature.status.as_ref();
            TuningSignatureRow {
                uuid: signature.signature_uuid.clone(),
                description: signature.description.clone(),
                family: signature.family.clone().unwrap_or_default(),
                status: status.map(|status| status.text()).unwrap_or_default(),
                title: status
                    .and_then(|status| status.resolution_comment.clone())
                    .filter(|comment| !comment.is_empty()),
                checked: !untune.contains(&signature.signature_uuid),
                withdraw: status
                    .filter(|status| status.can_withdraw)
                    .and_then(|status| status.request)
                    .map(withdraw_action),
            }
        })
        .collect()
}

/// The `untune` values of an alert page's query.
pub fn untuned(query: Option<&str>) -> Vec<String> {
    all(&pairs(query.unwrap_or("").as_bytes()), "untune")
}

/// What Set Disposition does with the form's Request signature tuning, after the disposition was set on
/// `alerts`, and the line the answer shows (ace3's flash). The form's checked signatures are the request
/// when it listed them (`tune_listed`); otherwise every signature on each alert is. A failure leaves the
/// dispositions set, so it's logged at ERROR with the alerts and said, not returned.
pub(crate) async fn request_tuning(
    gui: &Gui,
    viewer: &SignedIn,
    disposition: &str,
    alerts: &[Uuid],
    comment: Option<&str>,
    form: &[(String, String)],
) -> Option<String> {
    let fp = gui.service.dispositions().class(disposition) == Some(DispositionClass::Fp);
    if one(form, "request_signature_tuning").is_none() || alerts.is_empty() || !fp {
        return None;
    }
    let checked = one(form, "tune_listed")
        .is_some()
        .then(|| all(form, "tune_signature"));
    if checked.as_ref().is_some_and(Vec::is_empty) {
        return Some("no signatures were checked, so none were queued for tuning".to_owned());
    }
    let actor = &viewer.actor;
    match gui
        .service
        .request_signature_tuning(actor, alerts, comment, checked.as_deref())
        .await
    {
        Ok(requested) => {
            let mut message = format!(
                "queued {} signatures for tuning",
                requested.signatures.len()
            );
            if !requested.alerts_without_detections.is_empty() {
                let bare: Vec<String> = requested
                    .alerts_without_detections
                    .iter()
                    .map(Uuid::to_string)
                    .collect();
                message.push_str(&format!("; no signatures to tune on {}", bare.join(", ")));
            }
            Some(message)
        }
        Err(error) => {
            let alert_uuids: Vec<String> = alerts.iter().map(Uuid::to_string).collect();
            tracing::error!(
                %actor,
                alert_uuids = %alert_uuids.join(","),
                error = &error as &dyn std::error::Error,
                "the disposition was set, but the signature tuning request for alerts {} wasn't saved",
                alert_uuids.join(","),
            );
            Some(
                "the disposition was set, but the signature tuning request was not saved (review error logs)"
                    .to_owned(),
            )
        }
    }
}

/// The fields that ask for tuning, which the form taking the alerts left alone sends again.
pub fn tuning_fields(form: &[(String, String)]) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    for name in ["request_signature_tuning", "tune_listed"] {
        if let Some(value) = one(form, name) {
            fields.push((name, value.to_owned()));
        }
    }
    fields.extend(
        all(form, "tune_signature")
            .into_iter()
            .map(|signature| ("tune_signature", signature)),
    );
    fields
}

// ---- the list ----

/// One item in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningRow {
    pub href: String,
    pub signature: String,
    pub family: String,
    pub state: String,
    pub state_class: &'static str,
    pub live: i64,
    pub total: i64,
    pub last_requested: String,
    pub closed: String,
    pub version: String,
    pub comment: String,
}

pub fn tuning_row(item: &TuningItem) -> TuningRow {
    TuningRow {
        href: item_href(item.id),
        signature: item.signature_uuid.clone(),
        family: item.signature_family.clone().unwrap_or_default(),
        state: state_text(item.state),
        state_class: state_class(item.state),
        live: item.live_requests,
        total: item.total_requests,
        last_requested: when(item.last_requested_at),
        closed: item.closed_at.map(when).unwrap_or_default(),
        version: item.resolution_version.clone().unwrap_or_default(),
        comment: item.resolution_comment.clone().unwrap_or_default(),
    }
}

/// `/signatures/tuning`'s content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningListView {
    pub fields: Vec<FilterField>,
    /// The filters as a share link's query, which the pages carry.
    pub filters: Vec<String>,
    pub rows: Vec<TuningRow>,
    pub first: Option<String>,
    pub next: Option<String>,
    pub csv: String,
    pub ndjson: String,
}

pub fn tuning_list_view(
    query: &TuningQuery,
    filters: Vec<String>,
    items: &[TuningItem],
    cursor: Option<&str>,
    next: Option<&str>,
) -> TuningListView {
    let base: Vec<(&str, String)> = filters.iter().map(|f| ("f", f.clone())).collect();
    let page = |cursor: Option<&str>| {
        let mut pairs = base.clone();
        if let Some(cursor) = cursor {
            pairs.push(("cursor", cursor.to_owned()));
        }
        with_query("/signatures/tuning", &pairs)
    };
    TuningListView {
        fields: filter_fields(FilterScreen::SignatureTuning, &query.filters),
        rows: items.iter().map(tuning_row).collect(),
        first: cursor.map(|_| page(None)),
        next: next.map(|next| page(Some(next))),
        csv: with_query("/api/signature-tuning/v1/items/export/csv", &base),
        ndjson: with_query("/api/signature-tuning/v1/items/export/ndjson", &base),
        filters,
    }
}

#[derive(Debug, Template)]
#[template(path = "signatures/tuning.html")]
pub struct TuningListPage {
    pub layout: Layout,
    /// The viewer's quick filters on this screen and the form that saves its filter.
    pub quick: crate::saved_filters::QuickBar,
    pub view: TuningListView,
}

// ---- an item ----

/// One request on an item's page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRow {
    pub alert: String,
    pub alert_href: String,
    pub version: String,
    /// The requester, `a deleted user` once they're gone, as ace3 says.
    pub requested_by: String,
    pub requested_at: String,
    pub comment: String,
    pub live: bool,
    /// Where Withdraw posts, for a request the viewer may withdraw.
    pub withdraw: Option<String>,
}

pub fn request_row(request: &TuningRequest) -> RequestRow {
    let (alert, alert_href) = match request.alert {
        Some(alert) => (alert.to_string(), format!("/alerts/{alert}")),
        None => (
            format!(
                "monitor {}: {}",
                request.monitor.as_deref().unwrap_or(""),
                request.monitor_reference.as_deref().unwrap_or("")
            ),
            String::new(),
        ),
    };
    RequestRow {
        alert,
        alert_href,
        version: request.signature_version.clone().unwrap_or_default(),
        requested_by: request
            .requested_by
            .clone()
            .unwrap_or_else(|| "a deleted user".to_owned()),
        requested_at: when(request.requested_at),
        comment: request.comment.clone().unwrap_or_default(),
        live: request.live,
        withdraw: request.can_withdraw.then(|| withdraw_action(request.id)),
    }
}

/// `/signatures/tuning/{id}`'s content: ace3's requests modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningItemView {
    pub href: String,
    pub signature: String,
    pub family: String,
    pub state: String,
    pub state_class: &'static str,
    /// `2 live of 3`.
    pub requests: String,
    /// The versions requested, `v1, v2`.
    pub versions: String,
    pub opened: String,
    pub last_requested: String,
    /// When, and by whom when that's known: `2026-11-05 12:00:00 UTC by tuner`.
    pub closed: Option<String>,
    pub version: Option<String>,
    pub comment: Option<String>,
    /// None without `alert:read`, which listing them needs.
    pub rows: Option<Vec<RequestRow>>,
    pub first: Option<String>,
    pub next: Option<String>,
}

pub fn tuning_item_view(
    item: &TuningItem,
    requests: Option<&[TuningRequest]>,
    cursor: Option<&str>,
    next: Option<&str>,
) -> TuningItemView {
    let href = item_href(item.id);
    let page = |cursor: Option<&str>| match cursor {
        Some(cursor) => with_query(&href, &[("cursor", cursor.to_owned())]),
        None => href.clone(),
    };
    TuningItemView {
        signature: item.signature_uuid.clone(),
        family: item.signature_family.clone().unwrap_or_default(),
        state: state_text(item.state),
        state_class: state_class(item.state),
        requests: format!("{} live of {}", item.live_requests, item.total_requests),
        versions: item.versions.join(", "),
        opened: when(item.opened_at),
        last_requested: when(item.last_requested_at),
        closed: item.closed_at.map(|closed| match &item.closed_by {
            Some(by) => format!("{} by {by}", when(closed)),
            None => when(closed),
        }),
        version: item.resolution_version.clone(),
        comment: item.resolution_comment.clone(),
        rows: requests.map(|requests| requests.iter().map(request_row).collect()),
        first: requests.and(cursor).map(|_| page(None)),
        next: requests.and(next).map(|next| page(Some(next))),
        href,
    }
}

#[derive(Debug, Template)]
#[template(path = "signatures/tuning_item.html")]
pub struct TuningItemPage {
    pub layout: Layout,
    pub view: TuningItemView,
}

// ---- the handlers ----

/// `GET /signatures/tuning`.
pub(crate) async fn tuning(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    raw: RawQuery,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts).await {
        return failure.into_response();
    }
    let screen = FilterScreen::SignatureTuning;
    let request = match list_request(screen, raw.0.as_deref()) {
        Ok(request) => request,
        Err(error) => return failed(error, &parts),
    };
    let filters = ace_service::filters::encode(screen, &request.filters).unwrap_or_default();
    if request.folded {
        let pairs: Vec<(&str, String)> = filters.iter().map(|f| ("f", f.clone())).collect();
        return see_other(&with_query("/signatures/tuning", &pairs), None);
    }
    let form = pairs(raw.0.as_deref().unwrap_or("").as_bytes());
    let cursor = one(&form, "cursor").filter(|c| !c.is_empty());
    let query = TuningQuery {
        filters: request.filters.clone(),
        ..TuningQuery::default()
    };
    match gui
        .service
        .signature_tuning_items(&viewer.actor, &query, cursor, Some(TUNING_PER_PAGE))
        .await
    {
        Ok(page) => render(&TuningListPage {
            quick: crate::saved_filters::quick_filters(
                &gui,
                &viewer,
                screen,
                "/signatures/tuning",
                &filters,
            )
            .await,
            layout: viewer.layout,
            view: tuning_list_view(
                &query,
                filters,
                &page.items,
                cursor,
                page.next_cursor.as_deref(),
            ),
        }),
        Err(error) => failed(error, &parts),
    }
}

/// `GET /signatures/tuning/{id}`.
pub(crate) async fn item(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts).await {
        return failure.into_response();
    }
    let Some(id) = path.ok().and_then(|Path(text)| text.parse::<i64>().ok()) else {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "A tuning item is named by its number.",
            &parts,
        )
        .into_response();
    };
    let form = pairs(parts.uri.query().unwrap_or("").as_bytes());
    let cursor = one(&form, "cursor").filter(|c| !c.is_empty());
    let actor = &viewer.actor;
    let read = async {
        let item = gui.service.signature_tuning_item(actor, id).await?;
        // the requests need alert:read too, which the page checks first so a viewer without it reads
        // the counts and a note, as ace3's does, and the gate logs no denial
        let page = if gui.service.allowed(actor, &ALERT_READ).await? {
            Some(
                gui.service
                    .signature_tuning_requests(actor, id, cursor, Some(TUNING_PER_PAGE))
                    .await?,
            )
        } else {
            None
        };
        Ok::<_, ServiceError>(tuning_item_view(
            &item,
            page.as_ref().map(|page| page.requests.as_slice()),
            cursor,
            page.as_ref().and_then(|page| page.next_cursor.as_deref()),
        ))
    };
    match read.await {
        Ok(view) => render(&TuningItemPage {
            layout: viewer.layout,
            view,
        }),
        Err(error) => failed(error, &parts),
    }
}

/// `POST /signatures/tuning/requests/{id}/withdraw`.
pub(crate) async fn withdraw(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Some(id) = path.ok().and_then(|Path(text)| text.parse::<i64>().ok()) else {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "A tuning request is named by its number.",
            &parts,
        )
        .into_response();
    };
    let form = pairs(&body);
    match gui
        .service
        .withdraw_signature_tuning_request(&viewer.actor, id)
        .await
    {
        Ok((item, withdrawal)) => {
            let next = one(&form, "next")
                .and_then(local_path)
                .map(str::to_owned)
                .unwrap_or_else(|| item_href(item.id));
            if one(&form, "from_alert").is_some() {
                // the rows the page had unchecked already, which its form carries, and this one
                let mut untune = all(&form, "untune");
                if !untune.contains(&withdrawal.signature_uuid) {
                    untune.push(withdrawal.signature_uuid);
                }
                let pairs: Vec<(&str, String)> =
                    untune.into_iter().map(|uuid| ("untune", uuid)).collect();
                let query = with_query("", &pairs);
                let separator = if next.contains('?') { '&' } else { '?' };
                see_other(
                    &format!("{next}{separator}{}", query.trim_start_matches('?')),
                    None,
                )
            } else {
                see_other(&next, None)
            }
        }
        Err(error) => {
            let failure = Failure::from_service(error, &parts);
            Failure::new(
                failure.status(),
                format!("Not withdrawn: {}", failure.message()),
                &parts,
            )
            .into_response()
        }
    }
}
