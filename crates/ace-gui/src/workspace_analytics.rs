//! Only released rows reach the page. Filtering never changes a denominator.
use crate::{
    Gui,
    session::{Failure, SignedIn, render},
    templates::Layout,
};
use ace_service::workspace_metrics::analytics::{Group, MIN_ANALYSTS, Report};
use askama::Template;
use axum::{
    extract::{Query, State, rejection::QueryRejection},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const PAGE: &str = "/admin/workspace-analytics";

#[derive(Template)]
#[template(path = "admin/workspace_analytics.html")]
struct Page {
    layout: Layout,
    report: Option<Report>,
    fields: Vec<Field>,
    tables: Vec<Table>,
}

struct Field {
    name: &'static str,
    label: &'static str,
    choices: BTreeSet<String>,
    selected: String,
}

// "workspace" selects the renderer for this tab, even on a shared page.
const FILTERS: [(&str, &str); 6] = [
    ("layout", "Workspace"),
    ("version", "Version"),
    ("default", "Site default"),
    ("alert", "Alert type"),
    ("queue", "Queue class"),
    ("work", "Work"),
];

fn dimensions(group: &Group) -> [String; 6] {
    [
        group.workspace.clone(),
        group.version.to_string(),
        if group.is_default { "yes" } else { "no" }.into(),
        group.alert_type.clone(),
        group.queue.clone(),
        group.work.into(),
    ]
}

fn filter(report: &mut Report, query: &BTreeMap<String, String>) -> Vec<Field> {
    let mut fields = FILTERS.map(|(name, label)| Field {
        name,
        label,
        choices: BTreeSet::new(),
        selected: query.get(name).cloned().unwrap_or_default(),
    });
    report.rows.retain(|row| {
        let mut keep = true;
        for (field, value) in fields.iter_mut().zip(dimensions(&row.group)) {
            keep &= field.selected.is_empty() || field.selected == value;
            field.choices.insert(value);
        }
        keep
    });
    fields.into()
}

fn count(value: &Option<usize>) -> String {
    value.map_or_else(|| "–".into(), |n| n.to_string())
}

fn rate(n: &Option<usize>, total: Option<usize>) -> String {
    match (*n, total) {
        (Some(n), Some(total)) if total > 0 => {
            format!("{n} / {total} ({:.1}%)", 100.0 * n as f64 / total as f64)
        }
        _ => "–".into(),
    }
}

fn seconds(ms: f64) -> String {
    format!("{:.2} s", ms / 1000.0)
}

struct Table {
    title: &'static str,
    note: &'static str,
    headers: &'static [&'static str],
    rows: Vec<Vec<String>>,
}

fn tables(report: &Report) -> Vec<Table> {
    let mut adoption = Table {
        title: "Active analysts",
        note: "Each analyst counts once per row and day. Returns count analysts who came back on another day. Default choices count explicit preference changes.",
        headers: &[
            "Week", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun", "Returns", "Choices",
        ],
        rows: vec![],
    };
    let mut results = Table {
        title: "Completed reviews",
        note: "Share compares published completions for the same alert type, queue class and work size across all workspaces, versions and default settings. The filters only hide rows.",
        headers: &[
            "Reviews",
            "Completed share",
            "Investigations",
            "Comments",
            "Errors",
        ],
        rows: vec![],
    };
    let mut speed = Table {
        title: "Active review time",
        note: "Only clean, timed single reviews count. Median and 90th percentile (P90) use confirmed false positives. Median evidence delays and reviews per active hour use all timed singles.",
        headers: &[
            "Timed",
            "False positives",
            "Median",
            "P90",
            "First evidence",
            "Extra wait",
            "Per hour",
        ],
        rows: vec![],
    };
    let mut outcomes = Table {
        title: "Decisions and switches",
        note: "Corrections include reopens. Both invite a closer look. A switch counts once per direction in a review.",
        headers: &[
            "Corrections",
            "Reopens",
            "Mixed",
            "Switch directions (reviews)",
        ],
        rows: vec![],
    };
    let mut losses = Table {
        title: "Coverage",
        note: "Missing sessions are completions without browser timing. Sequence gaps and missing submits can overlap other exclusions. Check the server's dropped counts for losses that left no event.",
        headers: &[
            "Abandoned",
            "Incomplete",
            "Missing sessions",
            "Missing submit",
            "Sequence gaps",
            "Excluded from timing",
        ],
        rows: vec![],
    };
    for row in &report.rows {
        let g = &row.group;
        let name = format!(
            "{} v{}{}",
            g.workspace,
            g.version,
            if g.is_default { " · default" } else { "" }
        );
        let preference = g.work == "preference";
        let cohort = if preference {
            format!("{name} · preferences")
        } else {
            format!("{name} · {} / {} / {}", g.alert_type, g.queue, g.work)
        };
        let mut users = vec![cohort.clone(), row.weekly.to_string()];
        users.extend(row.daily.iter().map(count));
        users.push(count(&row.returning));
        users.push(if preference {
            row.sessions.to_string()
        } else {
            "–".into()
        });
        adoption.rows.push(users);
        if preference {
            continue;
        }
        results.rows.push(vec![
            cohort.clone(),
            row.sessions.to_string(),
            rate(&row.completed, row.share_total),
            rate(&row.investigations, Some(row.sessions)),
            rate(&row.comments, row.completed),
            rate(&row.errors, Some(row.sessions)),
        ]);
        let mut timing = vec![cohort.clone()];
        if let Some(t) = &row.timing {
            timing.push(t.singles.to_string());
            if let Some(fp) = &t.false_positive {
                timing.extend([
                    fp.sample.to_string(),
                    seconds(fp.median_ms),
                    seconds(fp.p90_ms),
                ]);
            } else {
                timing.extend(vec!["–".into(); 3]);
            }
            timing.extend([
                seconds(t.first_ms),
                seconds(t.wait_ms),
                t.per_hour
                    .map_or_else(|| "–".to_owned(), |v| format!("{v:.1}")),
            ]);
        } else {
            timing.extend(vec!["–".into(); 7]);
        }
        speed.rows.push(timing);
        let directions = row
            .directions
            .iter()
            .map(|(path, n)| format!("{path} ({n})"))
            .collect::<Vec<_>>()
            .join(", ");
        outcomes.rows.push(vec![
            cohort.clone(),
            rate(&row.corrections, row.completed),
            rate(&row.reopens, row.completed),
            count(&row.mixed),
            if directions.is_empty() {
                "–".into()
            } else {
                directions
            },
        ]);
        losses.rows.push(vec![
            cohort,
            count(&row.abandoned),
            count(&row.incomplete),
            count(&row.missing),
            count(&row.missing_submit),
            count(&row.gaps),
            count(&row.excluded),
        ]);
    }
    vec![results, speed, adoption, outcomes, losses]
}

pub(crate) async fn page(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    query: Result<Query<BTreeMap<String, String>>, QueryRejection>,
) -> Response {
    if let Err(failure) = crate::admin::enter(&gui, &viewer.actor, &parts).await {
        return failure.into_response();
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => return error.into_response(),
    };
    let week = match query.get("week").map(|day| day.parse()).transpose() {
        Ok(value) => value,
        Err(_) => {
            return Failure::new(
                StatusCode::BAD_REQUEST,
                "Choose a week starting on Monday.",
                &parts,
            )
            .into_response();
        }
    };
    let Some(_place) = gui.analytics_reads.admit(&viewer.actor) else {
        tracing::warn!("too many concurrent workspace reports");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match gui.service.workspace_analytics(&viewer.actor, week).await {
        Ok(mut report) => {
            let over_limit = report.as_ref().is_some_and(|r| r.over_limit);
            let fields = report
                .as_mut()
                .filter(|r| !r.over_limit)
                .map(|r| filter(r, &query))
                .unwrap_or_default();
            let tables = report.as_ref().map(tables).unwrap_or_default();
            let mut response = render(&Page {
                layout: viewer.layout,
                report,
                fields,
                tables,
            });
            if over_limit && response.status().is_success() {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
            }
            response
        }
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}
