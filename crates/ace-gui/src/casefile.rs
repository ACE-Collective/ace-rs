//! Suggest values from the visible page, but count each link over its whole queue.
use ace_service::{
    Actor, AlertPage, FilterEntry, Service, ServiceError,
    filters::{self, FilterScreen},
};
use chrono_tz::Tz;

use crate::list::{ListQuery, overlaid};

const COUNT_LIMIT: usize = 12;
const GROUP_LIMIT: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facet {
    pub group: &'static str,
    pub name: String,
    pub first: bool,
    pub href: String,
    pub current: bool,
    pub count: Option<i64>,
}

pub(crate) async fn facets(
    service: &Service,
    actor: &Actor,
    query: &ListQuery,
    page: &AlertPage,
    tz: Tz,
) -> Vec<Facet> {
    let mut links = Vec::new();
    let mut counts: Vec<Vec<FilterEntry>> = Vec::new();
    let mut group = |name: &'static str, options: &mut dyn Iterator<Item = &str>| {
        let start = links.len();
        let mut seen = std::collections::BTreeSet::new();
        for value in options {
            if seen.len() == GROUP_LIMIT {
                break;
            }
            if !seen.insert(value) {
                continue;
            }
            // A tag or display name can be longer than the filter editor allows.
            let Ok(filters) =
                filters::check(FilterScreen::Alerts, &overlaid(&query.filters, name, value))
            else {
                continue;
            };
            let current = filters
                .last()
                .is_some_and(|entry| query.filters.contains(entry));
            links.push(Facet {
                group: name,
                first: links.len() == start,
                name: match (name, value) {
                    ("Owner", "None") => "Nobody".into(),
                    ("Owner", filters::USER) => "Me".into(),
                    _ => value.to_owned(),
                },
                href: query.with_filters(&filters),
                current,
                count: None,
            });
            if counts.len() < COUNT_LIMIT {
                counts.push(filters);
            }
        }
    };
    group(
        "Disposition",
        &mut service.dispositions().all().iter().map(|d| d.name.as_str()),
    );
    group("Queue", &mut page.alerts.iter().map(|a| a.queue.as_str()));
    let owners = page
        .alerts
        .iter()
        .filter_map(|a| a.owner.as_ref().map(|owner| owner.name.as_str()));
    group(
        "Owner",
        &mut ["None", filters::USER].into_iter().chain(owners),
    );
    group(
        "Tag",
        &mut page
            .alerts
            .iter()
            .flat_map(|a| a.tags.iter().map(String::as_str)),
    );

    let batch: Vec<_> = counts.iter().map(Vec::as_slice).collect();
    match service.alert_counts(actor, &batch, tz).await {
        Ok(results) => {
            // When the deadline expires the service repeats the same error for
            // every remaining count. Keep distinct reasons separate.
            let mut failures = std::collections::BTreeMap::new();
            for (link, result) in links.iter_mut().zip(results) {
                match result {
                    Ok(total) => link.count = Some(total),
                    // The queue explains refusals. The service logs permission denials.
                    Err(ServiceError::FilterRefused(_) | ServiceError::PermissionDenied { .. }) => {
                    }
                    Err(ServiceError::InvalidRequest(reason)) => {
                        *failures.entry(reason).or_insert(0usize) += 1;
                    }
                    Err(error) => {
                        tracing::warn!(%actor, facet = link.group, error = &error as &dyn std::error::Error, "Casefile count unavailable")
                    }
                }
            }
            for (error, affected) in failures {
                tracing::warn!(%actor, affected, %error, "Casefile counts unavailable");
            }
        }
        Err(ServiceError::PermissionDenied { .. }) => {}
        Err(error) => {
            tracing::error!(%actor, error = &error as &dyn std::error::Error, "Casefile counts unavailable")
        }
    }
    links
}
