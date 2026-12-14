//! Recognition uses the indexed activity read once per page. Missing data never
//! removes an alert from the queue.
use ace_service::activity::{
    Attribute,
    history::{Coverage, History, Pattern},
};
use ace_service::{Actor, AnalysisState, Service};
use chrono::Utc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Summary {
    pub rule: String,
    pub warnings: Vec<String>,
    pub counts: Vec<String>,
    pub change: Option<String>,
    pub matches: bool,
    pub missing: bool,
}

pub(crate) async fn populate(
    service: &Service,
    actor: &Actor,
    page: &ace_service::AlertPage,
    list: &mut crate::list::AlertList,
) {
    let ids: Vec<_> = list.rows.iter().map(|row| row.id).collect();
    if ids.is_empty() {
        return;
    }
    // The service logs failed reads and bounds the history query independently.
    let histories = service.activity_page(actor, &ids).await.unwrap_or_default();
    let by_id: std::collections::HashMap<_, _> = histories.rows.iter().map(|h| (h.id, h)).collect();
    for (row, alert) in list.rows.iter_mut().zip(&page.alerts) {
        let history = by_id.get(&row.id).copied();
        let mut summary = Summary::new(history, alert.analysis, histories.read_at);
        if history.is_none() {
            summary.warnings.push("History unavailable".into());
        }
        if let Some(detection) = history.and_then(|h| h.latest_detection.as_ref()) {
            summary
                .warnings
                .push(format!("Check detection: {detection}"));
        }
        row.recognition = Some(summary);
    }
}

pub(crate) fn value(field: &Attribute) -> &str {
    match field {
        Attribute::Text(text) => text,
        Attribute::InWindow(true) => "In window",
        Attribute::InWindow(false) => "Outside window",
    }
}

fn counts(pattern: &Pattern, label: &str, read_at: Option<chrono::DateTime<Utc>>) -> String {
    let mut parts = vec![format!("{} {label}", pattern.total)];
    for (count, name) in [
        (pattern.analyst_fp, "FP"),
        (pattern.analyst_tp, "TP"),
        (pattern.automation_fp, "automated FP"),
        (pattern.automation_tp, "automated TP"),
        (pattern.open, "open"),
        (pattern.unknown(), "unknown"),
    ] {
        if count > 0 {
            parts.push(format!("{count} {name}"));
        }
    }
    if let Some(now) = read_at
        && let Some(prior) = pattern.examples.first()
        && let Some(at) = prior.decided_at
        && prior
            .reviewer
            .as_ref()
            .is_some_and(|r| r.kind != "internal")
    {
        let age = now.signed_duration_since(at);
        let elapsed = if age.num_days() > 0 {
            format!("{}d", age.num_days())
        } else if age.num_hours() > 0 {
            format!("{}h", age.num_hours())
        } else if age.num_minutes() > 0 {
            format!("{}m", age.num_minutes())
        } else {
            "less than a minute".to_owned()
        };
        parts.push(format!("reviewed {elapsed} ago"));
    }
    parts.join(" · ")
}

impl Summary {
    fn new(
        history: Option<&History>,
        analysis: AnalysisState,
        read_at: Option<chrono::DateTime<Utc>>,
    ) -> Self {
        let mut result = Self {
            rule: String::new(),
            warnings: vec![],
            counts: vec![],
            change: None,
            matches: false,
            missing: true,
        };
        if analysis != AnalysisState::Complete
            || history.is_some_and(|h| h.warnings.analysis_incomplete)
        {
            result.warnings.push("Analysis incomplete".into());
        }
        let Some(h) = history else {
            return result;
        };
        if h.warnings.failed_check {
            result.warnings.push("Failed check".into());
        }
        let fp = [&h.exact, &h.different]
            .iter()
            .any(|p| p.analyst_fp + p.automation_fp > 0);
        let tp = [&h.exact, &h.different]
            .iter()
            .any(|p| p.analyst_tp + p.automation_tp > 0);
        if fp && tp {
            result.warnings.push("Mixed prior decisions".into());
        } else if tp {
            result.warnings.push("Prior true positive".into());
        }
        match &h.coverage {
            Coverage::Incomplete => result.warnings.push("History incomplete".into()),
            Coverage::Insufficient(reason) => result
                .warnings
                .push(format!("Insufficient evidence ({reason})")),
            Coverage::Complete if h.exact.total + h.different.total == 0 => {
                result.counts.push("No prior activity in 30 days".into())
            }
            Coverage::Complete => result.missing = false,
        }
        if let Some(rule) = &h.rule {
            result.rule.clone_from(rule);
        }
        result.matches = h.exact.total > 0;
        for (pattern, label) in [(&h.exact, "exact"), (&h.different, "different")] {
            if pattern.total > 0 {
                result.counts.push(counts(pattern, label, read_at));
            }
        }
        if let Some(prior) = h.different.examples.first()
            && let Some(key) = prior.changes.first()
            && let (Some(old), Some(new)) = (prior.attributes.get(key), h.attributes.get(key))
        {
            result.change = Some(format!(
                "{key} changed from {} to {}",
                value(old),
                value(new)
            ));
        }
        result
    }
}

pub(crate) struct Comparison {
    pub history: Option<History>,
    pub summary: Summary,
    pub pin_choices: String,
    pub can_revoke: bool,
}

impl Comparison {
    pub async fn read(
        service: &Service,
        actor: &Actor,
        alert: &ace_service::alert_preview::AlertPreview,
    ) -> Self {
        let history = service.activity_comparison(actor, alert.id).await.ok();
        Self::new(service, actor, history, alert)
    }

    fn new(
        service: &Service,
        actor: &Actor,
        history: Option<History>,
        alert: &ace_service::alert_preview::AlertPreview,
    ) -> Self {
        let summary = Summary::new(history.as_ref(), alert.analysis, None);
        let pin_choices = if history.as_ref().is_some_and(|h| h.can_pin(alert)) {
            service.pin_dispositions().join(" ")
        } else {
            String::new()
        };
        let can_revoke = history
            .as_ref()
            .and_then(|h| h.pin.as_ref())
            .is_some_and(|pin| matches!(actor, Actor::User {id, ..} if id.0 == pin.author_id));
        Self {
            history,
            summary,
            pin_choices,
            can_revoke,
        }
    }

    pub fn coverage(&self) -> &'static str {
        match self.history.as_ref().map(|h| &h.coverage) {
            Some(Coverage::Complete) => "complete",
            Some(_) => "incomplete",
            None => "unavailable",
        }
    }
}

pub(crate) fn patterns(history: &History) -> Vec<(&Pattern, String)> {
    [(&history.different, "different"), (&history.exact, "exact")]
        .into_iter()
        .filter(|(p, _)| p.total > 0)
        .map(|(p, label)| (p, counts(p, label, None)))
        .collect()
}

pub(crate) fn fields<'a>(
    history: &'a History,
    prior: &'a ace_service::activity::history::Prior,
) -> Vec<(&'a str, &'a str, &'a str, bool)> {
    let mut fields: Vec<_> = history
        .attributes
        .iter()
        .filter_map(|(key, current)| {
            let old = prior.attributes.get(key)?;
            Some((key.as_str(), value(current), value(old), old != current))
        })
        .collect();
    fields.sort_by_key(|row| !row.3);
    fields
}

// Compare exactly what the analyst saw, including the permitted decision
// comments. Relative ages appear only in the queue so the clock cannot
// invalidate a review.
pub(crate) fn evidence(html: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(html.as_bytes()))
}

pub(crate) fn recheck(
    service: &Service,
    actor: &Actor,
    alert: &ace_service::alert_preview::AlertPreview,
    history: Option<History>,
    expected: &str,
) -> Result<bool, ace_service::ServiceError> {
    use askama::Template;
    let id = alert.id;
    let preview = crate::workspace::Preview {
        alert,
        comparison: Some(Comparison::new(service, actor, history, alert)),
    };
    let html = preview.render().map_err(|error| {
        tracing::error!(%actor, alert = %id, error = &error as &dyn std::error::Error, "could not recheck the alert preview");
        ace_service::ServiceError::Unavailable("Could not check the alert preview.".into())
    })?;
    Ok(evidence(&html) == expected)
}

pub(crate) async fn revoke(
    axum::extract::State(gui): axum::extract::State<crate::Gui>,
    viewer: crate::session::SignedInActor,
    parts: axum::http::request::Parts,
    axum::extract::Path(comment): axum::extract::Path<i64>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match gui
        .service
        .revoke_activity_pin(&viewer.actor, comment)
        .await
    {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(error) => crate::session::Failure::from_service(error, &parts).into_response(),
    }
}
