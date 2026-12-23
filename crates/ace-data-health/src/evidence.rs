//! The evidence a monitor's tuning request carries: only problems a change to the hunt can fix are
//! sent (ace3's `data_health_monitor/tuning.py`). A silent source is a pipeline problem, so it has
//! no request.

use crate::lifecycle::{State, Tracked};
use crate::parsers::{AtRisk, FieldChange, HuntImpact, ParserChange};
use crate::report::HuntRef;
use crate::rules;

/// The findings a hunt edit can fix.
pub const TUNABLE_RULES: [&str; 3] = [
    rules::HUNT_FIELD_MISSING,
    rules::HUNT_FIELD_FORMAT_CHANGED,
    rules::HUNT_FIELD_POPULATION_DROP,
];
const MAX_COMMENT: usize = 4000;

fn capped(lines: Vec<String>) -> String {
    lines.join("\n").chars().take(MAX_COMMENT).collect()
}

fn change_word(change: FieldChange) -> &'static str {
    match change {
        FieldChange::Removed => "removed",
        FieldChange::Changed => "changed",
        FieldChange::Added => "added",
    }
}

fn risk_line(change: &ParserChange, risk: &AtRisk) -> String {
    let detail = change
        .replay
        .as_ref()
        .and_then(|r| r.fields.iter().find(|f| f.field == risk.field));
    let example = detail
        .map(|d| {
            let count = match risk.change {
                FieldChange::Removed => d.removed,
                FieldChange::Changed => d.changed,
                FieldChange::Added => d.added,
            };
            format!(" in {count} event(s), e.g. {:?} -> {:?}", d.old, d.new)
        })
        .unwrap_or_default();
    format!(
        "- {} as a {} field: {}{example}",
        risk.field,
        risk.role.as_str(),
        change_word(risk.change)
    )
}

/// The comment for one hunt a parser change reaches.
pub fn parser_evidence(change: &ParserChange, hunt: &HuntImpact) -> String {
    let mut lines = vec![format!(
        "Data health: the {} parser {} changed ({} -> {}; detected {}, data in {}).",
        change.platform,
        change.parser,
        change.old_version.as_deref().unwrap_or("?"),
        change.new_version.as_deref().unwrap_or("?"),
        change
            .detected_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
        change.repos.join(", "),
    )];
    lines.push(match &change.replay {
        Some(replay) => format!(
            "Compared {} events parsed before and after the change.",
            replay.events
        ),
        None => format!(
            "Not replayed ({}); fields judged from the parser definition.",
            change.replay_error.as_deref().unwrap_or("no replay")
        ),
    });
    lines.push(format!("This hunt ({}) uses:", hunt.path));
    lines.extend(hunt.at_risk.iter().map(|risk| risk_line(change, risk)));
    if !change.changelog.is_empty() {
        lines.push(format!("Changelog: {}", change.changelog));
    }
    lines.push(
        "Make the hunt read what the new parser produces, and prove it against live data. The full comparison \
         and definition diff are on Signatures -> Data Health."
            .to_owned(),
    );
    capped(lines)
}

/// The comment for one hunt that reads a source with a field finding.
pub fn finding_evidence(finding: &Tracked, hunt: &HuntRef) -> String {
    let fields = if finding.fields.is_empty() {
        ".".to_owned()
    } else {
        format!("; field(s): {}.", finding.fields.join(", "))
    };
    capped(vec![
        format!(
            "Data health: {} ({}) on {}, open since {}.",
            finding.rule,
            finding.severity.as_str(),
            finding.source_id,
            finding.first_seen.to_rfc3339()
        ),
        finding.message.clone(),
        format!("This hunt ({}) reads that source{fields}", hunt.path.as_deref().unwrap_or("?")),
        "Check the field against the source's current data and change the hunt to what the data now carries."
            .to_owned(),
    ])
}

/// Whether a finding can be sent to the tuning queue.
pub fn tunable(finding: &Tracked) -> bool {
    finding.status == State::Open && TUNABLE_RULES.contains(&finding.rule.as_str())
}
