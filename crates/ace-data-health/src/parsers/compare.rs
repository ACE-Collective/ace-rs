//! Comparing two parses of the same events, and two definitions' text.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use similar::{ChangeTag, TextDiff};

const EXAMPLE_LENGTH: usize = 80;

pub type Fields = BTreeMap<String, Value>;

/// One event parsed before and after a change; None when the parser emitted nothing.
#[derive(Debug, Clone, Default)]
pub struct ReplayedEvent {
    pub dataset: String,
    pub before: Option<Fields>,
    pub after: Option<Fields>,
}

/// What happened to a field, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldChange {
    Removed,
    Changed,
    Added,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReplayField {
    pub field: String,
    pub removed: u64,
    pub added: u64,
    pub changed: u64,
    pub datasets: Vec<String>,
    /// An example value before and after, from the first event that differs.
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Replay {
    pub events: u64,
    pub datasets: BTreeMap<String, u64>,
    /// Events the old definition parsed and the new one does not.
    pub dropped_events: u64,
    pub fields: Vec<ReplayField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields_compared: Option<usize>,
}

impl Replay {
    /// Field to the worst thing that happened to it.
    pub fn changes(&self) -> BTreeMap<String, FieldChange> {
        self.fields
            .iter()
            .map(|f| {
                let kind = if f.removed > 0 {
                    FieldChange::Removed
                } else if f.changed > 0 {
                    FieldChange::Changed
                } else {
                    FieldChange::Added
                };
                (f.field.clone(), kind)
            })
            .collect()
    }
}

fn example(value: &Value) -> String {
    let text = value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string());
    text.chars().take(EXAMPLE_LENGTH).collect()
}

/// Field by field, how the new parse of each event differs from the old one. `name` maps a parsed
/// field to the name hunts use, or None to leave it out.
pub fn compare(events: &[ReplayedEvent], name: impl Fn(&str) -> Option<String>) -> Replay {
    let mut fields: BTreeMap<String, (ReplayField, BTreeSet<String>)> = BTreeMap::new();
    let mut replay = Replay {
        events: events.len() as u64,
        ..Replay::default()
    };
    let empty = Fields::new();
    for event in events {
        let dataset = if event.dataset.is_empty() {
            "?"
        } else {
            &event.dataset
        };
        *replay.datasets.entry(dataset.to_owned()).or_default() += 1;
        let Some(after) = &event.after else {
            replay.dropped_events += u64::from(event.before.is_some());
            continue;
        };
        let before = event.before.as_ref().unwrap_or(&empty);
        for raw in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let (old, new) = (before.get(raw), after.get(raw));
            if old == new {
                continue;
            }
            let Some(field) = name(raw) else {
                continue;
            };
            let (entry, datasets) = fields.entry(field.clone()).or_insert_with(|| {
                (
                    ReplayField {
                        field,
                        ..ReplayField::default()
                    },
                    BTreeSet::new(),
                )
            });
            match (old, new) {
                (Some(_), None) => entry.removed += 1,
                (None, Some(_)) => entry.added += 1,
                _ => entry.changed += 1,
            }
            datasets.insert(dataset.to_owned());
            if entry.old.is_none() && entry.new.is_none() {
                entry.old = old.map(example);
                entry.new = new.map(example);
            }
        }
    }
    replay.fields = fields
        .into_values()
        .map(|(field, datasets)| ReplayField {
            datasets: datasets.into_iter().collect(),
            ..field
        })
        .collect();
    replay
}

/// The unified diff's lines, two lines of context; empty when the texts are the same.
pub(super) fn unified_diff(old: &str, new: &str, old_label: &str, new_label: &str) -> Vec<String> {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let diff = TextDiff::from_slices(&old, &new);
    let mut lines = Vec::new();
    for hunk in diff.unified_diff().context_radius(2).iter_hunks() {
        if lines.is_empty() {
            lines.push(format!("--- {old_label}"));
            lines.push(format!("+++ {new_label}"));
        }
        lines.push(hunk.header().to_string());
        for change in hunk.iter_changes() {
            let sign = match change.tag() {
                ChangeTag::Delete => '-',
                ChangeTag::Insert => '+',
                ChangeTag::Equal => ' ',
            };
            lines.push(format!("{sign}{}", change.value()));
        }
    }
    lines
}
