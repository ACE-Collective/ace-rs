//! A hunt's activity fingerprint records which fields must agree across alerts. The key
//! selects candidates. Only the remaining fields decide whether their activity changed.
//!
//! The synthetic `scheduled-upload` hunt supplies this `origin.details` object.
//!
//! ```json
//! {
//!   "hunt_metadata": {"uuid": "scheduled-upload"},
//!   "events": [{
//!     "host": "worker.example.org",
//!     "account": "Uploader",
//!     "process": "upload --batch",
//!     "destination": "store.example.org",
//!     "event_time": "2026-07-06T13:00:00Z"
//!   }]
//! }
//! ```
//!
//! Version 1 keys on the hunt UUID and the host in ASCII lowercase. It compares account,
//! process (including arguments) and destination as exact strings. A fourth attribute says
//! whether the event falls in the daily window, 09:00 inclusive to 17:00 exclusive in
//! America/New_York. The example falls at 09:00 local time. Use an RFC 3339 timestamp with
//! an offset in each event. A query time or a root's fallback time cannot replace it.
//! We cannot verify leap seconds, so even a genuine one counts as invalid evidence.
//!
//! All rows must supply each field and agree after normalization. Register a new version
//! for any change to a rule's fields or their meaning. Keep the version with each occurrence
//! so a change cannot silently reinterpret past evidence.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveTime};
use chrono_tz::Tz;
use serde_json::Value;

/// Rules are local to the caller. A newer version can coexist with its predecessor.
#[derive(Debug)]
pub struct Definitions(Vec<Definition>);

impl Default for Definitions {
    fn default() -> Self {
        const EXAMPLE: Definition = Definition {
            rule: "scheduled-upload",
            version: 1,
            anchors: &[Field::AsciiLowercase("host")],
            attributes: &[
                Field::Exact("account"),
                Field::Exact("process"),
                Field::Exact("destination"),
                Field::Window {
                    column: "event_time",
                    timezone: chrono_tz::America::New_York,
                    start: NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
                    end: NaiveTime::from_hms_opt(17, 0, 0).unwrap(),
                },
            ],
        };
        Self(vec![EXAMPLE])
    }
}

pub struct Input<'a> {
    pub details: &'a Value,
    pub version: u32,
    pub warnings: &'a [&'a str],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Exact,
    Insufficient(Reason),
    Changed(Vec<Change>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub field: &'static str,
    pub prior: Attribute,
    pub current: Attribute,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error("the rule, version or anchor differs")]
    DifferentKey,
    #[error("missing {0}")]
    Missing(&'static str),
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("conflicting values for {0}")]
    Conflict(&'static str),
    #[error("no definition for this rule and version")]
    UnknownDefinition,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Attribute {
    Text(String),
    InWindow(bool),
}

pub struct Comparison<'a> {
    pub outcome: Outcome,
    pub prior_warnings: &'a [&'a str],
    pub current_warnings: &'a [&'a str],
}

impl Definitions {
    pub fn compare<'a>(&self, prior: Input<'a>, current: Input<'a>) -> Comparison<'a> {
        Comparison {
            outcome: match (
                self.fingerprint(prior.details, prior.version),
                self.fingerprint(current.details, current.version),
            ) {
                (Ok(prior), Ok(current)) => prior.compare(current),
                (Err(reason), _) | (_, Err(reason)) => Outcome::Insufficient(reason),
            },
            prior_warnings: prior.warnings,
            current_warnings: current.warnings,
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub rule: &'static str,
    pub version: u32,
    pub anchors: BTreeMap<&'static str, Attribute>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub key: Key,
    pub attributes: BTreeMap<&'static str, Attribute>,
}

impl Fingerprint {
    fn compare(self, mut current: Self) -> Outcome {
        if self.key != current.key {
            return Outcome::Insufficient(Reason::DifferentKey);
        }
        let mut changes = Vec::new();
        for (field, prior) in self.attributes {
            let Some(current) = current.attributes.remove(field) else {
                return Outcome::Insufficient(Reason::Missing(field));
            };
            if prior != current {
                changes.push(Change {
                    field,
                    prior,
                    current,
                });
            }
        }
        if changes.is_empty() {
            Outcome::Exact
        } else {
            Outcome::Changed(changes)
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Field {
    Exact(&'static str),
    AsciiLowercase(&'static str),
    Window {
        column: &'static str,
        timezone: Tz,
        start: NaiveTime,
        end: NaiveTime,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct Definition {
    pub rule: &'static str,
    pub version: u32,
    pub anchors: &'static [Field],
    pub attributes: &'static [Field],
}

fn required<'a>(row: &'a Value, column: &'static str) -> Result<&'a str, Reason> {
    row.get(column)
        .ok_or(Reason::Missing(column))?
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or(Reason::Invalid(column))
}

impl Field {
    fn column(self) -> &'static str {
        match self {
            Self::Exact(name) | Self::AsciiLowercase(name) | Self::Window { column: name, .. } => {
                name
            }
        }
    }

    fn read(self, row: &Value) -> Result<Attribute, Reason> {
        let column = self.column();
        let text = required(row, column)?;
        match self {
            Self::Exact(_) => Ok(Attribute::Text(text.to_owned())),
            Self::AsciiLowercase(_) => Ok(Attribute::Text(text.to_ascii_lowercase())),
            Self::Window {
                timezone,
                start,
                end,
                ..
            } => {
                let instant =
                    DateTime::parse_from_rfc3339(text).map_err(|_| Reason::Invalid(column))?;
                // Chrono encodes second 60 as extra nanoseconds in second 59.
                if instant.timestamp_subsec_nanos() >= 1_000_000_000 {
                    return Err(Reason::Invalid(column));
                }
                let local = instant.with_timezone(&timezone).time();
                Ok(Attribute::InWindow((start..end).contains(&local)))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DefinitionError {
    #[error("this rule and version already have a definition")]
    Duplicate,
    #[error("a definition needs a rule, at least one anchor and at least one attribute")]
    Incomplete,
    #[error("each source column needs a unique nonempty name")]
    InvalidColumn,
    #[error("a daily window must end after it starts on the same day")]
    InvalidWindow,
}

impl Definitions {
    fn find(&self, rule: &str, version: u32) -> Option<&Definition> {
        self.0
            .iter()
            .find(|d| d.rule == rule && d.version == version)
    }

    pub fn register(&mut self, definition: Definition) -> Result<(), DefinitionError> {
        if self.find(definition.rule, definition.version).is_some() {
            return Err(DefinitionError::Duplicate);
        }
        if definition.rule.trim().is_empty()
            || definition.anchors.is_empty()
            || definition.attributes.is_empty()
        {
            return Err(DefinitionError::Incomplete);
        }
        let mut seen = BTreeSet::new();
        for field in definition.anchors.iter().chain(definition.attributes) {
            if matches!(field, Field::Window { start, end, .. } if start >= end) {
                return Err(DefinitionError::InvalidWindow);
            }
            if field.column().trim().is_empty() || !seen.insert(field.column()) {
                return Err(DefinitionError::InvalidColumn);
            }
        }
        self.0.push(definition);
        Ok(())
    }

    pub fn fingerprint(&self, details: &Value, version: u32) -> Result<Fingerprint, Reason> {
        let rule = details["hunt_metadata"]["uuid"]
            .as_str()
            .ok_or(Reason::Missing("hunt_metadata.uuid"))?;
        let definition = self.find(rule, version).ok_or(Reason::UnknownDefinition)?;
        let events = details
            .get("events")
            .ok_or(Reason::Missing("events"))?
            .as_array()
            .ok_or(Reason::Invalid("events"))?;
        let (first, rest) = events.split_first().ok_or(Reason::Missing("events"))?;
        let read = |fields: &[Field]| {
            fields
                .iter()
                .map(|field| {
                    let value = field.read(first)?;
                    for event in rest {
                        if field.read(event)? != value {
                            return Err(Reason::Conflict(field.column()));
                        }
                    }
                    Ok((field.column(), value))
                })
                .collect::<Result<_, Reason>>()
        };
        Ok(Fingerprint {
            key: Key {
                rule: definition.rule,
                version,
                anchors: read(definition.anchors)?,
            },
            attributes: read(definition.attributes)?,
        })
    }
}

pub mod history;
mod index;
pub mod pins;
pub use index::run_worker;
