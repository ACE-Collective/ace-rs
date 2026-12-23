//! A check's report: the JSON ACE stores and the pages read, field for field as the signatures
//! CLI's `check --json` prints it.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Most severe first, so `min` picks the worst.
    Critical,
    Warning,
    Info,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Severity::Critical, Severity::Warning, Severity::Info];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Healthy,
    Quiet,
    Delayed,
    NoData,
    QueryError,
    FieldMissing,
    InsufficientSample,
}

impl Status {
    pub const ALL: [Status; 7] = [
        Status::Healthy,
        Status::Quiet,
        Status::Delayed,
        Status::NoData,
        Status::QueryError,
        Status::FieldMissing,
        Status::InsufficientSample,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Status::Healthy => "healthy",
            Status::Quiet => "quiet",
            Status::Delayed => "delayed",
            Status::NoData => "no_data",
            Status::QueryError => "query_error",
            Status::FieldMissing => "field_missing",
            Status::InsufficientSample => "insufficient_sample",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Breakdown {
    pub symptom: f64,
    pub exposure: f64,
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable across runs for the same problem.
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    pub score: u32,
    pub score_breakdown: Option<Breakdown>,
    pub message: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntRef {
    pub name: String,
    pub uuid: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceHealth {
    pub source_id: String,
    pub backend: String,
    pub status: Status,
    pub severity: Option<Severity>,
    pub score: u32,
    pub query_scope: String,
    pub query: String,
    pub lookback_minutes: u64,
    pub sample_count: u64,
    pub min_sample: u64,
    pub missing_fields: Vec<String>,
    pub dependent_hunts: Vec<String>,
    pub unverified_fields: Vec<String>,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub dependent_hunt_refs: Vec<HuntRef>,
    pub last_seen: Option<DateTime<Utc>>,
    pub per_hour: Option<f64>,
    pub last_received: Option<DateTime<Utc>>,
    pub event_lag_minutes: Option<i64>,
    #[serde(rename = "type")]
    pub kind: String,
    pub pipe: Option<String>,
    pub pipe_alive: Option<bool>,
    /// Set on a row a later one-source re-check replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub checked_at: Option<DateTime<Utc>>,
    /// Status to the number of sources in it.
    pub summary: BTreeMap<String, u64>,
    /// Severity to the number of findings.
    pub alerts: BTreeMap<String, u64>,
    pub sources: Vec<SourceHealth>,
    /// The sender census, when it ran (`senders::Census`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub senders: Option<crate::senders::Census>,
}
