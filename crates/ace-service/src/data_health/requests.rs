//! What the data health routes take from a query string or a body, checked the same way for every
//! adapter (the GUI, the JSON API and the AI investigation API).

use serde::Deserialize;

use super::{TelemetryFilter, TelemetryKind, TuningKind, VerificationKind};
use crate::ServiceError;

const MAX_ID_CHARS: usize = 300;
const MAX_QUERY_CHARS: usize = 100;
const DEFAULT_SEARCH_RESULTS: u32 = 200;
const MAX_SEARCH_RESULTS: u32 = 500;

fn text<'a>(name: &str, value: &'a str, min: usize, max: usize) -> Result<&'a str, ServiceError> {
    if (min..=max).contains(&value.chars().count()) {
        Ok(value)
    } else {
        Err(ServiceError::InvalidRequest(format!(
            "{name} needs {min} to {max} characters"
        )))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TelemetrySourcesQuery {
    pub kind: Option<String>,
    pub backend: Option<String>,
    pub q: Option<String>,
    #[serde(default)]
    pub used: bool,
    #[serde(default)]
    pub measured: bool,
}

impl TelemetrySourcesQuery {
    pub fn filter(self) -> Result<TelemetryFilter, ServiceError> {
        let kind = match self.kind.as_deref() {
            None => None,
            Some(kind) => Some(TelemetryKind::parse(kind).ok_or_else(|| {
                ServiceError::InvalidRequest(format!(
                    "{kind:?} isn't a kind: source or catalog_event"
                ))
            })?),
        };
        if let Some(q) = &self.q {
            text("q", q, 0, 200)?;
        }
        if let Some(backend) = &self.backend {
            text("backend", backend, 1, 64)?;
        }
        Ok(TelemetryFilter {
            kind,
            backend: self.backend,
            q: self.q,
            used: self.used,
            measured: self.measured,
        })
    }
}

/// A source id carries `:`, `/` and `#`, so it is a query parameter, not a path segment.
#[derive(Debug, Clone, Deserialize)]
pub struct TelemetrySourceQuery {
    pub source_id: String,
}

impl TelemetrySourceQuery {
    pub fn source_id(&self) -> Result<&str, ServiceError> {
        text("source_id", &self.source_id, 1, MAX_ID_CHARS)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldHistoryQuery {
    pub source_id: String,
    pub name: String,
}

impl FieldHistoryQuery {
    pub fn checked(&self) -> Result<(&str, &str), ServiceError> {
        Ok((
            text("source_id", &self.source_id, 1, MAX_ID_CHARS)?,
            text("name", &self.name, 1, MAX_ID_CHARS)?,
        ))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FieldSearchQuery {
    pub q: String,
    pub limit: Option<u32>,
}

impl FieldSearchQuery {
    pub fn checked(&self) -> Result<(&str, u32), ServiceError> {
        let limit = self.limit.unwrap_or(DEFAULT_SEARCH_RESULTS);
        if !(1..=MAX_SEARCH_RESULTS).contains(&limit) {
            return Err(ServiceError::InvalidRequest(format!(
                "limit is 1 to {MAX_SEARCH_RESULTS}"
            )));
        }
        Ok((text("q", &self.q, 2, MAX_QUERY_CHARS)?, limit))
    }
}

/// A verification's `kind` and `target`.
pub fn verification_target<'a>(
    kind: &str,
    target: &'a str,
) -> Result<(VerificationKind, &'a str), ServiceError> {
    let kind = VerificationKind::parse(kind).ok_or_else(|| {
        ServiceError::InvalidRequest(format!("{kind:?} isn't a kind: parser or source"))
    })?;
    Ok((kind, text("target", target, 1, MAX_ID_CHARS)?))
}

/// A tuning request's `kind`, `problem_id` and `hunt_uuid`.
pub fn tuning_target<'a>(
    kind: &str,
    problem_id: &'a str,
    hunt_uuid: &'a str,
) -> Result<(TuningKind, &'a str, &'a str), ServiceError> {
    let kind = TuningKind::parse(kind).ok_or_else(|| {
        ServiceError::InvalidRequest(format!("{kind:?} isn't a kind: parser or finding"))
    })?;
    Ok((
        kind,
        text("problem_id", problem_id, 1, 64)?,
        text("hunt_uuid", hunt_uuid, 1, 36)?,
    ))
}
