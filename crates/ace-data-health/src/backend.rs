//! What a query backend provides. Core decides what to ask and how to read the answers; the backend
//! writes the queries in its own language and runs them.

use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::{BoxFuture, Row, Source};

/// How a backend's rows wrap the event, for flattening them to the names queries use.
#[derive(Debug, Clone, Copy, Default)]
pub struct RowShape {
    /// Columns holding the event body as a JSON string; the body's fields take the column's place.
    pub bodies: &'static [&'static str],
    /// `(prefix, body)`: a row with fields under `prefix` has had its source fields renamed by
    /// the parser, so that body column is left whole, its names not being queryable.
    pub renamed: Option<(&'static str, &'static str)>,
    /// Columns holding detail as a JSON string: its children are added as dotted fields and the
    /// column stays, since queries read both.
    pub details: &'static [&'static str],
}

/// The events of one sample, or why the query failed.
#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub rows: Vec<Row>,
    /// The query text as sent.
    pub query: String,
    pub error: Option<String>,
}

/// One slot of a source's history that received something.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Slot {
    /// When the slot began.
    pub start: Option<DateTime<Utc>>,
    pub count: u64,
    /// The newest event timestamp in the slot.
    pub last_seen: Option<DateTime<Utc>>,
    /// The newest delivery (ingest or index time) in the slot.
    pub last_received: Option<DateTime<Utc>>,
}

/// One hour's events, and how many of them carry each asked field (in the asked order).
#[derive(Debug, Clone, PartialEq)]
pub struct HourCounts {
    pub hour: DateTime<Utc>,
    pub total: u64,
    pub counts: Vec<u64>,
}

pub trait DataBackend: Send + Sync {
    /// The backend's name, a source's `backend`.
    fn name(&self) -> &str;

    /// The source's scope as a query filter, shown beside its results.
    fn scope(&self, source: &Source) -> String;

    /// The longest window a query may span, when the backend says.
    fn max_window(&self) -> BoxFuture<'_, Option<Duration>> {
        Box::pin(async { None })
    }

    /// Up to `limit` events of the source in `[start, end]`. With `delivery_slack`, a backend that
    /// bounds by delivery time does so, widening the event-time window by the slack.
    fn sample<'a>(
        &'a self,
        source: &'a Source,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
        delivery_slack: Option<Duration>,
    ) -> BoxFuture<'a, Sample>;

    /// How this backend's rows wrap the event.
    fn row_shape(&self) -> RowShape {
        RowShape::default()
    }

    /// Whether `sample` with a delivery slack is bounded by delivery time.
    fn bounds_by_delivery(&self) -> bool {
        false
    }

    /// Whether the backend may not have extracted every field of these events (a size limit).
    fn extraction_at_risk(&self, _rows: &[Row]) -> bool {
        false
    }

    /// Whether a field is the backend's own bookkeeping rather than event content, left out of
    /// profiles.
    fn is_metadata_field(&self, _name: &str) -> bool {
        false
    }

    /// The slots of `slot` length in `[start, end]` that received something.
    fn history<'a>(
        &'a self,
        source: &'a Source,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        slot: Duration,
    ) -> BoxFuture<'a, Result<Vec<Slot>, String>>;

    /// The index or repository the source arrives through, when there is one to check.
    fn pipe(&self, _source: &Source) -> Option<String> {
        None
    }

    /// Whether anything arrived through `pipe` in `[start, end]`.
    fn pipe_delivering<'a>(
        &'a self,
        pipe: &'a str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<bool, String>>;

    /// Per hour in `[start, end]`: the source's events and how many carry each field.
    fn populations<'a>(
        &'a self,
        source: &'a Source,
        fields: &'a [String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<HourCounts>, String>>;
}
