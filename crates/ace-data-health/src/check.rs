//! The live check of sources: sample each, ask its history when the sample is empty, judge it, and
//! profile what was sampled (ace3's `check_data_health.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

use crate::Source;
use crate::backend::{DataBackend, RowShape, Sample, Slot};
use crate::expect::Expectations;
use crate::judge::{History, Judgement, SourceContext, judge, usual_gap_minutes};
use crate::profile::{ProfileRecord, profile_record};
use crate::report::{SourceHealth, Status};
use crate::rules::{self, HealthRules, SourceKind};

/// Rows a sample asks for. Not 200: a silent row cap of 200 would read as a full sample.
pub const DEFAULT_SAMPLE_LIMIT: usize = 500;

const DAY: Duration = Duration::from_secs(86_400);
const HISTORY_WINDOW: Duration = Duration::from_secs(7 * 86_400);
const HISTORY_LONG_WINDOW: Duration = Duration::from_secs(30 * 86_400);
const HISTORY_RARE_WINDOW: Duration = Duration::from_secs(395 * 86_400);
const SLOT: Duration = Duration::from_secs(30 * 60);
const DAILY_RHYTHM_WINDOW: Duration = Duration::from_secs(90 * 86_400);
const PIPE_WINDOW: Duration = Duration::from_secs(2 * 3600);
const POPULATION_WINDOW: Duration = Duration::from_secs(3 * 86_400);
const POPULATION_MIN_HOUR_EVENTS: u64 = 20;
/// A sample with too few events to judge a field is retried over a window this much longer.
const WIDEN_FACTOR: u32 = 24;
const WIDEST_SAMPLE_WINDOW: Duration = Duration::from_secs(7 * 86_400);

#[derive(Debug, Clone, Copy)]
pub struct CheckOptions {
    pub sample_limit: usize,
}

impl Default for CheckOptions {
    fn default() -> CheckOptions {
        CheckOptions {
            sample_limit: DEFAULT_SAMPLE_LIMIT,
        }
    }
}

/// One source's health, and the profile of what was sampled.
pub struct Checked {
    pub health: SourceHealth,
    pub profile: Option<ProfileRecord>,
}

fn back(at: DateTime<Utc>, by: Duration) -> DateTime<Utc> {
    at - TimeDelta::from_std(by).unwrap_or(TimeDelta::zero())
}

fn minutes(d: Duration) -> u64 {
    d.as_secs() / 60
}

/// Events, the newest one, the newest delivery and the slots that received something.
struct Summary {
    count: u64,
    last_seen: Option<DateTime<Utc>>,
    last_received: Option<DateTime<Utc>>,
    slot_starts: Vec<f64>,
}

fn summarize(slots: &[Slot]) -> Summary {
    let with_events = slots.iter().filter(|s| s.count > 0);
    let starts: BTreeSet<i64> = with_events
        .clone()
        .filter_map(|s| s.start)
        .map(|s| s.timestamp())
        .collect();
    Summary {
        count: with_events.clone().map(|s| s.count).sum(),
        last_seen: with_events.clone().filter_map(|s| s.last_seen).max(),
        last_received: with_events.filter_map(|s| s.last_received).max(),
        slot_starts: starts.into_iter().map(|s| s as f64).collect(),
    }
}

/// The source's history over a week, widened to a month and then to the longest window the backend
/// accepts while it is empty. `None` with the reason when the backend could not answer.
async fn fetch_history(
    backend: &dyn DataBackend,
    source: &Source,
    now: DateTime<Utc>,
) -> (Option<History>, Option<String>) {
    let mut windows = vec![(HISTORY_WINDOW, SLOT), (HISTORY_LONG_WINDOW, SLOT)];
    if let Some(allowed) = backend.max_window().await {
        let rare = allowed.min(HISTORY_RARE_WINDOW);
        if rare > HISTORY_LONG_WINDOW {
            windows.push((rare, DAY));
        }
    }
    let mut history = None;
    for (window, slot) in windows {
        let slots = match backend.history(source, back(now, window), now, slot).await {
            Ok(slots) => slots,
            Err(e) => return (history, Some(format!("history query failed: {e}"))),
        };
        let summary = summarize(&slots);
        history = Some(History {
            count: summary.count,
            window_minutes: minutes(window),
            last_seen: summary.last_seen,
            now,
            last_received: summary.last_received,
            usual_gap_minutes: usual_gap_minutes(&summary.slot_starts),
            daily_gap_minutes: None,
            pipe: None,
            pipe_alive: None,
            settled: false,
        });
        if summary.count > 0 {
            break;
        }
    }
    (history, None)
}

/// The history with the source's usual wait in days and, for an alert source, its pipe's state.
async fn settle_silence(
    backend: &dyn DataBackend,
    source: &Source,
    mut history: History,
    rules: &HealthRules,
    now: DateTime<Utc>,
) -> History {
    let window = backend
        .max_window()
        .await
        .map_or(DAILY_RHYTHM_WINDOW, |m| m.min(DAILY_RHYTHM_WINDOW));
    match backend.history(source, back(now, window), now, DAY).await {
        Ok(slots) => history.daily_gap_minutes = usual_gap_minutes(&summarize(&slots).slot_starts),
        Err(e) => {
            tracing::warn!(source = %source.id, error = %e, "data health daily rhythm query failed")
        }
    }
    if rules.for_source(&source.id).kind == SourceKind::Alert
        && let Some(pipe) = backend.pipe(source)
    {
        match backend
            .pipe_delivering(&pipe, back(now, PIPE_WINDOW), now)
            .await
        {
            Ok(alive) => history.pipe_alive = Some(alive),
            Err(e) => {
                tracing::warn!(source = %source.id, pipe, error = %e, "data health pipe query failed")
            }
        }
        history.pipe = Some(pipe);
    }
    history.settled = true;
    history
}

/// Each field's population in every busy hour of the days before `end`, oldest first.
async fn fetch_populations(
    backend: &dyn DataBackend,
    source: &Source,
    fields: &[String],
    end: DateTime<Utc>,
) -> Result<BTreeMap<String, Vec<f64>>, String> {
    let mut hours = backend
        .populations(source, fields, back(end, POPULATION_WINDOW), end)
        .await?;
    hours.sort_by_key(|h| h.hour);
    let mut found: BTreeMap<String, Vec<f64>> =
        fields.iter().map(|f| (f.clone(), Vec::new())).collect();
    for hour in hours
        .iter()
        .filter(|h| h.total >= POPULATION_MIN_HOUR_EVENTS)
    {
        for (field, count) in fields.iter().zip(&hour.counts) {
            if let Some(values) = found.get_mut(field) {
                values.push((*count as f64 / hour.total as f64).min(1.0));
            }
        }
    }
    Ok(found)
}

/// What one round of judging used, for the profile.
struct Judged {
    health: SourceHealth,
    sample: Sample,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

struct SourceCheck<'a> {
    source: &'a Source,
    backend: &'a dyn DataBackend,
    context: &'a dyn SourceContext,
    rules: &'a HealthRules,
    checked_at: DateTime<Utc>,
    window_end: DateTime<Utc>,
    min_sample: u64,
    options: CheckOptions,
}

impl SourceCheck<'_> {
    async fn sample(&self, window: Duration, end: DateTime<Utc>) -> Sample {
        let slack = (self.rules.index_time_slack_minutes > 0)
            .then(|| Duration::from_secs(self.rules.index_time_slack_minutes * 60));
        self.backend
            .sample(
                self.source,
                back(end, window),
                end,
                self.options.sample_limit,
                slack,
            )
            .await
    }

    fn judge(
        &self,
        sample: &Sample,
        window: Duration,
        history: Option<&History>,
        populations: Option<&BTreeMap<String, Vec<f64>>>,
        resampled: bool,
    ) -> SourceHealth {
        judge(Judgement {
            source: self.source,
            query_scope: self.backend.scope(self.source),
            sample,
            context: self.context,
            lookback_minutes: minutes(window),
            min_sample: self.min_sample,
            rules: self.rules,
            history,
            populations,
            resampled,
            extraction_at_risk: self.backend.extraction_at_risk(&sample.rows),
            shape: self.backend.row_shape(),
        })
    }

    async fn judged(&self, window: Duration) -> Judged {
        let mut sample = self.sample(window, self.window_end).await;
        let mut history = None;
        if sample.rows.is_empty() && sample.error.is_none() {
            // an empty window is judged against how often the source is normally silent
            let (found, error) = fetch_history(self.backend, self.source, self.checked_at).await;
            if let Some(e) = error {
                tracing::warn!(source = %self.source.id, error = %e, "data health history query failed");
            }
            history = found;
        }
        let mut health = self.judge(&sample, window, history.as_ref(), None, false);
        if health.findings.iter().any(|f| f.rule == rules::NO_DATA)
            && let Some(found) = history.take()
        {
            let settled = settle_silence(
                self.backend,
                self.source,
                found,
                self.rules,
                self.checked_at,
            )
            .await;
            health = self.judge(&sample, window, Some(&settled), None, false);
            history = Some(settled);
        }
        let mut resampled = false;
        let mut sample_end = self.window_end;
        if health.status == Status::Quiet
            && let Some(h) = &history
            && let Some(last_seen) = h.last_seen
        {
            // nothing in the window, as is normal for it or because it is delivered late: judge the
            // fields on its newest events
            let newest = match h.last_received {
                Some(received)
                    if self.backend.bounds_by_delivery()
                        && self.rules.index_time_slack_minutes > 0 =>
                {
                    received
                }
                _ => last_seen,
            };
            let end = newest + TimeDelta::minutes(1);
            let older = self.sample(window, end).await;
            if !older.rows.is_empty() && older.error.is_none() {
                sample = older;
                resampled = true;
                sample_end = end;
                health = self.judge(&sample, window, history.as_ref(), None, true);
            }
        }
        let fields: Vec<String> = health
            .findings
            .iter()
            .filter(|f| {
                f.rule == rules::HUNT_FIELD_MISSING || f.rule == rules::HUNT_FIELD_POPULATION_DROP
            })
            .flat_map(|f| f.fields.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !fields.is_empty() {
            // the doc is one hour's snapshot: ask how sparse the field is in a normal hour first
            match fetch_populations(
                self.backend,
                self.source,
                &fields,
                back(self.window_end, window),
            )
            .await
            {
                Ok(populations) => {
                    health = self.judge(
                        &sample,
                        window,
                        history.as_ref(),
                        Some(&populations),
                        resampled,
                    );
                }
                Err(e) => {
                    tracing::warn!(source = %self.source.id, error = %e, "data health population query failed");
                }
            }
        }
        Judged {
            health,
            sample,
            start: back(sample_end, window),
            end: sample_end,
        }
    }
}

/// Checks one source. A source whose backend no plugin serves ends as a `query_error`.
pub async fn check_source(
    source: &Source,
    backend: Option<&dyn DataBackend>,
    expectations: &Expectations<'_>,
    rules: &HealthRules,
    checked_at: DateTime<Utc>,
    options: CheckOptions,
) -> Checked {
    let Some(backend) = backend else {
        let context = expectations.context(&source.id);
        let sample = Sample {
            error: Some(format!("unknown backend: '{}'", source.backend)),
            ..Sample::default()
        };
        let health = judge(Judgement {
            source,
            query_scope: String::new(),
            sample: &sample,
            context: &context,
            lookback_minutes: rules.lookback(&source.id, rules.lookback_minutes),
            min_sample: rules.sample_minimum(&source.id, rules.min_sample),
            rules,
            history: None,
            populations: None,
            resampled: false,
            extraction_at_risk: false,
            shape: RowShape::default(),
        });
        return Checked {
            health,
            profile: None,
        };
    };
    let lookback = Duration::from_secs(rules.lookback(&source.id, rules.lookback_minutes) * 60);
    let context = expectations.context(&source.id);
    let check = SourceCheck {
        source,
        backend,
        context: &context,
        rules,
        checked_at,
        window_end: back(
            checked_at,
            Duration::from_secs(rules.settle(&source.id, None) * 60),
        ),
        min_sample: rules.sample_minimum(&source.id, rules.min_sample),
        options,
    };
    let mut judged = check.judged(lookback).await;
    if judged.health.status == Status::InsufficientSample && lookback < WIDEST_SAMPLE_WINDOW {
        // too few events to say a field is gone: ask a longer window before reporting it
        judged = check
            .judged((lookback * WIDEN_FACTOR).min(WIDEST_SAMPLE_WINDOW))
            .await;
    }
    let profile = (!judged.sample.rows.is_empty() && judged.sample.error.is_none()).then(|| {
        let mut record = profile_record(
            source,
            &judged.sample.rows,
            backend.row_shape(),
            &judged.sample.query,
            &backend.scope(source),
            checked_at,
            Some(judged.start),
            Some(judged.end),
            expectations.field_usage(&source.id),
        );
        record
            .fields
            .retain(|name, _| !backend.is_metadata_field(name));
        record.catalog = expectations.catalog_event(source);
        record
    });
    Checked {
        health: judged.health,
        profile,
    }
}
