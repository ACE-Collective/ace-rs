//! Aggregate workspace measurements for Administration. The caller can pick
//! a closed week, but can never change a cohort or the population behind a share.

use super::{Phase, Timing};
use crate::{ADMIN_READ, Actor, MONITORING_READ, Service, ServiceError};
use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use sqlx::types::Json;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const MAX_EVENTS: i64 = 50_000;
pub const MIN_ANALYSTS: usize = 5;

struct Event {
    analyst: Uuid,
    review_id: Uuid,
    recorded_at: DateTime<Utc>,
    alert: Option<Uuid>,
    alert_type: Option<String>,
    queue_class: Option<String>,
    workspace: String,
    workspace_version: i64,
    is_default: bool,
    renderer: String,
    renderer_version: i64,
    kind: String,
    outcome: Option<String>,
    bulk_count: Option<i32>,
    has_comment: Option<bool>,
    timing: Option<Json<Timing>>,
}

#[derive(Default)]
pub struct Report {
    pub weeks: Vec<NaiveDate>,
    pub selected: Option<NaiveDate>,
    pub rows: Vec<Cohort>,
    pub over_limit: bool,
}

/// A missing count is suppressed. Zero is a released count.
pub struct Cohort {
    pub group: Group,
    pub weekly: usize,
    pub daily: [Option<usize>; 7],
    pub returning: Option<usize>,
    pub sessions: usize,
    pub mixed: Option<usize>,
    pub missing: Option<usize>,
    pub missing_submit: Option<usize>,
    pub excluded: Option<usize>,
    pub gaps: Option<usize>,
    pub abandoned: Option<usize>,
    pub incomplete: Option<usize>,
    pub errors: Option<usize>,
    pub comments: Option<usize>,
    pub corrections: Option<usize>,
    pub reopens: Option<usize>,
    pub investigations: Option<usize>,
    pub directions: Vec<(String, usize)>,
    pub completed: Option<usize>,
    pub share_total: Option<usize>,
    pub timing: Option<ReviewTime>,
}

pub struct ReviewTime {
    pub singles: usize,
    pub per_hour: Option<f64>,
    pub first_ms: f64,
    pub wait_ms: f64,
    pub false_positive: Option<Distribution>,
}

pub struct Distribution {
    pub sample: usize,
    pub median_ms: f64,
    pub p90_ms: f64,
}

impl Service {
    /// None means collection is off. Both grants apply even then.
    pub async fn workspace_analytics(
        &self,
        actor: &Actor,
        week: Option<NaiveDate>,
    ) -> Result<Option<Report>, ServiceError> {
        let action = "workspace_analytics";
        let result = self
            .gate
            .read(actor, action, &ADMIN_READ, &|tx| {
                Box::pin(async move {
                    crate::gate::require(tx.conn(), actor, &MONITORING_READ, action).await?;
                    if !self.workspace_metrics_enabled() {
                        return Ok(None);
                    }
                    let now = crate::lists::now(tx.conn()).await?;
                    let monday = now.date_naive()
                        - Duration::days(i64::from(now.weekday().num_days_from_monday()));
                    let retention =
                        Duration::days(i64::from(self.workspace_metrics.retention_days.get()));
                    let weeks: Vec<_> = (1..=12)
                        .map(|back| monday - Duration::weeks(back))
                        .take_while(|day| {
                            day.and_time(chrono::NaiveTime::MIN).and_utc() > now - retention
                        })
                        .collect();
                    if week.is_some_and(|date| !weeks.contains(&date)) {
                        return Err(ServiceError::InvalidRequest(
                            "Choose a complete UTC week within retention.".into(),
                        ));
                    }
                    let selected = week.or_else(|| weeks.first().copied());
                    let report = Report {
                        weeks,
                        selected,
                        ..Report::default()
                    };
                    if let Some(date) = selected {
                        let start = date.and_time(chrono::NaiveTime::MIN).and_utc();
                        // Read all workspaces together. Filtering before grouping would
                        // turn a switch into two single-workspace reviews. Exclude rows
                        // that would expire partway through this week's availability.
                        sqlx::query!("SET LOCAL statement_timeout = '3s'")
                            .execute(tx.conn())
                            .await?;
                        let events = sqlx::query_as!(
                            Event,
                            r#"
                    SELECT analyst,review_id,recorded_at,alert,alert_type,queue_class,
                           workspace,workspace_version,is_default,renderer,renderer_version,
                           kind,outcome,bulk_count,has_comment,timing AS "timing: Json<Timing>"
                    FROM workspace_metrics.events
                    WHERE recorded_at >= $1 AND recorded_at < $2
                      AND expires_at > now() AND expires_at >= $3
                      AND (screen <> 'shell' OR kind = 'preference_change')
                    LIMIT $4"#,
                            start,
                            start + Duration::weeks(1),
                            start + retention,
                            MAX_EVENTS + 1
                        )
                        .fetch_all(tx.conn())
                        .await?;
                        return Ok(Some((report, events)));
                    }
                    Ok(Some((report, Vec::new())))
                })
            })
            .await?;
        let Some((mut report, events)) = result else {
            return Ok(None);
        };
        if events.len() > MAX_EVENTS as usize {
            report.over_limit = true;
        } else {
            report.summarize(events);
        }
        Ok(Some(report))
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub workspace: String,
    pub version: i64,
    pub is_default: bool,
    pub alert_type: String,
    pub queue: String,
    pub work: &'static str,
}

impl Event {
    fn committed(&self) -> bool {
        matches!(self.kind.as_str(), "confirmation" | "correction")
    }

    fn seq(&self) -> u32 {
        self.timing.as_ref().map_or(0, |t| t.seq.get())
    }
}

struct Review {
    analyst: Uuid,
    day: u32,
    completed: bool,
    active: u64,
    first: Option<u32>,
    wait: u64,
    fp: bool,
    mixed: bool,
    missing: bool,
    missing_submit: bool,
    gaps: bool,
    abandoned: bool,
    error: bool,
    comment: bool,
    correction: bool,
    reopen: bool,
    investigation: bool,
    directions: BTreeSet<String>,
}

impl Review {
    fn from_events(session: &[Event], anchor: &Event) -> (Group, Self) {
        let bulk = session.iter().any(|e| e.bulk_count.is_some_and(|n| n > 1));
        let preference = anchor.kind == "preference_change";
        let work = if preference {
            "preference"
        } else if bulk {
            "bulk"
        } else if anchor.alert.is_none() {
            "unknown"
        } else {
            "single"
        };
        let classify = |field: fn(&Event) -> Option<&str>| {
            let mut values = session.iter().filter_map(field);
            match values.next() {
                None => "unknown",
                Some(first) if values.any(|v| v != first) => "mixed",
                Some(first) => first,
            }
            .to_owned()
        };
        let group = Group {
            workspace: anchor.workspace.clone(),
            version: anchor.workspace_version,
            is_default: anchor.is_default,
            alert_type: classify(|e| e.alert_type.as_deref()),
            queue: classify(|e| e.queue_class.as_deref()),
            work,
        };
        let mixed = session.iter().any(|e| {
            e.workspace != anchor.workspace
                || e.workspace_version != anchor.workspace_version
                || e.renderer != anchor.renderer
                || e.renderer_version != anchor.renderer_version
        });
        let timed = session
            .iter()
            .filter(|e| e.timing.is_some())
            .collect::<Vec<_>>();
        let mut directions = BTreeSet::new();
        for pair in timed.windows(2) {
            if pair[0].workspace != pair[1].workspace
                && pair[0].seq().checked_add(1) == Some(pair[1].seq())
            {
                directions.insert(format!("{} to {}", pair[0].workspace, pair[1].workspace));
            }
        }
        let times = session.iter().filter_map(|e| e.timing.as_deref());
        let gaps = times
            .clone()
            .enumerate()
            .any(|(i, t)| t.seq.get() as usize != i + 1);
        let missing = timed.is_empty();
        let error = session.iter().any(|e| e.kind == "technical_outcome")
            || times.clone().any(|t| matches!(t.phase, Phase::Error));
        let abandoned = times.clone().any(|t| matches!(t.phase, Phase::Abandon));
        let correction = session.iter().any(|e| e.kind == "correction");
        let first = times
            .clone()
            .next()
            .filter(|t| matches!(t.phase, Phase::Start))
            .and_then(|t| t.first_ms);
        let valid = work == "single"
            && anchor.committed()
            && !mixed
            && !gaps
            && !error
            && !abandoned
            && !correction
            && session.iter().filter(|e| e.committed()).count() == 1
            && session.iter().all(|e| e.alert == anchor.alert)
            && times
                .clone()
                .filter(|t| matches!(t.phase, Phase::Start))
                .count()
                == 1
            && times
                .clone()
                .filter(|t| matches!(t.phase, Phase::Submit))
                .count()
                == 1
            && times
                .clone()
                .next_back()
                .is_some_and(|t| matches!(t.phase, Phase::Submit));
        let review = Review {
            analyst: anchor.analyst,
            day: anchor.recorded_at.weekday().num_days_from_monday(),
            completed: anchor.committed(),
            first: first.filter(|_| valid),
            active: times.clone().map(|t| u64::from(t.active_ms)).sum(),
            wait: times.map(|t| u64::from(t.wait_ms)).sum(),
            fp: anchor.outcome.as_deref() == Some("false_positive"),
            missing_submit: !session.iter().any(|e| {
                e.timing
                    .as_ref()
                    .is_some_and(|t| matches!(t.phase, Phase::Submit))
            }),
            mixed,
            missing,
            gaps,
            abandoned: abandoned && !anchor.committed(),
            error,
            correction,
            directions,
            comment: session
                .iter()
                .any(|e| e.committed() && e.has_comment == Some(true)),
            reopen: session
                .iter()
                .any(|e| e.outcome.as_deref() == Some("reopened")),
            investigation: session.iter().any(|e| e.kind == "investigation"),
        };
        (group, review)
    }
}

impl Report {
    fn summarize(&mut self, mut events: Vec<Event>) {
        let mut groups = BTreeMap::<Group, Vec<Review>>::new();
        events.sort_unstable_by_key(|e| (e.analyst, e.review_id, e.seq(), e.recorded_at, e.alert));
        for session in events.chunk_by(|a, b| (a.analyst, a.review_id) == (b.analyst, b.review_id))
        {
            let Some(anchor) = session
                .iter()
                .find(|e| e.committed())
                .or_else(|| session.last())
            else {
                continue;
            };
            let (group, review) = Review::from_events(session, anchor);
            groups.entry(group).or_default().push(review);
        }
        self.rows = groups
            .into_iter()
            .filter_map(|(group, reviews)| Cohort::publish(group, &reviews))
            .collect();
        let mut totals = BTreeMap::new();
        for row in &self.rows {
            if let Some(n) = row.completed {
                *totals.entry(row.workload()).or_insert(0) += n;
            }
        }
        for row in &mut self.rows {
            row.share_total = row
                .completed
                .and_then(|_| totals.get(&row.workload()).copied());
        }
    }
}

impl Cohort {
    fn workload(&self) -> (String, String, &'static str) {
        (
            self.group.alert_type.clone(),
            self.group.queue.clone(),
            self.group.work,
        )
    }

    fn publish(group: Group, reviews: &[Review]) -> Option<Self> {
        let mut days = BTreeMap::<Uuid, u8>::new();
        for review in reviews {
            *days.entry(review.analyst).or_default() |= 1 << review.day;
        }
        let weekly = days.len();
        if weekly < MIN_ANALYSTS {
            return None;
        }
        // With weekly totals, even large daily counts can reveal one return.
        let mut schedules = [0usize; 128];
        for &mask in days.values() {
            schedules[usize::from(mask)] += 1;
        }
        let safe = schedules.iter().all(|&n| n == 0 || n >= MIN_ANALYSTS);
        let users = |select: &dyn Fn(u8) -> bool| {
            safe.then(|| days.values().filter(|&&mask| select(mask)).count())
        };
        let daily = std::array::from_fn(|i| users(&|mask| mask & (1 << i) != 0));
        let returning = users(&|mask| mask.count_ones() > 1);
        let all = reviews.iter().collect::<Vec<_>>();
        let done = all
            .iter()
            .copied()
            .filter(|r| r.completed)
            .collect::<Vec<_>>();
        let status = partition(&all, |r| (r.completed, r.abandoned));
        let completed = status.then_some(done.len());
        // Timed reviews cannot contribute to these counts. Check the
        // remainder within each status before releasing the exclusions.
        let exclusions = partition(&all, |r| {
            (
                r.completed,
                r.abandoned,
                r.first.is_some(),
                r.mixed,
                r.gaps,
                r.error,
            )
        });
        let classified = status && partition(&done, |r| (r.correction, r.reopen));
        let timing_safe = status
            && partition(&done, |r| {
                (
                    r.first.is_some(),
                    r.missing,
                    r.missing_submit,
                    r.correction,
                    r.mixed,
                    r.gaps,
                    r.error,
                )
            });
        let count = |rows: &[&Review], select: fn(&Review) -> bool| {
            rows.iter().filter(|r| select(r)).count()
        };
        Some(Self {
            group,
            completed,
            share_total: None,
            weekly,
            daily,
            returning,
            sessions: reviews.len(),
            directions: if exclusions { directions(&all) } else { vec![] },
            timing: if timing_safe {
                ReviewTime::measure(&done)
            } else {
                None
            },
            mixed: exclusions.then(|| count(&all, |r| r.mixed)),
            missing_submit: timing_safe.then(|| count(&done, |r| r.missing_submit)),
            excluded: timing_safe.then(|| count(&done, |r| r.first.is_none())),
            missing: timing_safe.then(|| count(&done, |r| r.missing)),
            gaps: exclusions.then(|| count(&all, |r| r.gaps)),
            abandoned: status.then(|| count(&all, |r| r.abandoned)),
            incomplete: status.then(|| count(&all, |r| !r.completed && !r.abandoned)),
            errors: exclusions.then(|| count(&all, |r| r.error)),
            comments: completed.and_then(|_| visible_count(&done, |r| r.comment)),
            corrections: classified.then(|| count(&done, |r| r.correction)),
            reopens: classified.then(|| count(&done, |r| r.reopen)),
            investigations: visible_count(&all, |r| r.investigation),
        })
    }
}

fn directions(reviews: &[&Review]) -> Vec<(String, usize)> {
    let mixed = reviews
        .iter()
        .copied()
        .filter(|r| r.mixed)
        .collect::<Vec<_>>();
    if !partition(&mixed, |r| r.directions.clone()) {
        return vec![];
    }
    let mut counts = BTreeMap::<String, usize>::new();
    for r in mixed {
        for direction in &r.directions {
            *counts.entry(direction.clone()).or_default() += 1;
        }
    }
    let mut directions = counts.into_iter().collect::<Vec<_>>();
    directions.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    directions.truncate(5);
    directions
}

// A total minus all but one of its parts reveals the last part. Check
// every nonempty leaf together, including nested counts such as reopens.
fn partition<K: Ord>(reviews: &[&Review], key: impl Fn(&Review) -> K) -> bool {
    let mut parts = BTreeMap::<K, BTreeSet<Uuid>>::new();
    for review in reviews {
        parts.entry(key(review)).or_default().insert(review.analyst);
    }
    parts.values().all(|users| users.len() >= MIN_ANALYSTS)
}

fn visible_count(reviews: &[&Review], select: impl Fn(&Review) -> bool) -> Option<usize> {
    partition(reviews, &select).then(|| reviews.iter().filter(|r| select(r)).count())
}

impl ReviewTime {
    fn measure(reviews: &[&Review]) -> Option<Self> {
        let timed = reviews
            .iter()
            .copied()
            .filter(|r| r.first.is_some())
            .collect::<Vec<_>>();
        let singles = timed.len();
        if singles == 0 {
            return None;
        }
        let sample = timed.iter();
        let active = sample.clone().map(|r| r.active).sum::<u64>();
        let false_positive = visible_count(&timed, |r| r.fp).filter(|n| *n > 0).map(|n| {
            let mut values = sample
                .clone()
                .filter(|r| r.fp)
                .map(|r| r.active)
                .collect::<Vec<_>>();
            values.sort_unstable();
            Distribution {
                sample: n,
                median_ms: percentile(&values, 0.5),
                p90_ms: percentile(&values, 0.9),
            }
        });
        let mut waits = sample.clone().map(|r| r.wait).collect::<Vec<_>>();
        let mut first = sample
            .filter_map(|r| r.first.map(u64::from))
            .collect::<Vec<_>>();
        first.sort_unstable();
        waits.sort_unstable();
        Some(Self {
            singles,
            per_hour: (active > 0).then(|| singles as f64 * 3_600_000.0 / active as f64),
            wait_ms: percentile(&waits, 0.5),
            first_ms: percentile(&first, 0.5),
            false_positive,
        })
    }
}

// Linear interpolation, like percentile_cont in tools/classic-review.sql.
fn percentile(sorted: &[u64], fraction: f64) -> f64 {
    let index = (sorted.len() - 1) as f64 * fraction;
    let low = sorted[index.floor() as usize] as f64;
    low + (sorted[index.ceil() as usize] as f64 - low) * index.fract()
}
