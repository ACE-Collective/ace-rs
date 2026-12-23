//! Judging one sample: what the hunts and docs expect of a source, what the sample carries, and
//! the findings that follow.
//!
//! Per source, one status: `healthy`, `quiet` (empty, but no longer than its history says it often
//! is), `delayed` (still receiving, so its newest events were sampled), `no_data`, `query_error`,
//! `field_missing` or `insufficient_sample`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use crate::backend::{RowShape, Sample};
use crate::profile::{field_stats, flatten_rows};
use crate::report::{Finding, HuntRef, Report, Severity, SourceHealth, Status};
use crate::rules::{self, HealthRules, SourceKind, highest, round_to, sort_findings};
use crate::signatures::Role;
use crate::{Row, Source};

pub const SCHEMA_VERSION: u32 = 2;

// A format change needs both sides to be clearly one format, or a field that is legitimately a
// union of formats would flip on every sample.
const FORMAT_MIN_SHARE: f64 = 0.9;

// An hour within this share of the field's busiest hour of its current population looks like now.
const LIKE_NOW: f64 = 0.1;

const USUAL_GAP_QUANTILE: f64 = 0.95;
const USUAL_GAP_MIN_GAPS: usize = 8;

/// How much detection depends on a source or field.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Exposure {
    pub hunts: usize,
    pub top_weight: u32,
    pub observable: bool,
    /// The strongest role the field plays in any dependent hunt; `None` when unknown or for a source.
    pub role: Option<Role>,
}

/// How a source behaved before an empty sample.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct History {
    pub count: u64,
    pub window_minutes: u64,
    /// The newest event.
    pub last_seen: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
    /// The newest delivery (ingest or index time).
    pub last_received: Option<DateTime<Utc>>,
    /// How long the source normally goes between deliveries ([`usual_gap_minutes`]).
    pub usual_gap_minutes: Option<f64>,
    /// The same, counted in days over a long window: a bursty source's week can make a burst look
    /// normal, its quarter cannot.
    pub daily_gap_minutes: Option<f64>,
    /// The index or repository the source arrives through, asked for an alert source only.
    pub pipe: Option<String>,
    pub pipe_alive: Option<bool>,
    /// Whether the daily rhythm (and an alert source's pipe) were asked: a silence the week cannot
    /// explain is reported as `no_data` until they are, so the caller knows to ask.
    pub settled: bool,
}

fn minutes_between(earlier: DateTime<Utc>, later: DateTime<Utc>) -> f64 {
    ((later - earlier).as_seconds_f64() / 60.0).max(0.0)
}

impl History {
    /// Minutes since the source last received anything; a feed that delivers late is not silent.
    pub fn silence_minutes(&self) -> Option<f64> {
        let last = self.last_received.or(self.last_seen)?;
        Some(minutes_between(last, self.now))
    }

    pub fn per_hour(&self) -> f64 {
        if self.window_minutes == 0 {
            return 0.0;
        }
        60.0 * self.count as f64 / self.window_minutes as f64
    }

    /// Events the source's normal rate predicts for the time it has been silent.
    pub fn expected_in_silence(&self) -> Option<f64> {
        Some(self.per_hour() * self.silence_minutes()? / 60.0)
    }

    /// Silent no longer than `factor` times its usual wait between deliveries.
    pub fn within_usual_gap(&self, factor: f64) -> bool {
        matches!((self.silence_minutes(), self.usual_gap_minutes), (Some(s), Some(g)) if s <= factor * g)
    }

    /// Silent no longer than `factor` times its usual wait in days.
    pub fn within_daily_gap(&self, factor: f64) -> bool {
        matches!((self.silence_minutes(), self.daily_gap_minutes), (Some(s), Some(g)) if s <= factor * g)
    }

    /// How far the newest event's timestamp trails the newest delivery.
    pub fn event_lag_minutes(&self) -> Option<f64> {
        Some(minutes_between(self.last_seen?, self.last_received?))
    }
}

/// The longest normal wait between two deliveries, from the starts of the slots that received
/// something: a continuous feed's is one slot. Unknown with too few gaps.
pub fn usual_gap_minutes(slot_starts_epoch_secs: &[f64]) -> Option<f64> {
    let mut slots = slot_starts_epoch_secs.to_vec();
    slots.sort_by(f64::total_cmp);
    let mut gaps: Vec<f64> = slots.windows(2).map(|w| w[1] - w[0]).collect();
    if gaps.len() < USUAL_GAP_MIN_GAPS {
        return None;
    }
    gaps.sort_by(f64::total_cmp);
    Some(quantile(&gaps, USUAL_GAP_QUANTILE) / 60.0)
}

/// `values` is sorted and not empty.
fn quantile(values: &[f64], q: f64) -> f64 {
    values[((q * values.len() as f64) as usize).min(values.len() - 1)]
}

/// One field as measured in the current sample.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FieldStats {
    pub populated: f64,
    pub present_count: u64,
    pub dominant_class: String,
    pub class_share: f64,
}

/// One field as documented before this sample.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldBaseline {
    pub populated: f64,
    pub dominant_class: String,
    pub class_share: f64,
    pub sample_count: u64,
}

impl Default for FieldBaseline {
    fn default() -> FieldBaseline {
        FieldBaseline {
            populated: 0.0,
            dominant_class: String::new(),
            class_share: 1.0,
            sample_count: 0,
        }
    }
}

/// What hunts and docs say about one source.
pub trait SourceContext: Sync {
    /// Hunt-declared fields plus the documented fields hunts still use.
    fn expected_fields(&self) -> &[String];
    /// Names of the enabled hunts that read the source.
    fn dependents(&self) -> &[String];
    fn dependent_refs(&self) -> &[HuntRef];
    /// The source's exposure (`None`) or a field's.
    fn exposure(&self, field: Option<&str>) -> Exposure;
    fn baseline(&self, field: &str) -> Option<FieldBaseline>;
    /// False only for a hunt-used source a census has never observed.
    fn observed(&self) -> bool;
}

/// What [`evaluate_source`] judges besides the rules.
pub struct Evidence<'a> {
    pub source_id: &'a str,
    pub sample_count: u64,
    pub errors: &'a [String],
    pub stats: &'a dyn Fn(&str) -> FieldStats,
    pub context: &'a dyn SourceContext,
    pub lookback_minutes: u64,
    pub min_sample: u64,
    pub truncated: bool,
    pub extraction_at_risk: bool,
    pub history: Option<&'a History>,
    /// Each field's hourly populations before the sample, oldest first.
    pub populations: Option<&'a BTreeMap<String, Vec<f64>>>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Evaluation {
    pub findings: Vec<Finding>,
    pub unverified_fields: Vec<String>,
    /// An empty sample the source's history explains: silent, but no longer than it usually is.
    pub quiet: bool,
}

impl Evaluation {
    fn quiet() -> Evaluation {
        Evaluation {
            quiet: true,
            ..Evaluation::default()
        }
    }
}

/// `value` with no decimals and thousands separators.
fn commas(value: f64) -> String {
    let digits = format!("{value:.0}");
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn percent(value: f64) -> String {
    format!("{:.0}%", value * 100.0)
}

fn duration(minutes: f64) -> String {
    if minutes < 120.0 {
        format!("{minutes:.0}m")
    } else if minutes < 2.0 * 1440.0 {
        format!("{:.0}h", minutes / 60.0)
    } else {
        format!("{:.0}d", minutes / 1440.0)
    }
}

fn rate(per_hour: f64) -> String {
    if per_hour >= 1.0 {
        format!("~{}/hour", commas(per_hour))
    } else if per_hour * 24.0 >= 1.0 {
        format!("~{:.0}/day", per_hour * 24.0)
    } else {
        format!("~{:.1}/week", per_hour * 24.0 * 7.0)
    }
}

fn silence_message(lookback_minutes: u64, history: Option<&History>, observed: bool) -> String {
    let suffix = if observed {
        ""
    } else {
        "; never observed in documented telemetry"
    };
    let Some(history) = history else {
        return format!("no events in the last {lookback_minutes}m{suffix}");
    };
    let Some(last_seen) = history.last_seen else {
        let window = duration(history.window_minutes as f64);
        return format!("no events in the last {window}{suffix}");
    };
    let last = history.last_received.unwrap_or(last_seen);
    let mut text = format!(
        "nothing received for {} (last {}Z); normally {}, so ~{} were expected",
        duration(history.silence_minutes().unwrap_or(0.0)),
        last.format("%Y-%m-%d %H:%M"),
        rate(history.per_hour()),
        commas(history.expected_in_silence().unwrap_or(0.0)),
    );
    if let Some(gap) = history.daily_gap_minutes {
        text += &format!(
            "; it seldom goes more than {} without events",
            duration(gap)
        );
    }
    if let (Some(pipe), Some(alive)) = (&history.pipe, history.pipe_alive) {
        let state = if alive {
            "is delivering"
        } else {
            "delivered nothing either"
        };
        text += &format!("; its pipe {pipe} {state}");
    }
    text + suffix
}

struct Scorer<'a> {
    rules: &'a HealthRules,
    source_id: &'a str,
    findings: Vec<Finding>,
}

impl Scorer<'_> {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        rule: &str,
        message: String,
        exposure: f64,
        fields: Vec<String>,
        confidence: f64,
        magnitude: Option<f64>,
        cap: Option<Severity>,
    ) {
        let scored = self.rules.score_finding(
            rule,
            self.source_id,
            exposure,
            confidence,
            magnitude,
            None,
            cap,
        );
        self.findings.push(Finding {
            id: scored.id,
            rule: rule.to_owned(),
            severity: scored.severity,
            score: scored.score,
            score_breakdown: Some(scored.breakdown),
            message,
            fields,
        });
    }

    fn finish(mut self, unverified_fields: Vec<String>) -> Evaluation {
        sort_findings(&mut self.findings);
        Evaluation {
            findings: self.findings,
            unverified_fields,
            quiet: false,
        }
    }
}

/// Scored findings for one sampled source. A disabled source has none.
///
/// A hunt field alerts only when its documented population makes the absence (or drop) meaningful:
/// `population * sample_count` must reach `min_expected_occurrences`. Rare and conditional fields
/// stay quiet, and fields with no documented baseline are returned as unverified. `populations`
/// overrules the doc: a field that is often this sparse in a normal hour (the event mix moves it)
/// is neither missing nor dropped.
pub fn evaluate_source(rules: &HealthRules, evidence: &Evidence<'_>) -> Evaluation {
    let Evidence {
        source_id,
        sample_count,
        errors,
        context,
        history,
        ..
    } = *evidence;
    let settings = rules.for_source(source_id);
    if !settings.enabled {
        return Evaluation::default();
    }
    let scoring = &rules.scoring;
    let mut scorer = Scorer {
        rules,
        source_id,
        findings: Vec::new(),
    };
    let source_exposure = rules.exposure_value(&context.exposure(None));

    if let Some(error) = errors.first() {
        let message = format!("query failed: {error}");
        scorer.add(
            rules::QUERY_ERROR,
            message,
            source_exposure,
            Vec::new(),
            1.0,
            None,
            None,
        );
    }
    if sample_count > 0 {
        return evaluate_fields(evidence, scorer, source_exposure);
    }
    if !errors.is_empty() {
        return scorer.finish(Vec::new());
    }

    let observed = context.observed();
    let confidence = if observed {
        1.0
    } else {
        scoring.never_observed_confidence
    };
    if let Some(history) = history {
        let rare = history
            .expected_in_silence()
            .is_some_and(|n| n < scoring.silence_expected_events);
        if rare
            || history.within_usual_gap(scoring.silence_gap_factor)
            || history.within_daily_gap(scoring.silence_gap_factor)
        {
            return Evaluation::quiet();
        }
    }
    let mut cap = None;
    if settings.kind == SourceKind::Alert {
        let Some(history) = history else {
            return Evaluation::quiet();
        };
        if history.settled && history.pipe_alive != Some(false) {
            // nothing happened is the likely reading while its pipe delivers: at most worth a
            // note, and only once it is quieter than its own rhythm says it can be
            if history.daily_gap_minutes.is_none() {
                return Evaluation::quiet();
            }
            cap = Some(Severity::Info);
        }
    }
    let message = silence_message(evidence.lookback_minutes, history, observed);
    scorer.add(
        rules::NO_DATA,
        message,
        source_exposure,
        Vec::new(),
        confidence,
        None,
        cap,
    );
    scorer.finish(Vec::new())
}

fn evaluate_fields(
    evidence: &Evidence<'_>,
    mut scorer: Scorer<'_>,
    source_exposure: f64,
) -> Evaluation {
    let rules = scorer.rules;
    let scoring = &rules.scoring;
    let settings = rules.for_source(evidence.source_id);
    let context = evidence.context;
    let sample_count = evidence.sample_count;
    let count = sample_count as f64;
    let few = sample_count < evidence.min_sample;

    let field_exposure = |names: &[String]| {
        names
            .iter()
            .map(|name| rules.exposure_value(&context.exposure(Some(name))))
            .fold(0.0, f64::max)
    };
    let extraction = if evidence.extraction_at_risk {
        scoring.json_extraction_confidence
    } else {
        1.0
    };
    // The field's normal hours, sorted: its hourly populations less the newest run of hours
    // already as sparse as now, so an outage never becomes its own baseline.
    let hourly = |name: &str, current: f64| -> Option<Vec<f64>> {
        let mut values = evidence
            .populations
            .and_then(|p| p.get(name))
            .cloned()
            .unwrap_or_default();
        // relative to how populated the field gets: an absolute margin would read every hour of
        // a field on 1% of events as "as empty as now"
        let like_now = current + LIKE_NOW * values.iter().copied().fold(0.0, f64::max);
        while values.last().is_some_and(|v| *v <= like_now) {
            values.pop();
        }
        if (values.len() as u64) < scoring.population_history_min_hours {
            return None;
        }
        values.sort_by(f64::total_cmp);
        Some(values)
    };

    let ignored: BTreeSet<&str> = settings.ignore_fields.iter().map(String::as_str).collect();
    let mut missing: Vec<String> = Vec::new();
    let mut details: Vec<String> = Vec::new();
    let mut inconclusive: Vec<String> = Vec::new();
    let mut unverified: Vec<String> = Vec::new();
    // field to (magnitude, description)
    let mut dropped: BTreeMap<String, (f64, String)> = BTreeMap::new();
    let mut reformatted: BTreeMap<String, String> = BTreeMap::new();

    let expected_fields: BTreeSet<&str> = context
        .expected_fields()
        .iter()
        .map(String::as_str)
        .filter(|name| !ignored.contains(name))
        .collect();
    for name in expected_fields {
        let now = (evidence.stats)(name);
        let base = context.baseline(name).filter(|b| b.populated != 0.0);
        if now.populated > 0.0 {
            let Some(base) = base else { continue };
            let drop = base.populated - now.populated;
            let large_baseline = base.sample_count >= scoring.drift_min_baseline_sample;
            // Only a near-universal field with a large baseline can show a parser regression; a
            // conditional field, or one measured on a few dozen events, drifts with the event mix.
            if base.populated >= scoring.population_drop_min_baseline
                && large_baseline
                && drop > scoring.population_drop_threshold
                && drop * count >= rules.min_expected_occurrences
            {
                match hourly(name, now.populated) {
                    None => {
                        let text = format!("{name} (down {} from documented)", percent(drop));
                        dropped.insert(name.to_owned(), (drop, text));
                    }
                    Some(normal) => {
                        let usual = quantile(&normal, 0.5);
                        let low = quantile(&normal, scoring.population_normal_quantile);
                        if now.populated < low
                            && usual - now.populated > scoring.population_drop_threshold
                        {
                            let text = format!(
                                "{name} ({} now, usually {}, {} in a quiet hour)",
                                percent(now.populated),
                                percent(usual),
                                percent(low)
                            );
                            dropped.insert(name.to_owned(), (usual - now.populated, text));
                        }
                    }
                }
            }
            if now.present_count as f64 >= rules.min_expected_occurrences
                && large_baseline
                && !matches!(base.dominant_class.as_str(), "" | "null")
                && !matches!(now.dominant_class.as_str(), "" | "null")
                && base.class_share >= FORMAT_MIN_SHARE
                && now.class_share >= FORMAT_MIN_SHARE
                && base.dominant_class != now.dominant_class
            {
                let text = format!("{name} ({} -> {})", base.dominant_class, now.dominant_class);
                reformatted.insert(name.to_owned(), text);
            }
            continue;
        }
        let Some(base) = base else {
            unverified.push(name.to_owned());
            continue;
        };
        let mut expected = base.populated * count;
        let mut basis = format!("documented {}", percent(base.populated));
        if let Some(normal) = hourly(name, 0.0) {
            let low = quantile(&normal, scoring.population_normal_quantile);
            if low * count < rules.min_expected_occurrences {
                continue; // as sparse as this in a normal hour: the event mix, not a lost field
            }
            expected = low * count;
            basis = format!("{} even in a quiet hour", percent(low));
        }
        if expected >= rules.min_expected_occurrences {
            missing.push(name.to_owned());
            details.push(format!(
                "{name} ({basis}, expected ~{expected:.0} of {sample_count})"
            ));
        } else if few {
            inconclusive.push(name.to_owned());
        }
    }

    let mut required_missing: Vec<String> = settings
        .required_fields
        .iter()
        .filter(|name| {
            !ignored.contains(name.as_str())
                && !missing.contains(name)
                && (evidence.stats)(name).populated <= 0.0
        })
        .cloned()
        .collect();
    required_missing.sort();
    if few {
        inconclusive.append(&mut required_missing);
    }

    if !missing.is_empty() {
        let message = format!("hunt field(s) absent: {}", details.join(", "));
        let exposure = field_exposure(&missing);
        scorer.add(
            rules::HUNT_FIELD_MISSING,
            message,
            exposure,
            missing,
            extraction,
            None,
            None,
        );
    }
    if !dropped.is_empty() {
        let shown: Vec<&str> = dropped.values().map(|(_, text)| text.as_str()).collect();
        let message = format!(
            "hunt field(s) populated far less often: {}",
            shown.join(", ")
        );
        let magnitude = dropped.values().map(|(m, _)| *m).fold(0.0, f64::max);
        let fields: Vec<String> = dropped.into_keys().collect();
        let exposure = field_exposure(&fields);
        scorer.add(
            rules::HUNT_FIELD_POPULATION_DROP,
            message,
            exposure,
            fields,
            extraction,
            Some(magnitude),
            None,
        );
    }
    if !reformatted.is_empty() {
        let shown: Vec<&str> = reformatted.values().map(String::as_str).collect();
        let message = format!("hunt field(s) changed value format: {}", shown.join(", "));
        let fields: Vec<String> = reformatted.into_keys().collect();
        let exposure = field_exposure(&fields);
        scorer.add(
            rules::HUNT_FIELD_FORMAT_CHANGED,
            message,
            exposure,
            fields,
            1.0,
            None,
            None,
        );
    }
    if !required_missing.is_empty() {
        let message = format!("required field(s) absent: {}", required_missing.join(", "));
        let exposure = scoring.configured.max(field_exposure(&required_missing));
        scorer.add(
            rules::REQUIRED_FIELD_MISSING,
            message,
            exposure,
            required_missing,
            extraction,
            None,
            None,
        );
    }
    if !inconclusive.is_empty() {
        inconclusive.sort();
        let message = format!(
            "only {sample_count} event(s); cannot confirm absent field(s): {}",
            inconclusive.join(", ")
        );
        let exposure = source_exposure.max(field_exposure(&inconclusive));
        scorer.add(
            rules::INSUFFICIENT_SAMPLE,
            message,
            exposure,
            inconclusive,
            1.0,
            None,
            None,
        );
    }
    if evidence.truncated {
        let message = "sample hit the row limit; field population is estimated".to_owned();
        scorer.add(
            rules::SAMPLE_TRUNCATED,
            message,
            source_exposure,
            Vec::new(),
            1.0,
            None,
            None,
        );
    }
    scorer.finish(unverified)
}

fn status(findings: &[Finding], sample_count: u64, errors: &[String], quiet: bool) -> Status {
    let has = |rule: &str| findings.iter().any(|f| f.rule == rule);
    if !errors.is_empty() || has(rules::QUERY_ERROR) {
        Status::QueryError
    } else if quiet {
        Status::Quiet
    } else if sample_count == 0 || has(rules::NO_DATA) {
        Status::NoData
    } else if has(rules::INSUFFICIENT_SAMPLE) {
        Status::InsufficientSample
    } else if has(rules::HUNT_FIELD_MISSING) || has(rules::REQUIRED_FIELD_MISSING) {
        Status::FieldMissing
    } else {
        Status::Healthy
    }
}

/// One sample of one source and what it is judged against.
pub struct Judgement<'a> {
    pub source: &'a Source,
    /// The source's scope as its backend writes it, shown beside the result.
    pub query_scope: String,
    pub shape: RowShape,
    pub sample: &'a Sample,
    pub context: &'a dyn SourceContext,
    pub lookback_minutes: u64,
    pub min_sample: u64,
    pub rules: &'a HealthRules,
    pub history: Option<&'a History>,
    pub populations: Option<&'a BTreeMap<String, Vec<f64>>>,
    /// The window was empty, history said that is normal or late delivery, and `sample` is the
    /// newest events instead.
    pub resampled: bool,
    /// The backend may not have extracted every field of these events.
    pub extraction_at_risk: bool,
}

/// Health for one sample, independent of how it was collected.
pub fn judge(j: Judgement<'_>) -> SourceHealth {
    let rows: Vec<Row> = flatten_rows(&j.sample.rows, j.shape);
    let stats = |name: &str| field_stats(name, &rows);
    let errors: Vec<String> = j.sample.error.iter().cloned().collect();
    let sample_count = j.sample.rows.len() as u64;
    let evaluation = evaluate_source(
        j.rules,
        &Evidence {
            source_id: &j.source.id,
            sample_count,
            errors: &errors,
            stats: &stats,
            context: j.context,
            lookback_minutes: j.lookback_minutes,
            min_sample: j.min_sample,
            truncated: false,
            extraction_at_risk: j.extraction_at_risk,
            history: j.history.filter(|_| !j.resampled),
            populations: j.populations,
        },
    );
    let findings = evaluation.findings;
    let mut status = status(&findings, sample_count, &errors, evaluation.quiet);
    let lag = j
        .history
        .filter(|_| j.resampled)
        .and_then(History::event_lag_minutes);
    if j.resampled && status == Status::Healthy {
        status = if lag.is_some_and(|lag| lag >= j.lookback_minutes as f64) {
            Status::Delayed
        } else {
            Status::Quiet
        };
    }
    let missing: BTreeSet<&String> = findings
        .iter()
        .filter(|f| {
            [
                rules::HUNT_FIELD_MISSING,
                rules::REQUIRED_FIELD_MISSING,
                rules::INSUFFICIENT_SAMPLE,
            ]
            .contains(&f.rule.as_str())
        })
        .flat_map(|f| &f.fields)
        .collect();
    let history = j.history;
    SourceHealth {
        source_id: j.source.id.clone(),
        backend: j.source.backend.clone(),
        status,
        severity: highest(&findings),
        score: findings.iter().map(|f| f.score).max().unwrap_or(0),
        query_scope: j.query_scope,
        query: j.sample.query.clone(),
        lookback_minutes: j.lookback_minutes,
        sample_count,
        min_sample: j.min_sample,
        missing_fields: missing.into_iter().cloned().collect(),
        dependent_hunts: j.context.dependents().to_vec(),
        unverified_fields: evaluation.unverified_fields,
        errors,
        dependent_hunt_refs: j.context.dependent_refs().to_vec(),
        last_seen: history.and_then(|h| h.last_seen),
        per_hour: history.map(|h| round_to(h.per_hour(), 3)),
        last_received: history.and_then(|h| h.last_received),
        event_lag_minutes: lag.map(|lag| lag.round_ties_even() as i64),
        kind: j.rules.for_source(&j.source.id).kind.as_str().to_owned(),
        pipe: history.and_then(|h| h.pipe.clone()),
        pipe_alive: history.and_then(|h| h.pipe_alive),
        findings,
        checked_at: None,
    }
}

/// The report of one check: per-status and per-severity counts and every source's result.
pub fn report(results: Vec<SourceHealth>, checked_at: DateTime<Utc>) -> Report {
    let summary = Status::ALL
        .into_iter()
        .map(|status| {
            let n = results.iter().filter(|r| r.status == status).count();
            (status.as_str().to_owned(), n as u64)
        })
        .collect();
    let alerts = Severity::ALL
        .into_iter()
        .map(|severity| {
            let n = results
                .iter()
                .flat_map(|r| &r.findings)
                .filter(|f| f.severity == severity)
                .count();
            (severity.as_str().to_owned(), n as u64)
        })
        .collect();
    Report {
        schema_version: SCHEMA_VERSION,
        checked_at: Some(checked_at),
        summary,
        alerts,
        sources: results,
        senders: None,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use serde_json::{Value, json};

    use super::*;
    use crate::rules::tests::rules;

    struct Context {
        fields: Vec<String>,
        base: FieldBaseline,
    }

    impl SourceContext for Context {
        fn expected_fields(&self) -> &[String] {
            &self.fields
        }
        fn dependents(&self) -> &[String] {
            &[]
        }
        fn dependent_refs(&self) -> &[HuntRef] {
            &[]
        }
        fn exposure(&self, _field: Option<&str>) -> Exposure {
            Exposure {
                hunts: 1,
                top_weight: 3,
                ..Exposure::default()
            }
        }
        fn baseline(&self, _field: &str) -> Option<FieldBaseline> {
            Some(self.base.clone())
        }
        fn observed(&self) -> bool {
            true
        }
    }

    fn context() -> Context {
        Context {
            fields: vec!["f".to_owned()],
            base: FieldBaseline {
                populated: 1.0,
                dominant_class: "string".to_owned(),
                class_share: 1.0,
                sample_count: 2000,
            },
        }
    }

    fn run(
        rules: &HealthRules,
        rows: Vec<Value>,
        history: Option<&History>,
        populations: Option<&BTreeMap<String, Vec<f64>>>,
        resampled: bool,
    ) -> SourceHealth {
        let sample = Sample {
            rows: rows.iter().filter_map(|r| r.as_object().cloned()).collect(),
            query: "q".to_owned(),
            error: None,
        };
        judge(Judgement {
            source: &Source::new("a:b:c", "a"),
            query_scope: "scope".to_owned(),
            sample: &sample,
            context: &context(),
            lookback_minutes: 60,
            min_sample: 20,
            rules,
            history,
            populations,
            resampled,
            extraction_at_risk: false,
            shape: RowShape::default(),
        })
    }

    fn history(per_week: u64, silent: TimeDelta) -> History {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("in range");
        History {
            count: per_week,
            window_minutes: 7 * 1440,
            last_seen: Some(now - silent),
            now,
            ..History::default()
        }
    }

    #[test]
    fn silence_is_quiet_or_no_data_by_the_sources_history() {
        let rules = rules("");
        // ~2 a day, silent 3 hours: a quarter of an event was expected
        let quiet = history(14, TimeDelta::hours(3));
        let health = run(&rules, vec![], Some(&quiet), None, false);
        assert_eq!((health.status, health.findings.len()), (Status::Quiet, 0));
        assert_eq!(health.per_hour, Some(0.083));

        let silent = history(1680, TimeDelta::hours(5));
        let health = run(&rules, vec![], Some(&silent), None, false);
        assert_eq!(health.status, Status::NoData);
        assert_eq!(
            health.findings[0].message,
            "nothing received for 5h (last 2027-01-15 03:00Z); normally ~10/hour, so ~50 were expected"
        );

        let batched = History {
            usual_gap_minutes: Some(240.0),
            ..history(1680, TimeDelta::hours(5))
        };
        assert_eq!(
            run(&rules, vec![], Some(&batched), None, false).status,
            Status::Quiet
        );
    }

    #[test]
    fn an_alert_source_is_judged_by_its_pipe() {
        let rules = rules("  a:b:c: {reason: passthrough, type: alert}\n");
        let base = History {
            settled: true,
            daily_gap_minutes: Some(1440.0),
            pipe: Some("idx".to_owned()),
            pipe_alive: Some(true),
            ..history(84, TimeDelta::days(4))
        };
        let judged = |history: &History| {
            let health = run(&rules, vec![], Some(history), None, false);
            (health.status, health.severity, health.kind)
        };
        let alert = || "alert".to_owned();
        assert_eq!(
            judged(&base),
            (Status::NoData, Some(Severity::Info), alert())
        );
        let down = History {
            pipe_alive: Some(false),
            ..base.clone()
        };
        assert_eq!(
            judged(&down),
            (Status::NoData, Some(Severity::Critical), alert())
        );
        let unknown_rhythm = History {
            daily_gap_minutes: None,
            ..base
        };
        assert_eq!(judged(&unknown_rhythm), (Status::Quiet, None, alert()));
    }

    #[test]
    fn a_population_drop_is_judged_against_the_fields_normal_hours() {
        let rules = rules("");
        // present on 53% of 100 events
        let rows: Vec<Value> = (0..100)
            .map(|i| {
                if i < 53 {
                    json!({"f": "x y"})
                } else {
                    json!({})
                }
            })
            .collect();
        let dropped = |hours: Vec<f64>| {
            let populations = BTreeMap::from([("f".to_owned(), hours)]);
            !run(&rules, rows.clone(), None, Some(&populations), false)
                .findings
                .is_empty()
        };
        assert!(!dropped(
            [0.13, 0.22, 0.4, 0.52, 0.61, 0.69, 0.78, 0.85].repeat(3)
        ));
        assert!(dropped([0.97, 0.99, 1.0, 1.0].repeat(6)));
        assert!(dropped(vec![1.0; 11]), "too few hours: the doc decides");
        let outage = [vec![1.0; 65], vec![0.5; 8]].concat();
        assert!(dropped(outage), "an outage is not its own baseline");
    }

    #[test]
    fn missing_fields_and_resampled_sources() {
        let rules = rules("");
        let health = run(&rules, vec![json!({"other": 1}); 25], None, None, false);
        assert_eq!(health.status, Status::FieldMissing);
        assert_eq!(health.missing_fields, ["f"]);
        assert_eq!(
            health.findings[0].message,
            "hunt field(s) absent: f (documented 100%, expected ~25 of 25)"
        );
        assert_eq!(
            (health.score, health.severity),
            (63, Some(Severity::Critical))
        );

        let mut late = history(14, TimeDelta::hours(6));
        late.last_received = Some(late.now);
        let health = run(&rules, vec![json!({"f": "x"}); 25], Some(&late), None, true);
        assert_eq!(health.status, Status::Delayed);
        assert_eq!(health.event_lag_minutes, Some(360));

        let report = report(vec![health], late.now);
        assert_eq!(report.summary["delayed"], 1);
        assert_eq!(report.alerts["critical"], 0);
    }

    #[test]
    fn the_usual_gap_ignores_one_outage() {
        let mut slots: Vec<f64> = (0..40).map(|i| f64::from(i) * 1800.0).collect();
        slots.push(200_000.0);
        assert_eq!(usual_gap_minutes(&slots), Some(30.0));
        assert_eq!(usual_gap_minutes(&slots[..8]), None);
    }
}
