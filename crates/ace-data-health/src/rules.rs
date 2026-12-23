//! The committed health rules file: which conditions alert, how they score, for which source.
//!
//! Every finding is scored `round(100 * symptom * exposure * confidence)`: `symptom` is set per
//! rule, `exposure` comes from how many hunts read the source or field and how strongly, and
//! `confidence` lowers a finding the run cannot fully believe.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Map, Value};
use sha1::{Digest, Sha1};

use crate::judge::Exposure;
use crate::report::{Breakdown, Finding, Severity};
use crate::signatures::{Role, Tier};

pub const SCHEMA_VERSION: u64 = 2;

pub const QUERY_ERROR: &str = "query_error";
pub const NO_DATA: &str = "no_data";
pub const HUNT_FIELD_MISSING: &str = "hunt_field_missing";
pub const HUNT_FIELD_POPULATION_DROP: &str = "hunt_field_population_drop";
pub const HUNT_FIELD_FORMAT_CHANGED: &str = "hunt_field_format_changed";
pub const REQUIRED_FIELD_MISSING: &str = "required_field_missing";
pub const INSUFFICIENT_SAMPLE: &str = "insufficient_sample";
pub const SAMPLE_TRUNCATED: &str = "sample_truncated";
// one sender inside a feed
pub const SENDER_SILENT: &str = "sender_silent";
pub const SENDER_NEVER_SEEN: &str = "sender_never_seen";
pub const SENDER_FEED_SILENT: &str = "sender_feed_silent";
pub const SENDER_CONTENT_MISSING: &str = "sender_content_missing";
pub const SENDER_RATE_DROP: &str = "sender_rate_drop";
pub const SENDER_CLOCK_OFFSET: &str = "sender_clock_offset";
pub const SENDER_NEW: &str = "sender_new";
pub const SENDER_UNLISTED: &str = "sender_unlisted";

pub const SENDER_RULE_IDS: [&str; 8] = [
    SENDER_SILENT,
    SENDER_NEVER_SEEN,
    SENDER_FEED_SILENT,
    SENDER_CONTENT_MISSING,
    SENDER_RATE_DROP,
    SENDER_CLOCK_OFFSET,
    SENDER_NEW,
    SENDER_UNLISTED,
];

/// The rules this engine uses, in the order ties between findings are broken. A rules file must
/// define each; other ids in it are ignored.
pub const RULE_IDS: [&str; 16] = [
    QUERY_ERROR,
    NO_DATA,
    HUNT_FIELD_MISSING,
    HUNT_FIELD_POPULATION_DROP,
    HUNT_FIELD_FORMAT_CHANGED,
    REQUIRED_FIELD_MISSING,
    INSUFFICIENT_SAMPLE,
    SAMPLE_TRUNCATED,
    SENDER_SILENT,
    SENDER_NEVER_SEEN,
    SENDER_FEED_SILENT,
    SENDER_CONTENT_MISSING,
    SENDER_RATE_DROP,
    SENDER_CLOCK_OFFSET,
    SENDER_NEW,
    SENDER_UNLISTED,
];

/// How much detection loses when one sender of a tier goes dark.
pub const SENDER_TIERS: [&str; 3] = ["high", "normal", "low"];

const SOURCE_KEYS: [&str; 9] = [
    "reason",
    "enabled",
    "lookback_minutes",
    "settle_minutes",
    "min_sample",
    "required_fields",
    "ignore_fields",
    "severity",
    "type",
];

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RulesError(String);

fn invalid(message: impl Into<String>) -> RulesError {
    RulesError(message.into())
}

/// An event source is telemetry that flows whether or not anything happens, so its silence is an
/// outage. An alert source carries detections another product raised, so its silence usually means
/// nothing happened: it is judged by its pipe and its own rhythm.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SourceKind {
    #[default]
    Event,
    Alert,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Event => "event",
            SourceKind::Alert => "alert",
        }
    }
}

/// One source's overrides.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceRules {
    pub reason: String,
    pub enabled: bool,
    pub lookback_minutes: Option<u64>,
    pub settle_minutes: Option<u64>,
    pub min_sample: Option<u64>,
    pub required_fields: Vec<String>,
    pub ignore_fields: Vec<String>,
    /// Rule id to a forced severity label.
    pub severity: BTreeMap<String, Severity>,
    pub kind: SourceKind,
}

impl Default for SourceRules {
    fn default() -> SourceRules {
        SourceRules {
            reason: String::new(),
            enabled: true,
            lookback_minutes: None,
            settle_minutes: None,
            min_sample: None,
            required_fields: Vec::new(),
            ignore_fields: Vec::new(),
            severity: BTreeMap::new(),
            kind: SourceKind::Event,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scoring {
    pub critical_floor: u64,
    pub warning_floor: u64,
    pub unused: f64,
    pub used: f64,
    pub structural_reference: f64,
    pub template_reference: f64,
    pub observable_reference: f64,
    pub per_extra_hunt: f64,
    pub extra_hunt_cap: u64,
    pub configured: f64,
    pub never_observed_confidence: f64,
    pub json_extraction_confidence: f64,
    pub population_drop_threshold: f64,
    pub population_drop_min_baseline: f64,
    pub drift_min_baseline_sample: u64,
    /// A silent source is reported only when its normal rate predicts at least this many events
    /// for the time it has been silent.
    pub silence_expected_events: f64,
    /// ... and the silence is longer than this many times its usual wait between deliveries.
    pub silence_gap_factor: f64,
    /// A field finding stands only if the field's population is below this quantile of its hourly
    /// populations, given at least `population_history_min_hours` of them.
    pub population_normal_quantile: f64,
    pub population_history_min_hours: u64,
    /// Exposure cap for a field every dependent hunt only shows in its alert.
    pub output_only_exposure: f64,
    pub sender_tiers: BTreeMap<String, f64>,
    /// Exposure floor for a whole feed going dark.
    pub sender_feed_floor: f64,
    pub witness_alive_confidence: f64,
    pub witness_offline_confidence: f64,
    pub unwitnessed_confidence: f64,
}

impl Scoring {
    /// A sender's exposure by tier; an unknown tier is `normal`.
    pub fn sender_exposure(&self, tier: &str) -> f64 {
        self.sender_tiers
            .get(tier)
            .or_else(|| self.sender_tiers.get("normal"))
            .copied()
            .unwrap_or(0.5)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Rule {
    symptom: f64,
    symptom_span: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scored {
    pub severity: Severity,
    pub score: u32,
    pub breakdown: Breakdown,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HealthRules {
    pub lookback_minutes: u64,
    pub settle_minutes: u64,
    pub min_sample: u64,
    pub min_expected_occurrences: f64,
    pub index_time_slack_minutes: u64,
    pub scoring: Scoring,
    rules: BTreeMap<&'static str, Rule>,
    sources: BTreeMap<String, SourceRules>,
    default_source: SourceRules,
}

impl HealthRules {
    pub fn load(path: &Path) -> Result<HealthRules, RulesError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            invalid(format!(
                "cannot read health rules at {}: {e}",
                path.display()
            ))
        })?;
        parse(&text, &path.display().to_string())
    }

    pub fn from_yaml_str(text: &str) -> Result<HealthRules, RulesError> {
        parse(text, "health rules")
    }

    pub fn for_source(&self, source_id: &str) -> &SourceRules {
        self.sources.get(source_id).unwrap_or(&self.default_source)
    }

    pub fn lookback(&self, source_id: &str, requested: u64) -> u64 {
        requested.max(self.for_source(source_id).lookback_minutes.unwrap_or(0))
    }

    pub fn settle(&self, source_id: &str, requested: Option<u64>) -> u64 {
        self.for_source(source_id)
            .settle_minutes
            .or(requested)
            .unwrap_or(self.settle_minutes)
    }

    pub fn sample_minimum(&self, source_id: &str, requested: u64) -> u64 {
        self.for_source(source_id).min_sample.unwrap_or(requested)
    }

    pub fn exposure_value(&self, exposure: &Exposure) -> f64 {
        let s = &self.scoring;
        if exposure.hunts == 0 {
            return s.unused;
        }
        let mut value = s.used;
        if exposure.top_weight >= Tier::Structural.weight() {
            value += s.structural_reference;
        } else if exposure.top_weight == Tier::Template.weight() {
            value += s.template_reference;
        }
        if exposure.observable {
            value += s.observable_reference;
        }
        let extra = s.extra_hunt_cap.min(exposure.hunts as u64 - 1);
        value += s.per_extra_hunt * extra as f64;
        if exposure.role == Some(Role::Output) {
            // losing a field the alert only displays blanks a detail; detection is unaffected
            value = value.min(s.output_only_exposure);
        }
        round_to(value.min(1.0).max(s.unused), 3)
    }

    fn symptom(&self, rule_id: &str, magnitude: Option<f64>) -> f64 {
        // load() requires every id in RULE_IDS, so only a caller's own id is absent
        let Some(rule) = self.rules.get(rule_id) else {
            return 0.0;
        };
        if rule.symptom_span == 0.0 {
            return rule.symptom;
        }
        let m = magnitude.map_or(1.0, |m| m.clamp(0.0, 1.0));
        round_to((rule.symptom + rule.symptom_span * m).min(1.0), 3)
    }

    fn band(&self, score: u32) -> Severity {
        if u64::from(score) >= self.scoring.critical_floor {
            Severity::Critical
        } else if u64::from(score) >= self.scoring.warning_floor {
            Severity::Warning
        } else {
            Severity::Info
        }
    }

    /// Scores one finding. A per-source `severity` override (of `source_id`, else `subject`) forces
    /// the label, never the score; `cap` is the most severe label the finding may have.
    #[allow(clippy::too_many_arguments)]
    pub fn score_finding(
        &self,
        rule_id: &str,
        subject: &str,
        exposure: f64,
        confidence: f64,
        magnitude: Option<f64>,
        source_id: Option<&str>,
        cap: Option<Severity>,
    ) -> Scored {
        let breakdown = Breakdown {
            symptom: self.symptom(rule_id, magnitude),
            exposure: round_to(exposure.clamp(0.0, 1.0), 3),
            confidence: round_to(confidence.clamp(0.0, 1.0), 3),
        };
        let score = (100.0 * breakdown.symptom * breakdown.exposure * breakdown.confidence)
            .round_ties_even() as u32;
        let forced = self
            .for_source(source_id.unwrap_or(subject))
            .severity
            .get(rule_id)
            .copied();
        let mut severity = forced.unwrap_or_else(|| self.band(score));
        if let Some(cap) = cap {
            // Severity orders most severe first
            severity = severity.max(cap);
        }
        Scored {
            severity,
            score,
            breakdown,
            id: finding_id(rule_id, subject),
        }
    }
}

/// Stable across runs for the same problem, so a scheduler can de-duplicate and trend it.
pub fn finding_id(rule: &str, subject: &str) -> String {
    let digest = Sha1::digest(format!("{rule}|{subject}").as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn rule_index(rule: &str) -> usize {
    RULE_IDS
        .iter()
        .position(|id| *id == rule)
        .unwrap_or(RULE_IDS.len())
}

/// Highest score first, then severity, then a stable rule order.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.severity.cmp(&b.severity))
            .then_with(|| rule_index(&a.rule).cmp(&rule_index(&b.rule)))
            .then_with(|| a.message.cmp(&b.message))
    });
}

/// The most severe label among the findings.
pub fn highest<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Option<Severity> {
    findings.into_iter().map(|f| f.severity).min()
}

/// Rounds as Python's `round(value, digits)` does.
pub(crate) fn round_to(value: f64, digits: usize) -> f64 {
    format!("{value:.digits$}").parse().unwrap_or(value)
}

// --- loading ------------------------------------------------------------------

/// `raw[key]`, with an absent or null value as `None`.
fn get<'a>(raw: &'a Value, key: &str) -> Option<&'a Value> {
    raw.get(key).filter(|v| !v.is_null())
}

fn mapping(value: Option<&Value>, message: &str) -> Result<Map<String, Value>, RulesError> {
    match value {
        None => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(invalid(message)),
    }
}

fn integer(value: Option<&Value>, at: &str, minimum: u64) -> Result<u64, RulesError> {
    value
        .and_then(Value::as_u64)
        .filter(|v| *v >= minimum)
        .ok_or_else(|| invalid(format!("{at}: must be an integer >= {minimum}")))
}

fn positive(value: Option<&Value>, default: Option<f64>, at: &str) -> Result<f64, RulesError> {
    match value {
        None => default,
        Some(v) => v.as_f64(),
    }
    .filter(|v| *v > 0.0)
    .ok_or_else(|| invalid(format!("{at}: must be a number > 0")))
}

/// A number from 0 to 1.
fn fraction(value: Option<&Value>, default: Option<f64>, at: &str) -> Result<f64, RulesError> {
    match value {
        None => default,
        Some(v) => v.as_f64(),
    }
    .filter(|v| (0.0..=1.0).contains(v))
    .ok_or_else(|| invalid(format!("{at}: must be a number from 0 to 1")))
}

/// A number from 0 to 1, not 0.
fn share(value: Option<&Value>, default: Option<f64>, at: &str) -> Result<f64, RulesError> {
    let value = fraction(value, default, at)?;
    if value == 0.0 {
        return Err(invalid(format!("{at}: must be greater than 0")));
    }
    Ok(value)
}

fn names(value: Option<&Value>, at: &str) -> Result<Vec<String>, RulesError> {
    let error = || invalid(format!("{at}: must be a list of field names"));
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in value.as_array().ok_or_else(error)? {
        let name = item.as_str().filter(|s| !s.is_empty()).ok_or_else(error)?;
        if seen.insert(name) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

fn severity_label(value: &Value, at: &str) -> Result<Severity, RulesError> {
    Severity::ALL
        .into_iter()
        .find(|s| value.as_str() == Some(s.as_str()))
        .ok_or_else(|| {
            invalid(format!(
                "{at}: severity must be one of critical, warning, info"
            ))
        })
}

fn text<'a>(raw: &'a Value, key: &str, at: &str) -> Result<&'a str, RulesError> {
    get(raw, key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid(format!("{at}.{key} is required")))
}

fn parse(yaml: &str, path: &str) -> Result<HealthRules, RulesError> {
    let mut budget = ace_hunt::yaml::Budget::new(ace_hunt::yaml::Limits::default());
    let data = ace_hunt::yaml::load(yaml, path, &mut budget)
        .map_err(|e| invalid(format!("{path} is not valid YAML: {}", e.message)))?
        .to_json();
    if get(&data, "schema_version").and_then(Value::as_f64) != Some(SCHEMA_VERSION as f64) {
        return Err(invalid(format!(
            "{path}: schema_version must be {SCHEMA_VERSION}"
        )));
    }

    let empty = Value::Null;
    let defaults = get(&data, "defaults").unwrap_or(&empty);
    let default = |key: &str, minimum| {
        integer(
            get(defaults, key),
            &format!("{path}: defaults.{key}"),
            minimum,
        )
    };
    let lookback_minutes = default("lookback_minutes", 1)?;
    let settle_minutes = default("settle_minutes", 0)?;
    let min_sample = default("min_sample", 1)?;
    let min_expected_occurrences = positive(
        get(defaults, "min_expected_occurrences"),
        None,
        &format!("{path}: defaults.min_expected_occurrences"),
    )?;
    let index_time_slack_minutes = default("index_time_slack_minutes", 0)?;
    let scoring = parse_scoring(get(&data, "scoring"), path)?;
    let rules = parse_rules(get(&data, "rules"), path)?;

    let mut sources = BTreeMap::new();
    let configured = mapping(
        get(&data, "sources"),
        &format!("{path}: sources: must be a mapping"),
    )?;
    for (source_id, raw) in &configured {
        let settings = parse_source(raw, &format!("{path}: sources.{source_id}"))?;
        sources.insert(source_id.clone(), settings);
    }

    Ok(HealthRules {
        lookback_minutes,
        settle_minutes,
        min_sample,
        min_expected_occurrences,
        index_time_slack_minutes,
        scoring,
        rules,
        sources,
        default_source: SourceRules::default(),
    })
}

fn parse_rules(
    raw: Option<&Value>,
    path: &str,
) -> Result<BTreeMap<&'static str, Rule>, RulesError> {
    let configured = mapping(raw, &format!("{path}: rules: must be a mapping"))?;
    for id in configured.keys() {
        if !RULE_IDS.contains(&id.as_str()) {
            tracing::debug!(rule = %id, "ignoring a health rule this engine does not use");
        }
    }
    let missing: Vec<&str> = RULE_IDS
        .into_iter()
        .filter(|id| !configured.contains_key(*id))
        .collect();
    if !missing.is_empty() {
        return Err(invalid(format!(
            "{path}: rules must define every supported rule ID (missing {})",
            missing.join(", ")
        )));
    }
    let mut rules = BTreeMap::new();
    for id in RULE_IDS {
        let at = format!("{path}: rules.{id}");
        let empty = Value::Null;
        let raw = configured.get(id).unwrap_or(&empty);
        text(raw, "summary", &at)?;
        let rule = Rule {
            symptom: share(get(raw, "symptom"), None, &format!("{at}.symptom"))?,
            symptom_span: fraction(
                get(raw, "symptom_span"),
                Some(0.0),
                &format!("{at}.symptom_span"),
            )?,
        };
        rules.insert(id, rule);
    }
    Ok(rules)
}

fn parse_source(raw: &Value, at: &str) -> Result<SourceRules, RulesError> {
    let Value::Object(map) = raw else {
        return Err(invalid(format!("{at}: must be a mapping")));
    };
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !SOURCE_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        return Err(invalid(format!(
            "{at}: unknown key(s) {}",
            unknown.join(", ")
        )));
    }
    let reason = text(raw, "reason", at)?.to_owned();
    let enabled = match map.get("enabled") {
        None => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| invalid(format!("{at}.enabled must be true or false")))?,
    };
    let mut severity = BTreeMap::new();
    let forced = mapping(
        get(raw, "severity"),
        &format!("{at}.severity must map supported rule IDs to severities"),
    )?;
    for (rule, value) in &forced {
        let label = severity_label(value, &format!("{at}.severity.{rule}"))?;
        if RULE_IDS.contains(&rule.as_str()) {
            severity.insert(rule.clone(), label);
        } else {
            tracing::debug!(rule = %rule, "ignoring a severity override of an unused health rule");
        }
    }
    let optional = |key: &str, minimum| {
        map.get(key)
            .map(|v| integer(Some(v), &format!("{at}.{key}"), minimum))
            .transpose()
    };
    let kind = match map.get("type") {
        None => SourceKind::Event,
        Some(v) => [SourceKind::Event, SourceKind::Alert]
            .into_iter()
            .find(|k| v.as_str() == Some(k.as_str()))
            .ok_or_else(|| invalid(format!("{at}.type must be one of event, alert")))?,
    };
    Ok(SourceRules {
        reason,
        enabled,
        lookback_minutes: optional("lookback_minutes", 1)?,
        settle_minutes: optional("settle_minutes", 0)?,
        min_sample: optional("min_sample", 1)?,
        required_fields: names(
            get(raw, "required_fields"),
            &format!("{at}.required_fields"),
        )?,
        ignore_fields: names(get(raw, "ignore_fields"), &format!("{at}.ignore_fields"))?,
        severity,
        kind,
    })
}

fn parse_scoring(raw: Option<&Value>, path: &str) -> Result<Scoring, RulesError> {
    let at = format!("{path}: scoring");
    let Some(raw @ Value::Object(_)) = raw else {
        return Err(invalid(format!("{at} is required")));
    };
    let empty = Value::Null;
    let bands = get(raw, "bands").unwrap_or(&empty);
    let exposure = get(raw, "exposure").unwrap_or(&empty);
    let confidence = get(raw, "confidence").unwrap_or(&empty);

    let band = |key: &str| integer(get(bands, key), &format!("{at}.bands.{key}"), 1);
    let critical_floor = band("critical")?;
    let warning_floor = band("warning")?;
    if warning_floor >= critical_floor {
        return Err(invalid(format!(
            "{at}.bands: warning must be below critical"
        )));
    }
    let exposed = |key: &str| fraction(get(exposure, key), None, &format!("{at}.exposure.{key}"));
    let nonzero = |section: &Value, prefix: &str, key: &str, default| {
        share(get(section, key), default, &format!("{at}{prefix}.{key}"))
    };
    let unused = nonzero(exposure, ".exposure", "unused", None)?;
    let used = nonzero(exposure, ".exposure", "used", None)?;
    if used < unused {
        return Err(invalid(format!(
            "{at}.exposure: used must not be below unused"
        )));
    }
    let number =
        |key: &str, default| positive(get(raw, key), Some(default), &format!("{at}.{key}"));

    let mut scoring = Scoring {
        critical_floor,
        warning_floor,
        unused,
        used,
        structural_reference: exposed("structural_reference")?,
        template_reference: exposed("template_reference")?,
        observable_reference: exposed("observable_reference")?,
        per_extra_hunt: exposed("per_extra_hunt")?,
        extra_hunt_cap: integer(
            get(exposure, "extra_hunt_cap"),
            &format!("{at}.exposure.extra_hunt_cap"),
            0,
        )?,
        configured: nonzero(exposure, ".exposure", "configured", None)?,
        never_observed_confidence: nonzero(confidence, ".confidence", "never_observed", None)?,
        json_extraction_confidence: nonzero(
            confidence,
            ".confidence",
            "json_extraction_risk",
            None,
        )?,
        population_drop_threshold: nonzero(raw, "", "population_drop_threshold", None)?,
        population_drop_min_baseline: nonzero(raw, "", "population_drop_min_baseline", None)?,
        drift_min_baseline_sample: integer(
            get(raw, "drift_min_baseline_sample"),
            &format!("{at}.drift_min_baseline_sample"),
            1,
        )?,
        silence_expected_events: number("silence_expected_events", 10.0)?,
        silence_gap_factor: number("silence_gap_factor", 1.5)?,
        population_normal_quantile: nonzero(raw, "", "population_normal_quantile", Some(0.1))?,
        population_history_min_hours: match get(raw, "population_history_min_hours") {
            None => 12,
            value => integer(value, &format!("{at}.population_history_min_hours"), 1)?,
        },
        output_only_exposure: nonzero(exposure, ".exposure", "output_only", Some(0.5))?,
        sender_tiers: [("high", 1.0), ("normal", 0.5), ("low", 0.2)]
            .into_iter()
            .map(|(tier, value)| (tier.to_owned(), value))
            .collect(),
        sender_feed_floor: 0.6,
        witness_alive_confidence: 1.0,
        witness_offline_confidence: 0.2,
        unwitnessed_confidence: 0.9,
    };
    parse_sender_scoring(&mut scoring, get(raw, "senders"), &format!("{at}.senders"))?;
    Ok(scoring)
}

/// `scoring.senders` is optional, and so is each of its keys.
fn parse_sender_scoring(
    scoring: &mut Scoring,
    raw: Option<&Value>,
    at: &str,
) -> Result<(), RulesError> {
    for (key, value) in &mapping(raw, &format!("{at} must be a mapping"))? {
        let target = match key.as_str() {
            "tiers" => {
                if value.is_null() {
                    continue;
                }
                let tiers = value
                    .as_object()
                    .filter(|t| {
                        t.len() == SENDER_TIERS.len()
                            && SENDER_TIERS.iter().all(|name| t.contains_key(*name))
                    })
                    .ok_or_else(|| {
                        invalid(format!(
                            "{at}.tiers must set exactly {}",
                            SENDER_TIERS.join(", ")
                        ))
                    })?;
                for (tier, v) in tiers {
                    let v = share(Some(v), None, &format!("{at}.tiers.{tier}"))?;
                    scoring.sender_tiers.insert(tier.clone(), v);
                }
                continue;
            }
            "feed_floor" => &mut scoring.sender_feed_floor,
            "witness_alive_confidence" => &mut scoring.witness_alive_confidence,
            "witness_offline_confidence" => &mut scoring.witness_offline_confidence,
            "unwitnessed_confidence" => &mut scoring.unwitnessed_confidence,
            _ => return Err(invalid(format!("{at}: unknown key(s) {key}"))),
        };
        *target = share(Some(value), None, &format!("{at}.{key}"))?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A rules file with the usual values, and `sources` appended under `sources:`.
    pub(crate) fn rules_yaml(sources: &str) -> String {
        let rules: String = RULE_IDS
            .iter()
            .map(|id| {
                let symptom = match *id {
                    HUNT_FIELD_MISSING => "0.9",
                    HUNT_FIELD_POPULATION_DROP => "0.3, symptom_span: 0.6",
                    INSUFFICIENT_SAMPLE => "0.2",
                    _ => "1.0",
                };
                format!("  {id}: {{symptom: {symptom}, summary: s}}\n")
            })
            .collect();
        format!(
            "schema_version: 2
defaults: {{settle_minutes: 20, lookback_minutes: 60, min_sample: 20, min_expected_occurrences: 20, index_time_slack_minutes: 0}}
scoring:
  bands: {{critical: 60, warning: 25}}
  exposure: {{unused: 0.3, used: 0.6, structural_reference: 0.1, template_reference: 0.05,
    observable_reference: 0.1, per_extra_hunt: 0.05, extra_hunt_cap: 4, configured: 0.5}}
  confidence: {{never_observed: 0.2, json_extraction_risk: 0.8}}
  population_drop_threshold: 0.25
  population_drop_min_baseline: 0.9
  drift_min_baseline_sample: 200
rules:
{rules}  another_tools_rule: {{symptom: 1.0, summary: s}}
sources:
{sources}"
        )
    }

    pub(crate) fn rules(sources: &str) -> HealthRules {
        HealthRules::from_yaml_str(&rules_yaml(sources)).expect("valid rules")
    }

    #[test]
    fn scores_fall_into_bands_and_overrides_only_change_the_label() {
        let rules = rules("  a:b:c: {reason: known gap, severity: {no_data: info, other: info}}\n");
        let exposure = |hunts, top_weight, observable, role| Exposure {
            hunts,
            top_weight,
            observable,
            role,
        };
        assert_eq!(rules.exposure_value(&Exposure::default()), 0.3);
        assert_eq!(rules.exposure_value(&exposure(5, 3, true, None)), 1.0);
        assert_eq!(
            rules.exposure_value(&exposure(5, 3, false, Some(Role::Output))),
            0.5
        );
        let score = |rule, subject, value, cap| {
            let s = rules.score_finding(rule, subject, value, 1.0, None, None, cap);
            (s.severity, s.score)
        };
        assert_eq!(
            score(HUNT_FIELD_MISSING, "s", 0.7, None),
            (Severity::Critical, 63)
        );
        assert_eq!(
            score(HUNT_FIELD_MISSING, "s", 0.3, None),
            (Severity::Warning, 27)
        );
        assert_eq!(
            score(INSUFFICIENT_SAMPLE, "s", 1.0, None),
            (Severity::Info, 20)
        );
        assert_eq!(score(NO_DATA, "a:b:c", 0.7, None), (Severity::Info, 70));
        assert_eq!(
            score(NO_DATA, "s", 0.7, Some(Severity::Info)),
            (Severity::Info, 70)
        );
    }

    #[test]
    fn finding_ids_match_the_signatures_tooling() {
        // hashlib.sha1(b"no_data|a:b:c").hexdigest()[:12]
        assert_eq!(finding_id(NO_DATA, "a:b:c"), "b80a9571e004");
    }

    #[test]
    fn a_missing_rule_or_bad_override_is_an_error() {
        let text = rules_yaml("  s: {reason: r, lookback_minutes: 0}\n");
        let error = HealthRules::from_yaml_str(&text).expect_err("zero lookback");
        assert!(
            error
                .to_string()
                .contains("lookback_minutes: must be an integer >= 1")
        );
        let text = rules_yaml("").replace("  sender_new:", "  renamed:");
        let error = HealthRules::from_yaml_str(&text).expect_err("missing rule");
        assert!(error.to_string().contains("missing sender_new"));
    }
}
