//! Sender health: is every device in a feed still sending?
//!
//! A feed (`senders.yaml`) is one repository whose events name the device that sent them in one
//! field: a firewall's hostname, a switch's address, a domain controller's computer name, a cloud
//! account. One census per feed counts each sender's events per slot by delivery time over the
//! feed's window, and each sender is judged against its own rhythm, so a firewall sending 10,000
//! events an hour and a switch sending five a day are both reported when they stop, and neither for
//! a normal gap.
//!
//! - `sender_silent`: an established sender delivered nothing for longer than its rate and its usual
//!   gap explain. A witness (a second source that knows the host) raises it when the host is up and
//!   lowers it to info when the host is down.
//! - `sender_never_seen`: a sender the inventory (`expected`) or witness lists delivered nothing.
//! - `sender_feed_silent`: most of a feed went silent together; one finding instead of one per sender.
//! - `sender_content_missing`, `sender_rate_drop`, `sender_clock_offset`, `sender_new`,
//!   `sender_unlisted`: degradations, at warning or below.
//!
//! Each feed's state remembers every sender seen, so one silent for longer than the window is still
//! reported, until an override marks it decommissioned or it has been gone `forget_after_days`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use chrono::{DateTime, NaiveDate, SecondsFormat, SubsecRound, TimeDelta, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::BoxFuture;
use crate::report::{Finding, Severity};
use crate::rules::{self, HealthRules, round_to};

const SCHEMA_VERSION: u64 = 1;

/// The most rows one query asks for; a census that reaches it is retried with wider slots.
pub const MAX_ROWS: usize = 10_000;
const SLOT_WIDEN_FACTOR: u64 = 2;
const MAX_SLOT_RETRIES: u32 = 2;
/// The content value of events that are none of a feed's `content.values`.
pub const OTHER_CONTENT: &str = "other";

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

// a sender's status, worst first
pub const SILENT: &str = "silent";
pub const NEVER_SEEN: &str = "never_seen";
pub const OFFLINE: &str = "offline";
pub const DEGRADED: &str = "degraded";
pub const NEW: &str = "new";
pub const QUIET: &str = "quiet";
pub const REPORTING: &str = "reporting";
pub const MAINTENANCE: &str = "maintenance";
pub const DECOMMISSIONED: &str = "decommissioned";
pub const STATUSES: [&str; 9] = [
    SILENT,
    NEVER_SEEN,
    OFFLINE,
    DEGRADED,
    NEW,
    QUIET,
    REPORTING,
    MAINTENANCE,
    DECOMMISSIONED,
];

// a feed's status
pub const FEED_OK: &str = "ok";
pub const FEED_DEGRADED: &str = "degraded";
pub const FEED_OUTAGE: &str = "outage";
pub const FEED_ERROR: &str = "query_error";

// --- the backend ---------------------------------------------------------------

/// One sender's events in one slot (of one content value, when the feed has `content`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Bucket {
    /// Normalized as the feed's `normalize` says.
    pub sender: String,
    pub content: Option<String>,
    /// When the slot began, in epoch milliseconds; slots are multiples of their length.
    pub slot_ms: i64,
    pub count: u64,
    /// The newest delivery in the slot, in epoch milliseconds.
    pub last_ms: i64,
    /// The mean age of the events at delivery.
    pub lag_minutes: Option<f64>,
}

/// One feed's census, or why it failed.
#[derive(Debug, Clone, Default)]
pub struct CensusSample {
    pub buckets: Vec<Bucket>,
    /// The result was capped, so senders or slots may be missing.
    pub truncated: bool,
    /// The query text as sent.
    pub query: String,
    pub error: Option<String>,
}

/// A host a witness query found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sighting {
    /// Normalized as the witness's `normalize` says.
    pub name: String,
    /// The name as the witness writes it.
    pub raw: String,
    pub last_ms: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Sightings {
    pub seen: Vec<Sighting>,
    pub truncated: bool,
}

pub trait SenderBackend: Send + Sync {
    /// A feed report's `backend`.
    fn name(&self) -> &str;

    /// The feed's scope as a query filter, shown beside its results.
    fn scope(&self, feed: &Feed) -> String;

    /// Every sender's events per `slot_hours` slot of delivery time in `[start, end]`.
    fn census<'a>(
        &'a self,
        feed: &'a Feed,
        slot_hours: u64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> BoxFuture<'a, CensusSample>;

    /// The hosts the witness lists from events delivered in `[start, end]`.
    fn witness_members<'a>(
        &'a self,
        witness: &'a Witness,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Sightings, String>>;

    /// Those of `names` (as the witness writes them) that were up in `[start, end]`.
    fn witness_alive<'a>(
        &'a self,
        witness: &'a Witness,
        names: &'a [String],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Sightings, String>>;
}

// --- configuration -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Normalizer {
    Lower,
    /// Drops the domain.
    Short,
    /// Drops an `ip:port`'s port.
    StripPort,
}

impl Normalizer {
    pub fn as_str(self) -> &'static str {
        match self {
            Normalizer::Lower => "lower",
            Normalizer::Short => "short",
            Normalizer::StripPort => "strip_port",
        }
    }
}

/// The backend's normalization, for names from the inventory.
pub fn normalize_value(value: &str, normalize: &[Normalizer]) -> String {
    let mut value = value.to_owned();
    for op in normalize {
        match op {
            Normalizer::Lower => value = value.to_lowercase(),
            Normalizer::Short => value.truncate(value.find('.').unwrap_or(value.len())),
            Normalizer::StripPort => {
                if let Some((host, port)) = value.rsplit_once(':')
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                {
                    value.truncate(host.len());
                }
            }
        }
    }
    value
}

#[derive(Debug, Clone, PartialEq)]
pub struct Defaults {
    pub window_days: u64,
    pub slot_hours: u64,
    pub established_hours: f64,
    pub min_silence_minutes: f64,
    pub silence_expected_events: f64,
    pub silence_gap_factor: f64,
    pub continuous_coverage: f64,
    pub feed_outage_share: f64,
    pub feed_outage_min_senders: f64,
    pub rate_drop_ratio: f64,
    pub rate_drop_min_expected: f64,
    pub content_min_daily: f64,
    pub clock_offset_minutes: f64,
    pub forget_after_days: f64,
}

impl Default for Defaults {
    fn default() -> Defaults {
        Defaults {
            window_days: 14,
            slot_hours: 6,
            established_hours: 72.0,
            min_silence_minutes: 90.0,
            silence_expected_events: 30.0,
            silence_gap_factor: 1.5,
            continuous_coverage: 0.9,
            feed_outage_share: 0.8,
            feed_outage_min_senders: 3.0,
            rate_drop_ratio: 0.1,
            rate_drop_min_expected: 500.0,
            content_min_daily: 20.0,
            clock_offset_minutes: 90.0,
            forget_after_days: 90.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Content {
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Witness {
    pub name: String,
    pub repo: String,
    pub members: String,
    pub members_key: String,
    pub alive: String,
    pub alive_key: String,
    pub members_days: u64,
    pub alive_minutes: u64,
    pub normalize: Vec<Normalizer>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expected {
    pub name: String,
    pub tier: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Override {
    pub pattern: String,
    pub reason: String,
    pub tier: Option<String>,
    pub state: Option<&'static str>,
    pub until: Option<NaiveDate>,
    glob: Option<Regex>,
}

impl Override {
    fn matches(&self, sender: &str) -> bool {
        match &self.glob {
            Some(glob) => glob.is_match(sender),
            None => sender == self.pattern,
        }
    }

    fn active(&self, today: NaiveDate) -> bool {
        self.until.is_none_or(|until| today <= until)
    }
}

/// A `*?[` pattern as Python's `fnmatch.fnmatchcase` reads it; `None` for a plain name.
fn glob(pattern: &str) -> Result<Option<Regex>, regex::Error> {
    if !pattern.contains(['*', '?', '[']) {
        return Ok(None);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let escape = |c: char| regex::escape(&c.to_string());
    let mut out = String::from(r"(?s)\A");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            '[' => {
                let negated = chars.get(i) == Some(&'!');
                let first = i + usize::from(negated);
                // a ']' right after the opening belongs to the class
                let Some(end) = (first + 1..chars.len()).find(|&j| chars[j] == ']') else {
                    out.push_str(r"\[");
                    continue;
                };
                let body = &chars[first..end];
                let mut class = String::new();
                let mut k = 0;
                while k < body.len() {
                    if k + 2 < body.len() && body[k + 1] == '-' {
                        if body[k] <= body[k + 2] {
                            class.push_str(&format!("{}-{}", escape(body[k]), escape(body[k + 2])));
                        }
                        k += 3;
                    } else {
                        class.push_str(&escape(body[k]));
                        k += 1;
                    }
                }
                match (class.is_empty(), negated) {
                    (true, false) => out.push_str(r"[^\s\S]"),
                    (true, true) => out.push('.'),
                    (false, _) => {
                        out.push_str(&format!("[{}{class}]", if negated { "^" } else { "" }));
                    }
                }
                i = end + 1;
            }
            c => out.push_str(&escape(c)),
        }
    }
    out.push_str(r"\z");
    Regex::new(&out).map(Some)
}

#[derive(Debug, Clone)]
pub struct Feed {
    pub id: String,
    pub name: String,
    pub repo: String,
    pub key: String,
    pub tier: String,
    pub window_days: u64,
    pub slot_hours: u64,
    pub filter: String,
    pub normalize: Vec<Normalizer>,
    pub content: Option<Content>,
    pub witness: Option<Witness>,
    pub expected: Vec<Expected>,
    pub overrides: Vec<Override>,
}

impl Feed {
    /// The subject tracked findings carry, beside the source ids of the source checks.
    pub fn source_id(&self) -> String {
        format!("senders:{}", self.id)
    }

    fn override_for(&self, sender: &str, today: NaiveDate) -> Option<&Override> {
        self.overrides
            .iter()
            .find(|o| o.active(today) && o.matches(sender))
    }

    fn tier_of(&self, sender: &str, today: NaiveDate) -> &str {
        let expected = self
            .expected
            .iter()
            .find(|e| e.name == sender && e.tier.is_some());
        let forced = self
            .overrides
            .iter()
            .find(|o| o.tier.is_some() && o.active(today) && o.matches(sender));
        forced
            .and_then(|o| o.tier.as_deref())
            .or_else(|| expected.and_then(|e| e.tier.as_deref()))
            .unwrap_or(&self.tier)
    }
}

#[derive(Debug, Clone)]
pub struct SendersConfig {
    pub defaults: Defaults,
    /// In the file's order.
    pub feeds: Vec<Feed>,
}

impl SendersConfig {
    pub fn load(path: &Path) -> Result<SendersConfig, String> {
        let shown = path.display().to_string();
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
        parse_config(&text, &shown)
    }
}

type Table = Map<String, Value>;

/// `map[key]`, with a null value as `None`.
fn get<'a>(map: &'a Table, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|v| !v.is_null())
}

/// A mapping holding only `keys`.
fn table<'a>(value: &'a Value, keys: &[&str], at: &str) -> Result<&'a Table, String> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{at}: must be a mapping"))?;
    let mut unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !keys.contains(k))
        .collect();
    if unknown.is_empty() {
        return Ok(map);
    }
    unknown.sort_unstable();
    Err(format!("{at}: unknown key(s) {}", unknown.join(", ")))
}

fn list<'a>(map: &'a Table, key: &str, at: &str) -> Result<&'a [Value], String> {
    match get(map, key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(format!("{at}.{key}: must be a list")),
    }
}

fn integer(value: &Value, at: &str) -> Result<u64, String> {
    // the upper bound keeps the date arithmetic in range
    value
        .as_u64()
        .filter(|v| (1..=100_000).contains(v))
        .ok_or_else(|| format!("{at}: must be an integer >= 1"))
}

/// `map[key]` as an integer, `default` when the key is absent.
fn integer_or(map: &Table, key: &str, default: u64, at: &str) -> Result<u64, String> {
    map.get(key)
        .map_or(Ok(default), |v| integer(v, &format!("{at}.{key}")))
}

fn text(map: &Table, key: &str, at: &str) -> Result<String, String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("{at}.{key}: must be a non-empty string"))
}

/// An optional string, trimmed.
fn optional_text(map: &Table, key: &str) -> String {
    get(map, key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn tier(value: &Value, at: &str) -> Result<String, String> {
    value
        .as_str()
        .filter(|t| rules::SENDER_TIERS.contains(t))
        .map(str::to_owned)
        .ok_or_else(|| format!("{at}: must be one of {}", rules::SENDER_TIERS.join(", ")))
}

fn normalizers(value: Option<&Value>, at: &str) -> Result<Vec<Normalizer>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let error = || format!("{at}: must be a list of lower, short, strip_port");
    value
        .as_array()
        .ok_or_else(error)?
        .iter()
        .map(|v| {
            [Normalizer::Lower, Normalizer::Short, Normalizer::StripPort]
                .into_iter()
                .find(|n| v.as_str() == Some(n.as_str()))
                .ok_or_else(error)
        })
        .collect()
}

fn parse_config(yaml: &str, path: &str) -> Result<SendersConfig, String> {
    let mut budget = ace_hunt::yaml::Budget::new(ace_hunt::yaml::Limits::default());
    let data = ace_hunt::yaml::load(yaml, path, &mut budget)
        .map_err(|e| format!("{path} is not valid YAML: {}", e.message))?
        .to_json();
    if data.get("schema_version").and_then(Value::as_f64) != Some(SCHEMA_VERSION as f64) {
        return Err(format!("{path}: schema_version must be {SCHEMA_VERSION}"));
    }
    let defaults = parse_defaults(data.get("defaults"), path)?;
    let feeds = match data.get("feeds") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Object(feeds)) => feeds
            .iter()
            .map(|(id, raw)| parse_feed(id, raw, &defaults, path))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(format!("{path}: feeds: must be a mapping")),
    };
    Ok(SendersConfig { defaults, feeds })
}

fn parse_defaults(raw: Option<&Value>, path: &str) -> Result<Defaults, String> {
    let mut d = Defaults::default();
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(d);
    };
    let map = raw
        .as_object()
        .ok_or_else(|| format!("{path}: defaults: must be a mapping"))?;
    for (name, value) in map {
        let at = format!("{path}: defaults.{name}");
        let whole = || integer(value, &at).map(|v| v as f64);
        let number = || {
            value
                .as_f64()
                .filter(|v| *v > 0.0)
                .ok_or_else(|| format!("{at}: must be a number > 0"))
        };
        match name.as_str() {
            "window_days" => d.window_days = integer(value, &at)?,
            "slot_hours" => d.slot_hours = integer(value, &at)?,
            "established_hours" => d.established_hours = whole()?,
            "min_silence_minutes" => d.min_silence_minutes = whole()?,
            "silence_expected_events" => d.silence_expected_events = whole()?,
            "silence_gap_factor" => d.silence_gap_factor = number()?,
            "continuous_coverage" => d.continuous_coverage = number()?,
            "feed_outage_share" => d.feed_outage_share = number()?,
            "feed_outage_min_senders" => d.feed_outage_min_senders = whole()?,
            "rate_drop_ratio" => d.rate_drop_ratio = number()?,
            "rate_drop_min_expected" => d.rate_drop_min_expected = whole()?,
            "content_min_daily" => d.content_min_daily = whole()?,
            "clock_offset_minutes" => d.clock_offset_minutes = whole()?,
            "forget_after_days" => d.forget_after_days = whole()?,
            _ => return Err(format!("{path}: defaults: unknown key(s) {name}")),
        }
    }
    Ok(d)
}

const FEED_KEYS: [&str; 12] = [
    "name",
    "repo",
    "filter",
    "key",
    "normalize",
    "tier",
    "window_days",
    "slot_hours",
    "content",
    "witness",
    "expected",
    "overrides",
];
const WITNESS_KEYS: [&str; 9] = [
    "name",
    "repo",
    "members",
    "members_key",
    "members_days",
    "alive",
    "alive_key",
    "alive_minutes",
    "normalize",
];

fn parse_feed(id: &str, raw: &Value, defaults: &Defaults, path: &str) -> Result<Feed, String> {
    let at = format!("{path}: feeds.{id}");
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    if id.is_empty() || !id.bytes().all(allowed) {
        return Err(format!(
            "{at}: a feed id is lowercase letters, digits and underscores"
        ));
    }
    let raw = table(raw, &FEED_KEYS, &at)?;
    Ok(Feed {
        id: id.to_owned(),
        name: text(raw, "name", &at)?,
        repo: text(raw, "repo", &at)?,
        key: text(raw, "key", &at)?,
        tier: raw
            .get("tier")
            .map_or(Ok("normal".to_owned()), |v| tier(v, &format!("{at}.tier")))?,
        window_days: integer_or(raw, "window_days", defaults.window_days, &at)?,
        slot_hours: integer_or(raw, "slot_hours", defaults.slot_hours, &at)?,
        filter: optional_text(raw, "filter"),
        normalize: normalizers(get(raw, "normalize"), &format!("{at}.normalize"))?,
        content: get(raw, "content")
            .map(|c| parse_content(c, &format!("{at}.content")))
            .transpose()?,
        witness: get(raw, "witness")
            .map(|w| parse_witness(w, &format!("{at}.witness")))
            .transpose()?,
        expected: list(raw, "expected", &at)?
            .iter()
            .enumerate()
            .map(|(i, e)| parse_expected(e, &format!("{at}.expected[{i}]")))
            .collect::<Result<_, _>>()?,
        overrides: list(raw, "overrides", &at)?
            .iter()
            .enumerate()
            .map(|(i, o)| parse_override(o, &format!("{at}.overrides[{i}]")))
            .collect::<Result<_, _>>()?,
    })
}

fn parse_content(raw: &Value, at: &str) -> Result<Content, String> {
    let raw = table(raw, &["field", "values"], at)?;
    let error = || format!("{at}.values: must be a non-empty list");
    let values = raw
        .get("values")
        .and_then(Value::as_array)
        .filter(|v| !v.is_empty())
        .ok_or_else(error)?
        .iter()
        .map(|v| match v {
            Value::String(s) => Ok(s.clone()),
            Value::Number(n) if !n.is_f64() => Ok(n.to_string()),
            _ => Err(error()),
        })
        .collect::<Result<_, _>>()?;
    Ok(Content {
        field: text(raw, "field", at)?,
        values,
    })
}

fn parse_witness(raw: &Value, at: &str) -> Result<Witness, String> {
    let raw = table(raw, &WITNESS_KEYS, at)?;
    Ok(Witness {
        name: text(raw, "name", at)?,
        repo: text(raw, "repo", at)?,
        members: text(raw, "members", at)?,
        members_key: text(raw, "members_key", at)?,
        alive: text(raw, "alive", at)?,
        alive_key: text(raw, "alive_key", at)?,
        members_days: integer_or(raw, "members_days", 30, at)?,
        alive_minutes: integer_or(raw, "alive_minutes", 180, at)?,
        normalize: normalizers(get(raw, "normalize"), &format!("{at}.normalize"))?,
    })
}

fn parse_expected(raw: &Value, at: &str) -> Result<Expected, String> {
    let raw = table(raw, &["name", "tier", "reason"], at)?;
    Ok(Expected {
        name: text(raw, "name", at)?,
        tier: get(raw, "tier")
            .map(|v| tier(v, &format!("{at}.tier")))
            .transpose()?,
        reason: optional_text(raw, "reason"),
    })
}

fn parse_override(raw: &Value, at: &str) -> Result<Override, String> {
    let raw = table(raw, &["match", "tier", "state", "until", "reason"], at)?;
    if get(raw, "tier").is_none() && get(raw, "state").is_none() {
        return Err(format!("{at}: sets neither tier nor state"));
    }
    let state = get(raw, "state")
        .map(|v| {
            [MAINTENANCE, DECOMMISSIONED]
                .into_iter()
                .find(|s| v.as_str() == Some(s))
                .ok_or_else(|| {
                    format!("{at}.state: must be one of {MAINTENANCE}, {DECOMMISSIONED}")
                })
        })
        .transpose()?;
    let until = get(raw, "until")
        .map(|v| {
            v.as_str()
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
                .ok_or_else(|| format!("{at}.until: must be a YYYY-MM-DD date"))
        })
        .transpose()?;
    let pattern = text(raw, "match", at)?;
    Ok(Override {
        glob: glob(&pattern).map_err(|e| format!("{at}.match: {e}"))?,
        pattern,
        reason: text(raw, "reason", at)?,
        tier: get(raw, "tier")
            .map(|v| tier(v, &format!("{at}.tier")))
            .transpose()?,
        state,
        until,
    })
}

// --- the report ----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SenderReport {
    pub sender: String,
    pub tier: String,
    pub status: String,
    pub severity: Option<Severity>,
    pub findings: Vec<Finding>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedReport {
    pub feed_id: String,
    pub source_id: String,
    pub name: String,
    pub tier: String,
    pub status: String,
    /// The feed's own findings; each sender carries its own.
    pub findings: Vec<Finding>,
    pub senders: Vec<SenderReport>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Census {
    pub checked_at: DateTime<Utc>,
    /// Sender status to the number of senders in it.
    pub summary: BTreeMap<String, u64>,
    pub feeds: Vec<FeedReport>,
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn iso(when: DateTime<Utc>) -> String {
    when.to_rfc3339_opts(SecondsFormat::Secs, false)
}

fn parse_iso(value: Option<&Value>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value?.as_str()?)
        .ok()
        .map(|t| t.to_utc())
}

fn ms_time(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).unwrap_or_default()
}

fn minutes_between(from: DateTime<Utc>, to: DateTime<Utc>) -> f64 {
    (to - from).num_milliseconds() as f64 / 60_000.0
}

/// A number with `digits` decimals and its thousands separated.
fn grouped(value: f64, digits: usize) -> String {
    let text = format!("{value:.digits$}");
    let (whole, fraction) = text.split_at(text.find('.').unwrap_or(text.len()));
    let mut out = String::new();
    for (i, c) in whole.chars().enumerate() {
        if i > 0 && (whole.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out + fraction
}

fn duration_text(minutes: f64) -> String {
    if minutes < 120.0 {
        format!("{minutes:.0}m")
    } else if minutes < 2.0 * 1440.0 {
        format!("{:.0}h", minutes / 60.0)
    } else {
        format!("{:.1}d", minutes / 1440.0).replace(".0d", "d")
    }
}

fn rate_text(per_hour: f64) -> String {
    if per_hour >= 1.0 {
        format!("{}/hour", grouped(per_hour, 0))
    } else if per_hour * 24.0 >= 1.0 {
        format!("{}/day", grouped(per_hour * 24.0, 0))
    } else {
        format!("{}/week", grouped(per_hour * 24.0 * 7.0, 1))
    }
}

// --- judgement -----------------------------------------------------------------

/// One sender's census: events per slot (and per content value per slot), newest delivery, lag.
#[derive(Debug, Clone, Default)]
struct Series {
    counts: BTreeMap<i64, u64>,
    content: BTreeMap<String, BTreeMap<i64, u64>>,
    last_ms: i64,
    /// Sum of (mean lag * events) per slot, for an events-weighted mean over any span.
    lag_weighted: BTreeMap<i64, f64>,
}

fn series_of(buckets: &[Bucket], with_content: bool) -> BTreeMap<String, Series> {
    let mut found: BTreeMap<String, Series> = BTreeMap::new();
    for bucket in buckets {
        let sender = bucket.sender.trim();
        if sender.is_empty() || bucket.slot_ms < 0 {
            continue;
        }
        let series = found.entry(sender.to_owned()).or_default();
        *series.counts.entry(bucket.slot_ms).or_default() += bucket.count;
        if with_content {
            let value = bucket.content.as_deref().unwrap_or(OTHER_CONTENT);
            let per = series.content.entry(value.to_owned()).or_default();
            *per.entry(bucket.slot_ms).or_default() += bucket.count;
        }
        series.last_ms = series.last_ms.max(bucket.last_ms);
        if let Some(lag) = bucket.lag_minutes {
            *series.lag_weighted.entry(bucket.slot_ms).or_default() += lag * bucket.count as f64;
        }
    }
    found
}

/// What the witness said: the hosts it lists (normalized, with when last seen) and those up now.
#[derive(Debug, Clone, Default)]
struct WitnessView {
    name: String,
    members: BTreeMap<String, DateTime<Utc>>,
    alive: BTreeMap<String, DateTime<Utc>>,
    errors: Vec<String>,
}

impl WitnessView {
    fn knows(&self, sender: &str) -> bool {
        self.members.contains_key(sender)
    }

    fn up(&self, sender: &str) -> Option<bool> {
        (self.errors.is_empty() && self.knows(sender)).then(|| self.alive.contains_key(sender))
    }

    fn report(&self) -> Value {
        json!({
            "name": self.name,
            "members": self.members.len(),
            "alive": self.alive.len(),
            "errors": self.errors,
        })
    }
}

/// How a sender delivers, learned from its slots (or remembered in the state).
#[derive(Debug, Clone, Default)]
struct Rhythm {
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    events: u64,
    per_hour: f64,
    coverage: f64,
    usual_gap_hours: Option<f64>,
    established: bool,
}

impl Rhythm {
    fn learn(series: &Series, slot_ms: i64, remembered: Option<&Value>, d: &Defaults) -> Rhythm {
        let active: Vec<i64> = series
            .counts
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(slot, _)| *slot)
            .collect();
        let first_slot = active.first().copied().unwrap_or(0);
        let mut first_seen = ms_time(first_slot);
        if let Some(earlier) = parse_iso(remembered.and_then(|r| r.get("first_seen"))) {
            first_seen = first_seen.min(earlier);
        }
        let last_seen = (series.last_ms != 0).then(|| ms_time(series.last_ms));
        let events: u64 = series.counts.values().sum();
        let newest = if series.last_ms != 0 {
            series.last_ms
        } else {
            first_slot
        };
        let span_hours = slot_ms.max(newest - first_slot) as f64 / HOUR_MS as f64;
        let coverage = match (active.first(), active.last()) {
            (Some(first), Some(last)) => {
                active.len() as f64 / ((last - first) / slot_ms + 1) as f64
            }
            _ => 0.0,
        };
        let mut gaps: Vec<f64> = active
            .windows(2)
            .map(|w| (w[1] - w[0]) as f64 / HOUR_MS as f64)
            .collect();
        gaps.sort_by(f64::total_cmp);
        let usual_gap_hours = (gaps.len() >= 8)
            .then(|| gaps[(gaps.len() - 1).min((0.95 * gaps.len() as f64) as usize)]);
        let lived = minutes_between(first_seen, last_seen.unwrap_or(first_seen)) / 60.0;
        let established = lived >= d.established_hours
            || remembered
                .and_then(|r| r.get("established"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
        Rhythm {
            first_seen: Some(first_seen),
            last_seen,
            events,
            per_hour: events as f64 / span_hours,
            coverage,
            usual_gap_hours,
            established,
        }
    }

    fn from_state(entry: &Value) -> Rhythm {
        let number = |key: &str| entry.get(key).and_then(Value::as_f64);
        Rhythm {
            first_seen: parse_iso(entry.get("first_seen")),
            last_seen: parse_iso(entry.get("last_seen")),
            events: 0,
            per_hour: number("per_hour").unwrap_or(0.0),
            coverage: number("coverage").unwrap_or(0.0),
            usual_gap_hours: number("usual_gap_hours"),
            established: entry
                .get("established")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    fn to_state(&self) -> Value {
        json!({
            "first_seen": self.first_seen.map(iso),
            "last_seen": self.last_seen.map(iso),
            "per_hour": round_to(self.per_hour, 4),
            "coverage": round_to(self.coverage, 3),
            "usual_gap_hours": self.usual_gap_hours.map(|g| round_to(g, 2)),
            "established": self.established,
        })
    }

    /// How long the sender may be silent before that is news: its rate's time to deliver
    /// `silence_expected_events`, a sender with gaps its usual gap, never under
    /// `min_silence_minutes`.
    fn silence_threshold_minutes(&self, d: &Defaults) -> f64 {
        if self.per_hour <= 0.0 {
            return f64::INFINITY;
        }
        let mut limit = d
            .min_silence_minutes
            .max(60.0 * d.silence_expected_events / self.per_hour);
        if self.coverage < d.continuous_coverage
            && let Some(gap) = self.usual_gap_hours
        {
            limit = limit.max(60.0 * d.silence_gap_factor * gap);
        }
        limit
    }
}

#[derive(Debug, Clone, Default)]
struct SenderHealth {
    sender: String,
    tier: String,
    status: &'static str,
    rhythm: Option<Rhythm>,
    silent_minutes: Option<f64>,
    threshold_minutes: Option<f64>,
    lag_minutes: Option<f64>,
    recent_events: Option<u64>,
    expected_recent: Option<f64>,
    series: Vec<u64>,
    content: Map<String, Value>,
    witness: Option<Value>,
    findings: Vec<Finding>,
    note: String,
    listed: Option<bool>,
}

impl SenderHealth {
    fn established(&self) -> bool {
        self.rhythm.as_ref().is_some_and(|r| r.established)
    }

    fn report(mut self) -> SenderReport {
        rules::sort_findings(&mut self.findings);
        let r = self.rhythm.as_ref();
        let whole = |v: f64| v.round_ties_even() as i64;
        let extra = json!({
            "note": self.note,
            "first_seen": r.and_then(|r| r.first_seen).map(iso),
            "last_seen": r.and_then(|r| r.last_seen).map(iso),
            "events": r.map_or(0, |r| r.events),
            "per_hour": r.map(|r| round_to(r.per_hour, 3)),
            "coverage": r.map(|r| round_to(r.coverage, 3)),
            "usual_gap_hours": r.and_then(|r| r.usual_gap_hours).map(|g| round_to(g, 1)),
            "established": self.established(),
            "silent_minutes": self.silent_minutes.map(whole),
            "threshold_minutes": self.threshold_minutes.filter(|t| t.is_finite()).map(whole),
            "lag_minutes": self.lag_minutes.map(whole),
            "recent_events": self.recent_events,
            "expected_recent": self.expected_recent.map(whole),
            "series": self.series,
            "content": self.content,
            "witness": self.witness,
            "listed": self.listed,
        });
        SenderReport {
            sender: self.sender,
            tier: self.tier,
            status: self.status.to_owned(),
            severity: rules::highest(&self.findings),
            findings: self.findings,
            extra: object(extra),
        }
    }
}

struct Scorer<'a> {
    rules: &'a HealthRules,
    source_id: String,
}

impl Scorer<'_> {
    #[allow(clippy::too_many_arguments)]
    fn finding(
        &self,
        rule: &str,
        sender: Option<&str>,
        message: String,
        exposure: f64,
        confidence: f64,
        magnitude: Option<f64>,
        cap: Option<Severity>,
    ) -> Finding {
        let subject = match sender {
            Some(sender) => format!("{}:{sender}", self.source_id),
            None => self.source_id.clone(),
        };
        let scored = self.rules.score_finding(
            rule,
            &subject,
            exposure,
            confidence,
            magnitude,
            Some(&self.source_id),
            cap,
        );
        Finding {
            id: scored.id,
            rule: rule.to_owned(),
            severity: scored.severity,
            score: scored.score,
            score_breakdown: Some(scored.breakdown),
            message,
            fields: sender.into_iter().map(str::to_owned).collect(),
        }
    }
}

struct Judged {
    status: &'static str,
    slots: Vec<i64>,
    senders: Vec<SenderHealth>,
    findings: Vec<Finding>,
    reporting_series: Vec<usize>,
}

struct Judgement<'a> {
    feed: &'a Feed,
    slot_hours: u64,
    now: DateTime<Utc>,
    rules: &'a HealthRules,
    d: &'a Defaults,
    witness: Option<&'a WitnessView>,
    truncated: bool,
}

/// Every sender of one feed judged against its own rhythm, and the state to remember.
fn judge_feed(
    j: &Judgement<'_>,
    census: &BTreeMap<String, Series>,
    state: &Map<String, Value>,
) -> (Judged, Map<String, Value>) {
    let &Judgement {
        feed,
        slot_hours,
        now,
        rules,
        d,
        witness,
        truncated,
    } = j;
    let slot_ms = slot_hours as i64 * HOUR_MS;
    let window_start = now - TimeDelta::days(feed.window_days as i64);
    let first_slot = window_start.timestamp_millis().div_euclid(slot_ms) * slot_ms;
    let now_ms = now.timestamp_millis();
    let slots: Vec<i64> = (0..)
        .map(|i| first_slot + i * slot_ms)
        .take_while(|slot| *slot <= now_ms)
        .collect();
    let today = now.date_naive();
    let scorer = Scorer {
        rules,
        source_id: feed.source_id(),
    };
    let s = &rules.scoring;
    let silence_cap = truncated.then_some(Severity::Info);
    let expected: BTreeMap<String, &Expected> = feed
        .expected
        .iter()
        .map(|e| (normalize_value(&e.name, &feed.normalize), e))
        .collect();
    let usable_witness = witness.filter(|w| w.errors.is_empty());
    let recent_start_ms = now_ms - DAY_MS;
    let mut senders: Vec<SenderHealth> = Vec::new();
    let mut new_state = Map::new();

    let mut names: BTreeSet<&str> = census
        .keys()
        .chain(state.keys())
        .chain(expected.keys())
        .map(String::as_str)
        .collect();
    if let Some(w) = usable_witness {
        names.extend(w.members.keys().map(String::as_str));
    }
    for name in names {
        let forced = feed
            .override_for(name, today)
            .and_then(|o| Some((o.state?, o)));
        let tier = feed.tier_of(name, today);
        let exposure = s.sender_exposure(tier);
        let series = census.get(name);
        let remembered = state.get(name).filter(|v| v.is_object());
        let knows = witness.is_some_and(|w| w.knows(name));
        let up = witness.and_then(|w| w.up(name));
        let listed = (!expected.is_empty() || usable_witness.is_some())
            .then(|| expected.contains_key(name) || knows);
        let mut entry = SenderHealth {
            sender: name.to_owned(),
            tier: tier.to_owned(),
            status: REPORTING,
            witness: witness.map(|w| {
                let seen = w.alive.get(name).or_else(|| w.members.get(name));
                json!({
                    "name": w.name,
                    "member": knows,
                    "alive": up,
                    "last_seen": seen.copied().map(iso),
                })
            }),
            listed,
            ..SenderHealth::default()
        };

        let rhythm = match (series, remembered) {
            (Some(series), _) => Rhythm::learn(series, slot_ms, remembered, d),
            (None, Some(remembered)) => Rhythm::from_state(remembered),
            // listed by the inventory or witness, never delivered
            (None, None) => {
                let listing = witness.map(|w| w.name.as_str()).unwrap_or_default();
                if let Some((state, o)) = forced {
                    entry.status = state;
                    entry.note = o.reason.clone();
                } else if knows && !expected.contains_key(name) && up == Some(false) {
                    entry.status = OFFLINE;
                    entry.note = format!("{listing} lists it but has not heard from it lately");
                } else {
                    let why = match expected.get(name) {
                        Some(e) => e.reason.clone(),
                        None if witness.is_some() => format!("{listing} lists it"),
                        None => String::new(),
                    };
                    let up = up == Some(true);
                    let mut message = format!(
                        "{name} delivered nothing to {} in {}d",
                        feed.name, feed.window_days
                    );
                    if !why.is_empty() {
                        message.push_str(&format!(" ({why})"));
                    }
                    if up {
                        message.push_str("; its host is up");
                    }
                    let confidence = if up { s.witness_alive_confidence } else { 1.0 };
                    entry.status = NEVER_SEEN;
                    entry.findings.push(scorer.finding(
                        rules::SENDER_NEVER_SEEN,
                        Some(name),
                        message,
                        exposure,
                        confidence,
                        None,
                        silence_cap,
                    ));
                    entry.note = why;
                }
                senders.push(entry);
                continue;
            }
        };

        entry.series = slots
            .iter()
            .map(|slot| {
                series
                    .and_then(|s| s.counts.get(slot))
                    .copied()
                    .unwrap_or(0)
            })
            .collect();
        entry.silent_minutes = rhythm.last_seen.map(|last| minutes_between(last, now));
        let threshold = rhythm.silence_threshold_minutes(d);
        entry.threshold_minutes = Some(threshold);

        if let Some(series) = series {
            let recent = |slot: &i64| slot + slot_ms > recent_start_ms;
            let events: u64 = series
                .counts
                .iter()
                .filter(|(slot, _)| recent(slot))
                .map(|(_, n)| n)
                .sum();
            let weighted: f64 = series
                .lag_weighted
                .iter()
                .filter(|(slot, _)| recent(slot))
                .map(|(_, lag)| lag)
                .sum();
            entry.recent_events = Some(events);
            if events > 0 {
                entry.lag_minutes = Some(weighted / events as f64);
            }
        }

        // forget a sender long gone, unless something still lists it
        let gone_days = entry.silent_minutes.unwrap_or(0.0) / 1440.0;
        if gone_days > d.forget_after_days && !expected.contains_key(name) && !knows {
            continue;
        }
        new_state.insert(name.to_owned(), rhythm.to_state());
        entry.rhythm = Some(rhythm.clone());

        if let Some((state, o)) = forced {
            entry.status = state;
            entry.note = o.reason.clone();
            if let Some(until) = o.until {
                entry.note.push_str(&format!(" (until {until})"));
            }
            senders.push(entry);
            continue;
        }

        if listed == Some(false) {
            let list = match witness {
                Some(w) if expected.is_empty() => format!("{} list", w.name),
                _ => "inventory".to_owned(),
            };
            entry.findings.push(scorer.finding(
                rules::SENDER_UNLISTED,
                Some(name),
                format!("{name} delivers to {} but is not in its {list}", feed.name),
                exposure,
                1.0,
                None,
                None,
            ));
        }

        let silent = entry
            .silent_minutes
            .filter(|m| rhythm.established && *m > threshold);
        if let Some(silent) = silent {
            let (confidence, host) = match up {
                Some(true) => (s.witness_alive_confidence, "; its host is up"),
                Some(false) => (s.witness_offline_confidence, "; its host is down too"),
                None => (s.unwitnessed_confidence, ""),
            };
            entry.status = SILENT;
            if let Some(w) = witness.filter(|_| up == Some(false)) {
                entry.status = OFFLINE;
                entry.note = format!(
                    "{} has not heard from the host either: down or decommissioned",
                    w.name
                );
            }
            entry.findings.push(scorer.finding(
                rules::SENDER_SILENT,
                Some(name),
                format!(
                    "{name} last delivered {} ago (normally {}, news after {}){host}",
                    duration_text(silent),
                    rate_text(rhythm.per_hour),
                    duration_text(threshold)
                ),
                exposure,
                confidence,
                None,
                silence_cap,
            ));
            senders.push(entry);
            continue;
        }

        if !rhythm.established {
            entry.status = NEW;
            if let Some(first) = rhythm.first_seen
                && now - first <= TimeDelta::days(1)
                && first > window_start + TimeDelta::hours(slot_hours as i64)
            {
                entry.findings.push(scorer.finding(
                    rules::SENDER_NEW,
                    Some(name),
                    format!(
                        "{name} started delivering to {} {} ago",
                        feed.name,
                        duration_text(minutes_between(first, now))
                    ),
                    exposure,
                    1.0,
                    None,
                    None,
                ));
            }
        } else if entry
            .silent_minutes
            .is_some_and(|m| m > d.min_silence_minutes)
        {
            entry.status = QUIET;
        }

        let mut degraded = false;
        if let Some(series) = series.filter(|_| rhythm.established) {
            // rate: the last day against the days before it
            let older_events: u64 = series
                .counts
                .iter()
                .filter(|(slot, _)| *slot + slot_ms <= recent_start_ms)
                .map(|(_, n)| n)
                .sum();
            let first_ms = rhythm
                .first_seen
                .map_or(first_slot, |t| t.timestamp_millis());
            let older_hours =
                ((recent_start_ms - first_ms.max(first_slot)) as f64 / HOUR_MS as f64).max(0.0);
            if older_hours >= d.established_hours - 24.0 {
                let base_rate = if older_hours > 0.0 {
                    older_events as f64 / older_hours
                } else {
                    0.0
                };
                let expected_recent = base_rate * 24.0;
                entry.expected_recent = Some(expected_recent);
                if let Some(recent) = entry
                    .recent_events
                    .filter(|_| expected_recent >= d.rate_drop_min_expected)
                {
                    let ratio = recent as f64 / expected_recent;
                    if ratio < d.rate_drop_ratio {
                        degraded = true;
                        entry.findings.push(scorer.finding(
                            rules::SENDER_RATE_DROP,
                            Some(name),
                            format!(
                                "{name} delivered {} events in the last day against ~{} normally ({:.0}%)",
                                grouped(recent as f64, 0),
                                grouped(expected_recent, 0),
                                ratio * 100.0
                            ),
                            exposure,
                            1.0,
                            Some(1.0 - ratio / d.rate_drop_ratio),
                            None,
                        ));
                    }
                }
            }
            // content: each value a hunt needs, per day
            if let Some(content) = &feed.content
                && entry.recent_events.is_some_and(|n| n > 0)
            {
                let baseline_days = (older_hours / 24.0) as i64;
                let mut missing = Vec::new();
                for value in &content.values {
                    // 0: the last day; 1, 2, ...: the whole days before it
                    let mut days: BTreeMap<i64, u64> = BTreeMap::new();
                    for (slot, n) in series.content.get(value).into_iter().flatten() {
                        let age = if slot + slot_ms > recent_start_ms {
                            0
                        } else {
                            (recent_start_ms - slot - slot_ms) / DAY_MS + 1
                        };
                        *days.entry(age).or_default() += n;
                    }
                    let present: Vec<u64> = (1..=baseline_days)
                        .filter_map(|i| days.get(&i).copied().filter(|n| *n > 0))
                        .collect();
                    let recent = days.get(&0).copied().unwrap_or(0);
                    let daily = present.iter().sum::<u64>() as f64 / present.len().max(1) as f64;
                    let mut seen = json!({
                        "recent": recent,
                        "baseline_days": baseline_days,
                        "present_days": present.len(),
                        "daily": daily.round_ties_even() as u64,
                    });
                    if baseline_days >= 3
                        && present.len() as i64 >= baseline_days - 1
                        && daily >= d.content_min_daily
                        && recent == 0
                    {
                        seen["missing"] = Value::Bool(true);
                        missing.push(value.clone());
                    }
                    entry.content.insert(value.clone(), seen);
                }
                if !missing.is_empty() {
                    degraded = true;
                    let mut finding = scorer.finding(
                        rules::SENDER_CONTENT_MISSING,
                        Some(name),
                        format!(
                            "{name} still delivers but sent no {} {} in the last day, which it sent every day before",
                            content.field,
                            missing.join(", ")
                        ),
                        exposure,
                        1.0,
                        None,
                        None,
                    );
                    finding.fields.append(&mut missing);
                    entry.findings.push(finding);
                }
            }
            if let Some(lag) = entry
                .lag_minutes
                .filter(|l| l.abs() >= d.clock_offset_minutes)
            {
                let side = if lag > 0.0 { "after" } else { "before" };
                entry.findings.push(scorer.finding(
                    rules::SENDER_CLOCK_OFFSET,
                    Some(name),
                    format!(
                        "{name}'s events arrive ~{} {side} their timestamps (timezone or clock)",
                        duration_text(lag.abs())
                    ),
                    exposure,
                    1.0,
                    None,
                    None,
                ));
            }
        }
        if degraded && entry.status == REPORTING {
            entry.status = DEGRADED;
        }
        senders.push(entry);
    }

    // how many senders delivered in each slot: a step down is the moment senders fell off
    let reporting_series = (0..slots.len())
        .map(|i| {
            senders
                .iter()
                .filter(|e| e.series.get(i).is_some_and(|n| *n > 0))
                .count()
        })
        .collect();

    let mut status = FEED_OK;
    let mut findings = Vec::new();
    let established = senders
        .iter()
        .filter(|e| e.established())
        .filter(|e| e.status != MAINTENANCE && e.status != DECOMMISSIONED)
        .count();
    let silent: Vec<&SenderHealth> = senders
        .iter()
        .filter(|e| e.established() && (e.status == SILENT || e.status == OFFLINE))
        .collect();
    if established as f64 >= d.feed_outage_min_senders
        && silent.len() as f64 >= d.feed_outage_share * established as f64
    {
        status = FEED_OUTAGE;
        let tier_exposure = silent
            .iter()
            .map(|e| s.sender_exposure(&e.tier))
            .fold(0.0, f64::max);
        let exposure = if feed.tier == "low" {
            tier_exposure
        } else {
            tier_exposure.max(s.sender_feed_floor)
        };
        let newest = silent
            .iter()
            .filter_map(|e| e.rhythm.as_ref()?.last_seen)
            .max()
            .map_or_else(String::new, |t| {
                let ago = duration_text(minutes_between(t, now));
                format!("; the newest delivery was {ago} ago")
            });
        findings.push(scorer.finding(
            rules::SENDER_FEED_SILENT,
            None,
            format!(
                "{} of {established} {} senders are silent{newest}: the relay, collector or connector, not the devices",
                silent.len(),
                feed.name
            ),
            exposure,
            1.0,
            None,
            None,
        ));
        // one outage, reported once: each sender's silence stays visible at info
        for e in senders
            .iter_mut()
            .filter(|e| e.established() && (e.status == SILENT || e.status == OFFLINE))
        {
            for f in e
                .findings
                .iter_mut()
                .filter(|f| f.rule == rules::SENDER_SILENT)
            {
                f.severity = Severity::Info;
            }
        }
    } else if senders
        .iter()
        .flat_map(|e| &e.findings)
        .any(|f| f.severity != Severity::Info)
    {
        status = FEED_DEGRADED;
    }
    let judged = Judged {
        status,
        slots,
        senders,
        findings,
        reporting_series,
    };
    (judged, new_state)
}

// --- running -------------------------------------------------------------------

fn clip(error: &str) -> String {
    error.chars().take(300).collect()
}

async fn fetch_witness(
    backend: &dyn SenderBackend,
    witness: &Witness,
    now: DateTime<Utc>,
) -> WitnessView {
    let mut view = WitnessView {
        name: witness.name.clone(),
        ..WitnessView::default()
    };
    if let Err(e) = query_witness(backend, witness, now, &mut view).await {
        // without its witness a feed is judged on its own
        view.errors
            .push(format!("witness query failed: {}", clip(&e)));
    }
    view
}

async fn query_witness(
    backend: &dyn SenderBackend,
    witness: &Witness,
    now: DateTime<Utc>,
    view: &mut WitnessView,
) -> Result<(), String> {
    let since = now - TimeDelta::days(witness.members_days as i64);
    let members = backend.witness_members(witness, since, now).await?;
    if members.truncated {
        view.errors
            .push("witness member list was cut at the row cap".to_owned());
    }
    let mut raw = BTreeMap::new();
    for seen in members.seen.into_iter().filter(|s| !s.name.is_empty()) {
        view.members
            .insert(seen.name.clone(), ms_time(seen.last_ms));
        raw.insert(seen.name, seen.raw);
    }
    if raw.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = raw
        .into_values()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let since = now - TimeDelta::minutes(witness.alive_minutes as i64);
    let alive = backend.witness_alive(witness, &names, since, now).await?;
    for seen in alive.seen.into_iter().filter(|s| !s.name.is_empty()) {
        view.alive.insert(seen.name, ms_time(seen.last_ms));
    }
    Ok(())
}

/// One feed's outcome, before it is written as a report.
struct FeedRun {
    status: &'static str,
    slot_hours: u64,
    query: String,
    truncated: bool,
    errors: Vec<String>,
    witness: Option<WitnessView>,
    judged: Option<Judged>,
    findings: Vec<Finding>,
}

/// One feed: its census (wider slots if the row cap cut it), its witness, the judgement and its
/// state. A census that fails is one query_error finding on the feed, and changes no state.
async fn check_feed(
    backend: &dyn SenderBackend,
    feed: &Feed,
    defaults: &Defaults,
    rules: &HealthRules,
    state: &mut BTreeMap<String, Value>,
    now: DateTime<Utc>,
) -> FeedRun {
    let start = now - TimeDelta::days(feed.window_days as i64);
    let mut slot_hours = feed.slot_hours;
    let mut attempt = 0;
    let sample = loop {
        let sample = backend.census(feed, slot_hours, start, now).await;
        if sample.error.is_some() || !sample.truncated || attempt == MAX_SLOT_RETRIES {
            break sample;
        }
        attempt += 1;
        slot_hours *= SLOT_WIDEN_FACTOR;
    };
    let scorer = Scorer {
        rules,
        source_id: feed.source_id(),
    };
    let mut run = FeedRun {
        status: FEED_ERROR,
        slot_hours,
        query: sample.query,
        truncated: false,
        errors: Vec::new(),
        witness: None,
        judged: None,
        findings: Vec::new(),
    };
    if let Some(error) = sample.error {
        let error = format!("census query failed: {}", clip(&error));
        run.findings.push(scorer.finding(
            rules::QUERY_ERROR,
            None,
            format!("{}: {error}", feed.name),
            rules.scoring.sender_exposure(&feed.tier),
            1.0,
            None,
            Some(Severity::Warning),
        ));
        run.errors.push(error);
        return run;
    }
    if let Some(witness) = &feed.witness {
        run.witness = Some(fetch_witness(backend, witness, now).await);
    }
    let census = series_of(&sample.buckets, feed.content.is_some());
    let remembered = state
        .get(&feed.id)
        .and_then(|s| s.get("senders"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let judgement = Judgement {
        feed,
        slot_hours,
        now,
        rules,
        d: defaults,
        witness: run.witness.as_ref(),
        truncated: sample.truncated,
    };
    let (mut judged, new_state) = judge_feed(&judgement, &census, &remembered);
    run.status = judged.status;
    run.truncated = sample.truncated;
    run.findings = std::mem::take(&mut judged.findings);
    if sample.truncated {
        let cap = grouped(MAX_ROWS as f64, 0);
        run.errors.push(format!(
            "the census reached the {cap}-row cap at {slot_hours}h slots; silences are reported at info until it fits"
        ));
        run.findings.push(scorer.finding(
            rules::SAMPLE_TRUNCATED,
            None,
            format!("{}: census cut at {cap} rows", feed.name),
            rules.scoring.sender_exposure("low"),
            1.0,
            None,
            None,
        ));
    } else {
        let entry = json!({"updated_at": iso(now), "senders": new_state});
        state.insert(feed.id.clone(), entry);
    }
    run.judged = Some(judged);
    run
}

fn feed_report(
    backend: &dyn SenderBackend,
    feed: &Feed,
    mut run: FeedRun,
    checked_at: DateTime<Utc>,
    duration: f64,
) -> FeedReport {
    let (slots, reporting_series, senders) = match run.judged {
        Some(j) => (j.slots, j.reporting_series, j.senders),
        None => Default::default(),
    };
    let mut senders: Vec<SenderReport> = senders.into_iter().map(SenderHealth::report).collect();
    let position = |status: &str| STATUSES.iter().position(|s| *s == status);
    // worst severity first, senders without a finding last
    senders.sort_by_cached_key(|s| {
        (
            s.severity.is_none(),
            s.severity,
            position(&s.status),
            s.sender.clone(),
        )
    });
    let counts: Map<String, Value> = STATUSES
        .iter()
        .map(|status| {
            let n = senders.iter().filter(|s| s.status == *status).count();
            ((*status).to_owned(), n.into())
        })
        .collect();
    rules::sort_findings(&mut run.findings);
    let all_findings = run
        .findings
        .iter()
        .chain(senders.iter().flat_map(|s| &s.findings));
    let severity = rules::highest(all_findings);
    let extra = json!({
        "backend": backend.name(),
        "repo": feed.repo,
        "scope": backend.scope(feed),
        "key": feed.key,
        "normalize": feed.normalize.iter().map(|n| n.as_str()).collect::<Vec<_>>(),
        "window_days": feed.window_days,
        "slot_hours": run.slot_hours,
        "content_field": feed.content.as_ref().map(|c| &c.field),
        "content_values": feed.content.as_ref().map_or(&[][..], |c| &c.values),
        "checked_at": iso(checked_at),
        "severity": severity,
        "counts": counts,
        "slots": slots.into_iter().map(|s| iso(ms_time(s))).collect::<Vec<_>>(),
        "reporting_series": reporting_series,
        "query": run.query,
        "truncated": run.truncated,
        "duration_seconds": round_to(duration, 1),
        "errors": run.errors,
        "witness": run.witness.as_ref().map(WitnessView::report),
    });
    FeedReport {
        feed_id: feed.id.clone(),
        source_id: feed.source_id(),
        name: feed.name.clone(),
        tier: feed.tier.clone(),
        status: run.status.to_owned(),
        findings: run.findings,
        senders,
        extra: object(extra),
    }
}

/// Checks every feed of `config` in turn (their queries share one budget), reading and updating
/// each feed's entry of `state`.
pub async fn census(
    backend: &dyn SenderBackend,
    config: &SendersConfig,
    rules: &HealthRules,
    state: &mut BTreeMap<String, Value>,
    now: DateTime<Utc>,
) -> Census {
    let mut feeds = Vec::new();
    for feed in &config.feeds {
        let started = Instant::now();
        let run = check_feed(backend, feed, &config.defaults, rules, state, now).await;
        let duration = started.elapsed().as_secs_f64();
        feeds.push(feed_report(backend, feed, run, now, duration));
    }
    let summary = STATUSES
        .iter()
        .map(|status| {
            let senders = feeds.iter().flat_map(|f| &f.senders);
            let n = senders.filter(|s| s.status == *status).count();
            ((*status).to_owned(), n as u64)
        })
        .collect();
    Census {
        checked_at: now.trunc_subsecs(0),
        summary,
        feeds,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::*;
    use crate::rules::tests::rules_yaml;

    type Buckets = Vec<Bucket>;

    fn now() -> DateTime<Utc> {
        "2026-12-17T12:00:00Z".parse().expect("a time")
    }

    /// The sender rules' symptoms as `health_rules.yaml` sets them.
    fn rules() -> HealthRules {
        let mut text = rules_yaml("");
        for (id, symptom) in [
            (rules::SENDER_NEVER_SEEN, "0.9"),
            (rules::SENDER_CONTENT_MISSING, "0.55"),
            (rules::SENDER_RATE_DROP, "0.15, symptom_span: 0.3"),
            (rules::SENDER_CLOCK_OFFSET, "0.1"),
            (rules::SENDER_NEW, "0.1"),
            (rules::SENDER_UNLISTED, "0.1"),
        ] {
            text = text.replace(
                &format!("  {id}: {{symptom: 1.0,"),
                &format!("  {id}: {{symptom: {symptom},"),
            );
        }
        HealthRules::from_yaml_str(&text).expect("valid rules")
    }

    fn config(feeds: &str) -> Result<SendersConfig, String> {
        parse_config(
            &format!("schema_version: 1\nfeeds:\n{feeds}"),
            "senders.yaml",
        )
    }

    fn feed(extra: &str) -> Feed {
        let text = format!("  fw: {{name: Firewalls, repo: fw_repo, key: host{extra}}}");
        config(&text).expect("a valid feed").feeds.remove(0)
    }

    fn high() -> Feed {
        feed(", tier: high")
    }

    /// `per_slot` events (or each content value's) in every slot from `back` hours ago until
    /// `until` hours ago.
    fn sending(
        name: &str,
        per_slot: u64,
        (back, until): (f64, f64),
        content: &[(&str, u64)],
        lag: f64,
    ) -> Buckets {
        let slot_ms = 6 * HOUR_MS;
        let ago = |hours: f64| now().timestamp_millis() - (hours * HOUR_MS as f64) as i64;
        let (end, mut slot) = (ago(until), ago(back) / slot_ms * slot_ms);
        let values: Vec<(Option<&str>, u64)> = if content.is_empty() {
            vec![(None, per_slot)]
        } else {
            content.iter().map(|(v, n)| (Some(*v), *n)).collect()
        };
        let mut out = Vec::new();
        while slot <= end {
            for (value, count) in &values {
                out.push(Bucket {
                    sender: name.to_owned(),
                    content: value.map(str::to_owned),
                    slot_ms: slot,
                    count: *count,
                    last_ms: (slot + slot_ms - 1).min(end),
                    lag_minutes: Some(lag),
                });
            }
            slot += slot_ms;
        }
        out
    }

    fn steady(name: &str, per_slot: u64) -> Buckets {
        sending(name, per_slot, (300.0, 0.0), &[], 0.0)
    }

    fn stopped(name: &str, per_slot: u64, hours: f64) -> Buckets {
        sending(name, per_slot, (300.0, hours), &[], 0.0)
    }

    fn judge_with(
        f: &Feed,
        census: &[Buckets],
        state: Value,
        witness: Option<&WitnessView>,
        truncated: bool,
    ) -> Judged {
        let rules = rules();
        let judgement = Judgement {
            feed: f,
            slot_hours: f.slot_hours,
            now: now(),
            rules: &rules,
            d: &Defaults::default(),
            witness,
            truncated,
        };
        let census = series_of(&census.concat(), f.content.is_some());
        judge_feed(&judgement, &census, &object(state)).0
    }

    fn judge(f: &Feed, census: &[Buckets]) -> Judged {
        judge_with(f, census, json!({}), None, false)
    }

    fn only<'a>(judged: &'a Judged, name: &str) -> &'a SenderHealth {
        judged
            .senders
            .iter()
            .find(|s| s.sender == name)
            .expect("the sender")
    }

    fn rules_of(entry: &SenderHealth) -> Vec<(&str, Severity)> {
        entry
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.severity))
            .collect()
    }

    #[test]
    fn a_steady_firewall_that_stops_is_critical() {
        let census = [
            steady("fw1", 6000),
            stopped("fw2", 6000, 5.0),
            steady("fw3", 6000),
        ];
        let health = judge(&high(), &census);
        assert_eq!(only(&health, "fw1").status, REPORTING);
        assert!(only(&health, "fw1").findings.is_empty());
        let silent = only(&health, "fw2");
        assert_eq!(silent.status, SILENT);
        assert_eq!(
            rules_of(silent),
            [(rules::SENDER_SILENT, Severity::Critical)]
        );
        assert!(silent.findings[0].message.contains("5h ago"));
        assert_eq!(health.reporting_series.last(), Some(&2));
        assert_eq!(health.reporting_series.iter().max(), Some(&3));
    }

    #[test]
    fn tiers_and_glob_overrides_set_the_severity() {
        let f = feed(", overrides: [{match: 'lab-[!x]*', tier: low, reason: lab}]");
        let census = [
            stopped("sw1", 600, 12.0),
            stopped("lab-sw", 600, 12.0),
            steady("sw2", 600),
            steady("sw3", 600),
        ];
        let health = judge(&f, &census);
        assert_eq!(
            rules_of(only(&health, "sw1")),
            [(rules::SENDER_SILENT, Severity::Warning)]
        );
        assert_eq!(
            rules_of(only(&health, "lab-sw")),
            [(rules::SENDER_SILENT, Severity::Info)]
        );
    }

    #[test]
    fn a_switch_delivering_every_two_days_is_quiet_between_deliveries() {
        let slot_ms = 6 * HOUR_MS;
        let sparse = (1..7)
            .map(|k| {
                let at = now().timestamp_millis() - (k * 48 + 36) * HOUR_MS;
                let slot = at / slot_ms * slot_ms;
                Bucket {
                    sender: "sw".to_owned(),
                    slot_ms: slot,
                    count: 5,
                    last_ms: slot + 1000,
                    ..Bucket::default()
                }
            })
            .collect();
        let health = judge(&feed(""), &[sparse, steady("a", 100), steady("b", 100)]);
        assert!([QUIET, REPORTING].contains(&only(&health, "sw").status));
        assert!(only(&health, "sw").findings.is_empty());
    }

    #[test]
    fn an_expected_sender_that_never_delivered_is_critical_and_unlisted_ones_info() {
        let f = feed(", tier: high, normalize: [lower], expected: [{name: FW9, reason: new}]");
        let fresh = sending("fw2", 10, (6.0, 0.0), &[], 0.0);
        let health = judge(&f, &[steady("fw1", 6000), fresh]);
        let missing = only(&health, "fw9");
        assert_eq!(missing.status, NEVER_SEEN);
        assert!(missing.findings[0].message.contains("(new)"));
        assert_eq!(
            rules_of(missing),
            [(rules::SENDER_NEVER_SEEN, Severity::Critical)]
        );
        assert_eq!(
            rules_of(only(&health, "fw1")),
            [(rules::SENDER_UNLISTED, Severity::Info)]
        );
        assert_eq!(only(&health, "fw2").status, NEW);
        assert!(rules_of(only(&health, "fw2")).contains(&(rules::SENDER_NEW, Severity::Info)));
    }

    #[test]
    fn a_witness_tells_a_logging_fault_from_a_host_that_is_down() {
        let seen = |names: &[&str]| names.iter().map(|n| ((*n).to_owned(), now())).collect();
        let witness = WitnessView {
            name: "Sensor".to_owned(),
            members: seen(&["dc1", "dc2", "dc3", "dc4", "dc5"]),
            alive: seen(&["dc1", "dc2", "dc3", "dc5"]),
            errors: Vec::new(),
        };
        let census = [
            steady("dc1", 900),
            stopped("dc2", 900, 8.0),
            steady("dc3", 900),
            stopped("dc4", 900, 8.0),
        ];
        let health = judge_with(&high(), &census, json!({}), Some(&witness), false);
        let up = only(&health, "dc2");
        assert_eq!((up.status, up.findings[0].score), (SILENT, 100));
        assert!(up.findings[0].message.contains("host is up"));
        let down = only(&health, "dc4");
        assert_eq!(down.status, OFFLINE);
        assert_eq!(rules_of(down), [(rules::SENDER_SILENT, Severity::Info)]);
        assert_eq!(
            rules_of(only(&health, "dc5")),
            [(rules::SENDER_NEVER_SEEN, Severity::Critical)]
        );
    }

    #[test]
    fn most_of_a_feed_going_silent_is_one_outage() {
        let mut census: Vec<Buckets> = (0..9)
            .map(|i| stopped(&format!("sw{i}"), 600, 12.0))
            .collect();
        census.push(steady("sw9", 600));
        let health = judge(&feed(""), &census);
        assert_eq!(health.status, FEED_OUTAGE);
        assert_eq!(health.findings[0].severity, Severity::Critical);
        assert!(health.findings[0].message.contains("9 of 10"));
        let mut own = health.senders.iter().flat_map(|s| &s.findings);
        assert!(own.all(|f| f.severity == Severity::Info));
    }

    #[test]
    fn content_that_stops_and_a_rate_that_collapses_degrade_a_sender() {
        let f = feed(", tier: high, content: {field: event.code, values: ['4624', 4769]}");
        let all = [("4624", 500), ("4769", 200), ("other", 1000)];
        let mut dc1 = sending("dc1", 0, (168.0, 24.5), &all, 0.0);
        let without = [("4624", 500), ("other", 1000)];
        dc1.extend(sending("dc1", 0, (23.0, 0.0), &without, 0.0));
        let mut dc2 = sending("dc2", 0, (240.0, 24.5), &[("other", 6000)], 0.0);
        dc2.extend(sending("dc2", 0, (23.0, 0.0), &[("other", 30)], 0.0));
        let dc3 = sending("dc3", 0, (168.0, 0.0), &all, 0.0);
        let health = judge(&f, &[dc1, dc2, dc3]);
        let entry = only(&health, "dc1");
        assert_eq!(entry.status, DEGRADED);
        assert_eq!(
            rules_of(entry),
            [(rules::SENDER_CONTENT_MISSING, Severity::Warning)]
        );
        assert_eq!(entry.findings[0].fields, ["dc1", "4769"]);
        assert_eq!(entry.content["4769"]["missing"], true);
        assert!(entry.content["4624"].get("missing").is_none());
        let slow = only(&health, "dc2");
        assert_eq!(slow.status, DEGRADED);
        assert_eq!(
            rules_of(slow),
            [(rules::SENDER_RATE_DROP, Severity::Warning)]
        );
    }

    #[test]
    fn a_device_stamping_local_time_is_a_clock_note() {
        let late = sending("sw1", 600, (300.0, 0.0), &[], 360.0);
        let health = judge(&feed(""), &[late, steady("sw2", 600)]);
        let entry = only(&health, "sw1");
        assert_eq!(
            rules_of(entry),
            [(rules::SENDER_CLOCK_OFFSET, Severity::Info)]
        );
        assert_eq!(entry.lag_minutes.map(f64::round), Some(360.0));
    }

    #[test]
    fn a_remembered_sender_is_reported_until_decommissioned_and_maintenance_expires() {
        let state = json!({"fw9": {
            "first_seen": "2026-10-01T00:00:00+00:00", "last_seen": "2026-11-20T00:00:00+00:00",
            "per_hour": 4000, "coverage": 1.0, "usual_gap_hours": null, "established": true,
        }});
        let census = [
            stopped("fw1", 6000, 10.0),
            steady("fw2", 6000),
            steady("fw3", 6000),
            steady("fw4", 6000),
        ];
        let f = feed(
            ", tier: high, overrides: [{match: fw1, state: maintenance, reason: RMA, until: 2026-12-16}]",
        );
        let health = judge_with(&f, &census, state.clone(), None, false);
        assert_eq!(only(&health, "fw1").status, SILENT);
        assert!(
            only(&health, "fw9").findings[0]
                .message
                .contains("27.5d ago")
        );
        let f = feed(", overrides: [{match: fw9, state: decommissioned, reason: replaced}]");
        let health = judge_with(&f, &census, state, None, false);
        assert_eq!(only(&health, "fw9").status, DECOMMISSIONED);
        assert!(only(&health, "fw9").findings.is_empty());
    }

    #[test]
    fn a_census_cut_at_the_row_cap_never_alerts_on_silence() {
        let census = [
            stopped("fw1", 6000, 10.0),
            steady("fw2", 6000),
            steady("fw3", 6000),
        ];
        let health = judge_with(&high(), &census, json!({}), None, true);
        assert_eq!(
            rules_of(only(&health, "fw1")),
            [(rules::SENDER_SILENT, Severity::Info)]
        );
    }

    #[test]
    fn a_bad_feed_is_refused_and_names_normalize_as_the_census_does() {
        for (bad, message) in [
            ("  fw: {name: x, repo: r, key: k, tier: urgent}", "tier"),
            (
                "  fw: {name: x, repo: r, key: k, overrides: [{match: a, tier: low}]}",
                "reason",
            ),
            (
                "  fw: {name: x, repo: r, key: k, colour: red}",
                "unknown key",
            ),
            ("  Fw-1: {name: x, repo: r, key: k}", "lowercase"),
        ] {
            let error = config(bad).expect_err(bad);
            assert!(error.contains(message), "{error}");
        }
        let host = normalize_value(
            "HOST-02.na.example.net",
            &[Normalizer::Lower, Normalizer::Short],
        );
        assert_eq!(host, "host-02");
        let address = normalize_value("10.0.0.10:49240", &[Normalizer::StripPort]);
        assert_eq!(address, "10.0.0.10");
    }

    /// Answers a census with three senders, cut unless the slots are at least `fits` hours.
    #[derive(Default)]
    struct Fake {
        fits: u64,
        fail: bool,
        asked: Mutex<Vec<u64>>,
    }

    impl Fake {
        fn asked(&self) -> Vec<u64> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl SenderBackend for Fake {
        fn name(&self) -> &str {
            "fake"
        }

        fn scope(&self, feed: &Feed) -> String {
            feed.repo.clone()
        }

        fn census<'a>(
            &'a self,
            _: &'a Feed,
            slot_hours: u64,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> BoxFuture<'a, CensusSample> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(slot_hours);
            Box::pin(async move {
                CensusSample {
                    buckets: [
                        steady("fw1", 6000),
                        stopped("fw2", 6000, 8.0),
                        steady("fw3", 6000),
                    ]
                    .concat(),
                    truncated: slot_hours < self.fits,
                    query: "q".to_owned(),
                    error: self.fail.then(|| "429 rate limited".to_owned()),
                }
            })
        }

        fn witness_members<'a>(
            &'a self,
            _: &'a Witness,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> BoxFuture<'a, Result<Sightings, String>> {
            Box::pin(async { Err("down".to_owned()) })
        }

        fn witness_alive<'a>(
            &'a self,
            _: &'a Witness,
            _: &'a [String],
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> BoxFuture<'a, Result<Sightings, String>> {
            Box::pin(async { Ok(Sightings::default()) })
        }
    }

    async fn run(backend: &Fake, feed: Feed, state: &mut BTreeMap<String, Value>) -> Census {
        let config = SendersConfig {
            defaults: Defaults::default(),
            feeds: vec![feed],
        };
        census(backend, &config, &rules(), state, now()).await
    }

    #[tokio::test]
    async fn a_cut_census_widens_its_slots_and_the_report_round_trips() {
        let backend = Fake {
            fits: 12,
            ..Fake::default()
        };
        let mut state = BTreeMap::new();
        let report = run(&backend, high(), &mut state).await;
        assert_eq!(backend.asked(), [6, 12]);
        assert_eq!(state["fw"]["senders"]["fw2"]["established"], true);
        assert_eq!(report.summary[SILENT], 1);
        let json = serde_json::to_value(&report).expect("json");
        let feed = &json["feeds"][0];
        assert_eq!(feed["source_id"], "senders:fw");
        assert_eq!(feed["counts"]["silent"], 1);
        let silent = &feed["senders"][0];
        assert_eq!(silent["sender"], "fw2");
        assert_eq!(
            silent["findings"][0]["id"],
            rules::finding_id(rules::SENDER_SILENT, "senders:fw:fw2")
        );
        assert_eq!(
            silent["series"].as_array().map(Vec::len),
            feed["slots"].as_array().map(Vec::len)
        );
        let read: Census = serde_json::from_value(json).expect("a census");
        assert_eq!(read, report);
    }

    #[tokio::test]
    async fn a_failed_census_is_a_feed_query_error_and_keeps_the_state() {
        let backend = Fake {
            fail: true,
            ..Fake::default()
        };
        let mut state = BTreeMap::new();
        let report = run(&backend, high(), &mut state).await;
        let feed = &report.feeds[0];
        assert_eq!(feed.status, FEED_ERROR);
        assert_eq!(feed.findings[0].rule, rules::QUERY_ERROR);
        assert_eq!(feed.findings[0].severity, Severity::Warning);
        assert!(state.is_empty());
    }

    #[tokio::test]
    async fn a_census_still_cut_keeps_the_state_and_a_failed_witness_is_noted() {
        let backend = Fake {
            fits: 100,
            ..Fake::default()
        };
        let witnessed = feed(
            ", witness: {name: Sensor, repo: s, members: m, members_key: n, alive: a, alive_key: n}",
        );
        let mut state = BTreeMap::new();
        let report = run(&backend, witnessed, &mut state).await;
        assert_eq!(backend.asked(), [6, 12, 24]);
        assert!(state.is_empty());
        let feed = &report.feeds[0];
        assert!(
            feed.findings
                .iter()
                .any(|f| f.rule == rules::SAMPLE_TRUNCATED)
        );
        assert_eq!(
            feed.extra["witness"]["errors"][0],
            "witness query failed: down"
        );
    }
}
