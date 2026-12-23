//! Per-field statistics over a sample of event rows: rows are flattened to dotted field names,
//! each field's values get a deterministic shape classification, and one sampled source becomes a
//! telemetry [`ProfileRecord`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backend::RowShape;
use crate::judge::{FieldBaseline, FieldStats};
use crate::rules::round_to;
use crate::signatures::DocField;
use crate::{Row, Source};

pub const PROFILE_VERSION: u32 = 1;

const MAX_DEPTH: usize = 8;

const TOP_VALUES: usize = 5;
// Above this many distinct values a field has no vocabulary.
const ENUM_MAX_DISTINCT: usize = 50;
// Cardinality is relative to the sample: every value unique in 20 rows is an identifier, not an
// enum. Below ENUM_ALWAYS_BELOW values a field is an enum whatever the ratio.
const ENUM_MAX_UNIQUE_RATIO: f64 = 0.5;
const ENUM_ALWAYS_BELOW: usize = 8;

const MAX_EXAMPLES: usize = 3;
const MAX_EXAMPLE_LEN: usize = 60;
const MAX_VALUES: usize = 15;

// --- flattening ---------------------------------------------------------------

fn json_object(value: &Value) -> Option<Row> {
    let text = value.as_str()?.trim();
    if !text.starts_with('{') {
        return None;
    }
    match serde_json::from_str(text) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

fn flatten_row(row: &Row, shape: RowShape, depth: usize) -> Row {
    let mut out = Row::new();
    if depth > MAX_DEPTH {
        return out;
    }
    let renamed = shape
        .renamed
        .filter(|(prefix, _)| {
            depth == 0
                && row.keys().any(|k| {
                    k.strip_prefix(prefix)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
                })
        })
        .map(|(_, body)| body);
    for (key, value) in row {
        if renamed == Some(key.as_str()) {
            out.insert(key.clone(), value.clone());
            continue;
        }
        if shape.bodies.contains(&key.as_str())
            && let Some(body) = json_object(value)
        {
            // the event body wins over metadata: hunts are written against its field names
            out.extend(flatten_row(&body, shape, depth + 1));
            continue;
        }
        if let Value::Object(nested) = value {
            for (sub_key, sub_value) in flatten_row(nested, shape, depth + 1) {
                out.insert(format!("{key}.{sub_key}"), sub_value);
            }
            continue;
        }
        if shape.details.contains(&key.as_str())
            && depth == 0
            && let Some(detail) = json_object(value)
        {
            for (sub_key, sub_value) in flatten_row(&detail, shape, depth + 1) {
                out.insert(format!("{key}.{sub_key}"), sub_value);
            }
        }
        out.insert(key.clone(), value.clone());
    }
    if depth == 0 {
        collapse_array_indices(out)
    } else {
        out
    }
}

/// Folds positionally indexed array elements (`foo[0].bar`, `foo[1].bar`) into one multi-value
/// field, `foo{}.bar`.
fn collapse_array_indices(flat: Row) -> Row {
    static INDEX: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\[\d+\]").ok());
    let Some(index) = INDEX.as_ref() else {
        return flat;
    };
    if !flat.keys().any(|k| index.is_match(k)) {
        return flat;
    }
    let mut out = Row::new();
    for (key, value) in flat {
        let canonical = index.replace_all(&key, "{}");
        if canonical == key.as_str() {
            out.entry(key).or_insert(value);
            continue;
        }
        let canonical = canonical.into_owned();
        let mut members = match value {
            Value::Array(items) => items,
            other => vec![other],
        };
        match out.get_mut(&canonical) {
            None | Some(Value::Null) => {
                out.insert(canonical, Value::Array(members));
            }
            Some(Value::Array(existing)) => existing.append(&mut members),
            Some(existing) => {
                members.insert(0, existing.take());
                *existing = Value::Array(members);
            }
        }
    }
    out
}

/// Each row as a flat `{field: value}`: nested objects become `parent.child`, a JSON event body
/// is hoisted to the top level and lists stay lists (multi-value).
pub fn flatten_rows(rows: &[Row], shape: RowShape) -> Vec<Row> {
    rows.iter().map(|row| flatten_row(row, shape, 0)).collect()
}

// --- value shapes -------------------------------------------------------------

/// Tried in order, the first match wins, so most specific first. `\n?$` is Python's `$`.
static CLASSES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    [
        ("bool", r"(?i)^(?:true|false|yes|no)\n?$"),
        (
            "guid",
            r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n?$",
        ),
        ("sha256", r"(?i)^[0-9a-f]{64}\n?$"),
        ("sha1", r"(?i)^[0-9a-f]{40}\n?$"),
        ("md5", r"(?i)^[0-9a-f]{32}\n?$"),
        ("cidr", r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\n?$"),
        ("ipv4", r"^\d{1,3}(?:\.\d{1,3}){3}\n?$"),
        ("ipv6", r"(?i)^(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\n?$"),
        ("mac", r"(?i)^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\n?$"),
        ("url", r"(?i)^[a-z][a-z0-9+.\-]*://\S+\n?$"),
        ("upn", r"(?i)^[^\s@\\]+@[^\s@\\]+\.[a-z]{2,}\n?$"),
        ("down_level_user", r"^[^\s\\]+\\[^\s\\]+\n?$"),
        ("iso8601", r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),
        ("date", r"^\d{4}[/-]\d{2}[/-]\d{2}\n?$"),
        ("epoch_ms", r"^\d{13}(?:\.\d+)?\n?$"),
        ("epoch_s", r"^\d{10}(?:\.\d+)?\n?$"),
        ("hex", r"(?i)^0x[0-9a-f]+\n?$"),
        ("windows_path", r"(?i)^[a-z]:\\"),
        ("posix_path", r"^/(?:[^/\x00]+/)*[^/\x00]*\n?$"),
        ("int", r"^-?\d+\n?$"),
        ("float", r"^-?\d*\.\d+\n?$"),
        ("fqdn", r"(?i)^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+\n?$"),
    ]
    .into_iter()
    .filter_map(|(name, pattern)| Regex::new(pattern).ok().map(|re| (name, re)))
    .collect()
});

fn classify(value: &Value) -> &'static str {
    let text = match value {
        Value::Null => return "null",
        Value::Bool(_) => return "bool",
        Value::Number(n) if n.is_f64() => return "float",
        Value::Number(_) => return "int",
        Value::Array(_) => return "list",
        Value::Object(_) => return "object",
        Value::String(s) if s.is_empty() => return "empty",
        Value::String(s) => s,
    };
    for (name, pattern) in CLASSES.iter() {
        if !pattern.is_match(text) {
            continue;
        }
        if *name == "fqdn" {
            let host = text.strip_suffix('\n').unwrap_or(text);
            if host.starts_with('-') || host.chars().count() > 253 {
                continue;
            }
        }
        return name;
    }
    "string"
}

/// The value as Python's `str()` writes it.
fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => value_repr(other),
    }
}

fn value_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => ace_hunt::value::py_float_repr(f),
            _ => n.to_string(),
        },
        Value::String(s) => ace_hunt::value::py_repr(s),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(value_repr).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(map) => {
            let items: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}: {}", ace_hunt::value::py_repr(k), value_repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// Counts in first-seen order, then stably by count, as `Counter.most_common`.
fn most_common(items: impl Iterator<Item = String>) -> Vec<(String, u64)> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut counts: Vec<(String, u64)> = Vec::new();
    for item in items {
        match index.get(&item) {
            Some(&i) => counts[i].1 += 1,
            None => {
                index.insert(item.clone(), counts.len());
                counts.push((item, 1));
            }
        }
    }
    counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    counts
}

/// An empty or `"null"` string, list or object is absence.
fn is_present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => {
            let s = s.trim();
            !s.is_empty() && !s.eq_ignore_ascii_case("null")
        }
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// The format fingerprint of one field's observed values.
struct Signature {
    dominant_class: &'static str,
    /// Class and share, most common first.
    distribution: Vec<(String, f64)>,
    case_style: &'static str,
    padded: bool,
    multivalue: bool,
}

impl Signature {
    fn of(values: &[&Value]) -> Signature {
        let mut scalars: Vec<&Value> = Vec::new();
        let mut multivalue = false;
        for value in values {
            match value {
                Value::Array(items) => {
                    multivalue = true;
                    scalars.extend(items);
                }
                other => scalars.push(other),
            }
        }
        let counts = most_common(scalars.iter().map(|v| classify(v).to_owned()));
        let dominant_class = scalars
            .iter()
            .map(|v| classify(v))
            .find(|class| counts.first().is_some_and(|(top, _)| top == class))
            .unwrap_or("null");
        let total = scalars.len() as f64;
        let texts: Vec<String> = scalars
            .iter()
            .filter(|v| !v.is_array() && !v.is_object())
            .map(|v| value_text(v))
            .collect();
        Signature {
            dominant_class,
            distribution: counts
                .into_iter()
                .map(|(class, n)| (class, round_to(n as f64 / total, 4)))
                .collect(),
            case_style: case_style(&texts),
            padded: texts.iter().any(|t| t != t.trim()),
            multivalue,
        }
    }

    fn describe(&self) -> String {
        let mut parts = vec![self.dominant_class];
        if self.case_style != "n/a" {
            parts.push(self.case_style);
        }
        if self.multivalue {
            parts.push("multivalue");
        }
        if self.padded {
            parts.push("padded");
        }
        parts.join("/")
    }
}

/// Casing of the values that have letters, as a whole.
fn case_style(values: &[String]) -> &'static str {
    let lettered: Vec<&String> = values
        .iter()
        .filter(|v| v.chars().any(char::is_alphabetic))
        .collect();
    if lettered.is_empty() {
        "n/a"
    } else if lettered.iter().all(|v| **v == v.to_lowercase()) {
        "lower"
    } else if lettered.iter().all(|v| **v == v.to_uppercase()) {
        "upper"
    } else {
        "mixed"
    }
}

/// One field profiled over flattened rows.
struct Profiled {
    populated: f64,
    present_count: u64,
    distinct_count: u64,
    top_values: Vec<(String, u64)>,
    signature: Signature,
    /// The distinct values, sorted, when the field is a real vocabulary.
    vocabulary: Option<BTreeSet<String>>,
}

fn profile_field(name: &str, rows: &[Row]) -> Profiled {
    let present: Vec<&Value> = rows
        .iter()
        .filter_map(|row| row.get(name))
        .filter(|v| is_present(v))
        .collect();
    let mut counts = most_common(present.iter().flat_map(|value| match value {
        Value::Array(items) => items.iter().map(value_text).collect(),
        other => vec![value_text(other)],
    }));
    let distinct_count = counts.len();
    let value_count: u64 = counts.iter().map(|(_, n)| n).sum();
    let identifier_like = distinct_count > ENUM_ALWAYS_BELOW
        && value_count > 0
        && distinct_count as f64 / value_count as f64 > ENUM_MAX_UNIQUE_RATIO;
    let vocabulary = (distinct_count <= ENUM_MAX_DISTINCT && !identifier_like)
        .then(|| counts.iter().map(|(value, _)| value.clone()).collect());
    counts.truncate(TOP_VALUES);
    Profiled {
        populated: if rows.is_empty() {
            0.0
        } else {
            round_to(present.len() as f64 / rows.len() as f64, 4)
        },
        present_count: present.len() as u64,
        distinct_count: distinct_count as u64,
        top_values: counts,
        signature: Signature::of(&present),
        vocabulary,
    }
}

/// A field of the current sample, over rows from [`flatten_rows`].
pub fn field_stats(name: &str, flat_rows: &[Row]) -> FieldStats {
    let field = profile_field(name, flat_rows);
    let class_share = field
        .signature
        .distribution
        .iter()
        .map(|(_, share)| *share)
        .fold(0.0, f64::max);
    FieldStats {
        populated: field.populated,
        present_count: field.present_count,
        dominant_class: field.signature.dominant_class.to_owned(),
        class_share,
    }
}

/// A documented field as a baseline: its population, dominant value class and sample size.
pub fn baseline_from_doc(field: &DocField, sample_count: u64) -> FieldBaseline {
    let class_share = field.mixed_shapes.values().copied().reduce(f64::max);
    FieldBaseline {
        populated: field.populated,
        // the class of a shape such as `string/mixed`
        dominant_class: field
            .shape
            .split('/')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned(),
        class_share: class_share.unwrap_or(1.0),
        sample_count,
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

// --- telemetry profile --------------------------------------------------------

/// One sampled source as the telemetry store keeps it: the field description a generated doc
/// holds, measured on one live sample, plus the fields the enabled hunts use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileRecord {
    pub version: u32,
    pub source_id: String,
    pub backend: String,
    pub scope: Map<String, Value>,
    pub query_scope: String,
    pub taken_at: String,
    pub window_start: Option<String>,
    pub window_end: Option<String>,
    pub sample_count: u64,
    pub query: String,
    /// Field name to its doc entry.
    pub fields: Map<String, Value>,
    pub used: BTreeMap<String, Vec<Value>>,
    /// The source is one event type of a telemetry catalog.
    #[serde(default)]
    pub catalog: bool,
}

fn short(text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= MAX_EXAMPLE_LEN {
        return text;
    }
    let cut: String = text.chars().take(MAX_EXAMPLE_LEN - 3).collect();
    cut + "..."
}

fn field_entry(field: &Profiled) -> Value {
    let mut entry = Map::new();
    if field.populated <= 0.0 {
        entry.insert("populated".into(), json!(0));
        return Value::Object(entry);
    }
    let populated = round_to(field.populated, 2).max(0.01);
    entry.insert("populated".into(), json!(populated));
    entry.insert("distinct".into(), json!(field.distinct_count));
    entry.insert("shape".into(), json!(field.signature.describe()));
    let examples: Vec<String> = field
        .top_values
        .iter()
        .take(MAX_EXAMPLES)
        .map(|(value, _)| short(value))
        .collect();
    let shown = examples.len();
    if shown > 0 {
        entry.insert("examples".into(), json!(examples));
    }
    if let Some(vocabulary) = &field.vocabulary
        && vocabulary.len() > shown
    {
        let values: Vec<String> = vocabulary
            .iter()
            .take(MAX_VALUES)
            .map(|v| short(v))
            .collect();
        entry.insert("values".into(), json!(values));
        if vocabulary.len() > MAX_VALUES {
            entry.insert("values_more".into(), json!(vocabulary.len() - MAX_VALUES));
        }
    }
    if field.signature.distribution.len() > 1 {
        let shapes: Map<String, Value> = field
            .signature
            .distribution
            .iter()
            .map(|(class, share)| (class.clone(), json!(round_to(*share, 2))))
            .collect();
        entry.insert("mixed_shapes".into(), Value::Object(shapes));
    }
    if field.signature.multivalue {
        entry.insert("multivalue".into(), json!(true));
    }
    if field.signature.padded {
        entry.insert("surrounding_whitespace".into(), json!(true));
    }
    Value::Object(entry)
}

/// The telemetry profile of one sample, of every field in it (a backend's bookkeeping fields are
/// removed by the caller, [`crate::backend::DataBackend::is_metadata_field`]). `used` is, per field,
/// the hunts that use it.
#[allow(clippy::too_many_arguments)]
pub fn profile_record(
    source: &Source,
    rows: &[Row],
    shape: RowShape,
    query: &str,
    query_scope: &str,
    taken_at: DateTime<Utc>,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
    used: BTreeMap<String, Vec<Value>>,
) -> ProfileRecord {
    let flat = flatten_rows(rows, shape);
    let names: BTreeSet<&String> = flat.iter().flat_map(Row::keys).collect();
    let fields = names
        .into_iter()
        .map(|name| (name.clone(), field_entry(&profile_field(name, &flat))))
        .collect();
    let time = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Secs, false);
    ProfileRecord {
        version: PROFILE_VERSION,
        source_id: source.id.clone(),
        backend: source.backend.clone(),
        scope: source
            .scope
            .iter()
            .filter(|(_, value)| is_truthy(value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        query_scope: query_scope.to_owned(),
        taken_at: time(taken_at),
        window_start: window_start.map(time),
        window_end: window_end.map(time),
        sample_count: rows.len() as u64,
        query: query.to_owned(),
        fields,
        used,
        catalog: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(values: &[Value]) -> Vec<Row> {
        values
            .iter()
            .filter_map(|v| v.as_object().cloned())
            .collect()
    }

    #[test]
    fn rows_flatten_to_the_names_hunts_use() {
        let shape = RowShape {
            bodies: &["body"],
            renamed: Some(("Moved", "body")),
            details: &["extra"],
        };
        let flat = flatten_rows(
            &rows(&[
                json!({
                    "body": "{\"a\": {\"b\": 1}, \"list[0].id\": \"x\", \"list[1].id\": \"y\"}",
                    "extra": "{\"uri\": \"/x\"}",
                }),
                json!({"body": "{\"a\": 1}", "Moved.a": 1}),
            ]),
            shape,
        );
        assert_eq!(
            Value::Object(flat[0].clone()),
            json!({
                "a.b": 1,
                "list{}.id": ["x", "y"],
                "extra.uri": "/x",
                "extra": "{\"uri\": \"/x\"}",
            })
        );
        assert_eq!(
            Value::Object(flat[1].clone()),
            json!({"body": "{\"a\": 1}", "Moved.a": 1})
        );
    }

    #[test]
    fn values_are_classified_by_shape() {
        for (value, class) in [
            ("jdoe@example.com", "upn"),
            ("CORP\\jdoe", "down_level_user"),
            ("host.example.com", "fqdn"),
            ("-bad.example.com", "string"),
            ("10.0.0.1", "ipv4"),
            ("1800000000", "epoch_s"),
            ("/usr/bin/x", "posix_path"),
        ] {
            assert_eq!(classify(&json!(value)), class, "{value}");
        }
    }

    #[test]
    fn a_profile_record_describes_each_field_like_a_doc() {
        let sample = rows(&[
            json!({"action": "ALLOW", "note": "null"}),
            json!({"action": "ALLOW"}),
            json!({"action": "DENY"}),
            json!({"action": "DROP"}),
            json!({"action": "RESET"}),
        ]);
        let source = Source::new("a:b:c", "a").with("repo", "b");
        let at = DateTime::from_timestamp(1_800_000_000, 0).expect("in range");
        let record = profile_record(
            &source,
            &sample,
            RowShape::default(),
            "q",
            "s",
            at,
            None,
            None,
            BTreeMap::new(),
        );
        assert_eq!(record.taken_at, "2027-01-15T08:00:00+00:00");
        assert_eq!(
            Value::Object(record.fields),
            json!({
                "action": {
                    "populated": 1.0, "distinct": 4, "shape": "string/upper",
                    "examples": ["ALLOW", "DENY", "DROP"],
                    "values": ["ALLOW", "DENY", "DROP", "RESET"],
                },
                "note": {"populated": 0},
            })
        );
    }
}
