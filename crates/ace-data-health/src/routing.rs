//! Where a problem goes, as code in the signatures checkout: `routes.yaml` picks a channel by who
//! can fix it, `suppressions.yaml` silences a source's rule until a required date. With no files,
//! everything stays on the dashboard.

use std::path::Path;

use ace_hunt::yaml::{self, Budget, Limits};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::report::{Finding, Severity};
use crate::signatures::Role;

pub const ROUTES_FILE: &str = "routes.yaml";
pub const SUPPRESSIONS_FILE: &str = "suppressions.yaml";
/// The finding an expired suppression becomes.
pub const SUPPRESSION_EXPIRED: &str = "suppression_expired";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    Finding,
    ParserChange,
}

/// One open problem, as routes match it.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    pub kind: SubjectKind,
    pub rule: Option<&'a str>,
    pub severity: Severity,
    /// The roles the problem's fields play in hunts.
    pub roles: &'a [Role],
    pub source_id: &'a str,
    pub open_since: DateTime<Utc>,
    /// Runs in a row that reported it.
    pub runs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Dashboard,
    /// A monitor's signature tuning request for each hunt a change to the hunt can fix.
    TuningQueue,
    /// An alert in ACE, in this queue.
    Alert {
        queue: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    Runs(u32),
    Open(TimeDelta),
}

#[derive(Debug, Clone, Default)]
struct Matching {
    kind: Option<SubjectKind>,
    rules: Vec<String>,
    severities: Vec<Severity>,
    roles: Vec<Role>,
    sources: Vec<String>,
}

#[derive(Debug, Clone)]
struct Route {
    matching: Matching,
    wait: Option<Wait>,
    target: Target,
    repeat: Option<TimeDelta>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suppression {
    pub source: String,
    /// Every rule when empty.
    pub rule: Option<String>,
    /// Silenced through the end of this day (UTC).
    pub until: NaiveDate,
    pub reason: String,
    pub ticket: Option<String>,
}

impl Suppression {
    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        now.date_naive() > self.until
    }

    fn covers(&self, source_id: &str, rule: Option<&str>) -> bool {
        self.source == source_id && self.rule.as_deref().is_none_or(|r| Some(r) == rule)
    }
}

/// Where a problem goes now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub target: Target,
    /// Send again this long after the last time, while still open.
    pub repeat: Option<TimeDelta>,
}

#[derive(Debug, Clone, Default)]
pub struct Routing {
    routes: Vec<Route>,
    pub suppressions: Vec<Suppression>,
}

fn load_yaml(path: &Path) -> Result<Option<Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let value = yaml::load(
        &text,
        &path.display().to_string(),
        &mut Budget::new(Limits::default()),
    )
    .map_err(|e| format!("{}: {}", path.display(), e.message))?;
    Ok(Some(value.to_json()))
}

fn strings(value: &Value, what: &str) -> Result<Vec<String>, String> {
    match value {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{what} must be text"))
            })
            .collect(),
        _ => Err(format!("{what} must be text or a list")),
    }
}

fn duration(text: &str) -> Result<TimeDelta, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: i64 = number
        .parse()
        .map_err(|_| format!("'{text}' is not a duration"))?;
    match unit.trim() {
        "m" => Ok(TimeDelta::minutes(number)),
        "h" => Ok(TimeDelta::hours(number)),
        "d" => Ok(TimeDelta::days(number)),
        _ => Err(format!("'{text}' is not a duration (use m, h or d)")),
    }
}

fn severity(text: &str) -> Result<Severity, String> {
    Severity::ALL
        .into_iter()
        .find(|s| s.as_str() == text)
        .ok_or_else(|| format!("unknown severity '{text}'"))
}

fn role(text: &str) -> Result<Role, String> {
    [Role::Match, Role::Observable, Role::Output]
        .into_iter()
        .find(|r| r.as_str() == text)
        .ok_or_else(|| format!("unknown role '{text}'"))
}

fn matching(value: &Value) -> Result<Matching, String> {
    let Value::Object(map) = value else {
        return Err("match must be a mapping".to_owned());
    };
    let mut m = Matching::default();
    for (key, value) in map {
        match key.as_str() {
            "kind" => {
                m.kind = Some(match value.as_str() {
                    Some("finding") => SubjectKind::Finding,
                    Some("parser_change") => SubjectKind::ParserChange,
                    _ => return Err("match.kind must be finding or parser_change".to_owned()),
                })
            }
            "rule" => m.rules = strings(value, "match.rule")?,
            "source" => m.sources = strings(value, "match.source")?,
            "severity" => {
                m.severities = strings(value, "match.severity")?
                    .iter()
                    .map(|s| severity(s))
                    .collect::<Result<_, _>>()?
            }
            "role" => {
                m.roles = strings(value, "match.role")?
                    .iter()
                    .map(|s| role(s))
                    .collect::<Result<_, _>>()?
            }
            other => return Err(format!("unknown match key '{other}'")),
        }
    }
    Ok(m)
}

fn route(value: &Value) -> Result<Route, String> {
    let Value::Object(map) = value else {
        return Err("a route must be a mapping".to_owned());
    };
    let mut found = Route {
        matching: Matching::default(),
        wait: None,
        target: Target::Dashboard,
        repeat: None,
    };
    let mut to = None;
    for (key, value) in map {
        match key.as_str() {
            "match" => found.matching = matching(value)?,
            "for" => {
                let text = value
                    .as_str()
                    .ok_or("for must be text, such as '2 runs' or '2h'")?;
                found.wait = Some(
                    match text
                        .strip_suffix("runs")
                        .or_else(|| text.strip_suffix("run"))
                    {
                        Some(n) => Wait::Runs(
                            n.trim()
                                .parse()
                                .map_err(|_| format!("'{text}' is not a run count"))?,
                        ),
                        None => Wait::Open(duration(text)?),
                    },
                );
            }
            "repeat" => {
                found.repeat = Some(duration(
                    value.as_str().ok_or("repeat must be a duration")?,
                )?)
            }
            "to" => {
                to = Some(match value {
                    Value::String(s) if s == "dashboard" => Target::Dashboard,
                    Value::String(s) if s == "tuning_queue" => Target::TuningQueue,
                    Value::Object(o) => match o
                        .get("alert")
                        .and_then(|a| a.get("queue"))
                        .and_then(Value::as_str)
                    {
                        Some(queue) if o.len() == 1 && !queue.is_empty() => Target::Alert {
                            queue: queue.to_owned(),
                        },
                        _ => return Err("to: {alert: {queue: NAME}} needs a queue".to_owned()),
                    },
                    _ => {
                        return Err(
                            "to must be dashboard, tuning_queue or {alert: {queue: NAME}}"
                                .to_owned(),
                        );
                    }
                })
            }
            other => return Err(format!("unknown route key '{other}'")),
        }
    }
    found.target = to.ok_or("a route needs `to`")?;
    Ok(found)
}

fn suppression(value: &Value) -> Result<Suppression, String> {
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let source = text("source").ok_or("a suppression needs a source")?;
    let until = text("until")
        .ok_or_else(|| format!("suppression of {source} needs `until` (an expiry is required)"))?;
    let until = NaiveDate::parse_from_str(&until, "%Y-%m-%d")
        .map_err(|_| format!("suppression of {source}: until must be YYYY-MM-DD"))?;
    let reason = text("reason").ok_or_else(|| format!("suppression of {source} needs a reason"))?;
    Ok(Suppression {
        source,
        rule: text("rule"),
        until,
        reason,
        ticket: text("ticket"),
    })
}

impl Routing {
    /// Reads both files from `dir`; each may be absent. A malformed file is an error, never a
    /// silent default: it could be hiding a route that should page someone.
    pub fn load(dir: &Path) -> Result<Routing, String> {
        let mut routing = Routing::default();
        if let Some(value) = load_yaml(&dir.join(ROUTES_FILE))? {
            let routes = value
                .get("routes")
                .and_then(Value::as_array)
                .ok_or("routes.yaml needs a `routes` list")?;
            routing.routes = routes
                .iter()
                .enumerate()
                .map(|(i, r)| route(r).map_err(|e| format!("{ROUTES_FILE}: route {}: {e}", i + 1)))
                .collect::<Result<_, _>>()?;
        }
        if let Some(value) = load_yaml(&dir.join(SUPPRESSIONS_FILE))? {
            let list = value
                .get("suppressions")
                .and_then(Value::as_array)
                .ok_or("suppressions.yaml needs a `suppressions` list")?;
            routing.suppressions = list
                .iter()
                .map(|s| suppression(s).map_err(|e| format!("{SUPPRESSIONS_FILE}: {e}")))
                .collect::<Result<_, _>>()?;
        }
        Ok(routing)
    }

    /// The first route that matches, or `None` while its `for` has not passed.
    pub fn decide(&self, subject: &Subject<'_>, now: DateTime<Utc>) -> Option<Decision> {
        let Some(route) = self.routes.iter().find(|r| r.matching.matches(subject)) else {
            return Some(Decision {
                target: Target::Dashboard,
                repeat: None,
            });
        };
        let ready = match route.wait {
            None => true,
            Some(Wait::Runs(runs)) => subject.runs >= runs,
            Some(Wait::Open(open)) => now - subject.open_since >= open,
        };
        ready.then(|| Decision {
            target: route.target.clone(),
            repeat: route.repeat,
        })
    }

    /// The unexpired suppression covering a problem.
    pub fn suppressed(
        &self,
        source_id: &str,
        rule: Option<&str>,
        now: DateTime<Utc>,
    ) -> Option<&Suppression> {
        self.suppressions
            .iter()
            .find(|s| !s.expired(now) && s.covers(source_id, rule))
    }

    /// A finding for each expired suppression, to be tracked on its source.
    pub fn expired_findings(&self, now: DateTime<Utc>) -> Vec<(String, Finding)> {
        self.suppressions
            .iter()
            .filter(|s| s.expired(now))
            .map(|s| {
                let rule = s
                    .rule
                    .as_deref()
                    .map(|r| format!(" of {r}"))
                    .unwrap_or_default();
                let finding = Finding {
                    id: crate::rules::finding_id(
                        SUPPRESSION_EXPIRED,
                        &format!("{}|{rule}", s.source),
                    ),
                    rule: SUPPRESSION_EXPIRED.to_owned(),
                    severity: Severity::Warning,
                    score: 0,
                    score_breakdown: None,
                    message: format!(
                        "the suppression{rule} expired on {} ({}); remove or renew it",
                        s.until, s.reason
                    ),
                    fields: Vec::new(),
                };
                (s.source.clone(), finding)
            })
            .collect()
    }
}

impl Matching {
    fn matches(&self, s: &Subject<'_>) -> bool {
        self.kind.is_none_or(|k| k == s.kind)
            && (self.rules.is_empty() || s.rule.is_some_and(|r| self.rules.iter().any(|x| x == r)))
            && (self.severities.is_empty() || self.severities.contains(&s.severity))
            && (self.roles.is_empty() || s.roles.iter().any(|r| self.roles.contains(r)))
            && (self.sources.is_empty() || self.sources.iter().any(|x| x == s.source_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject<'a>(rule: &'a str, severity: Severity, roles: &'a [Role], runs: u32) -> Subject<'a> {
        Subject {
            kind: SubjectKind::Finding,
            rule: Some(rule),
            severity,
            roles,
            source_id: "s",
            open_since: Utc::now(),
            runs,
        }
    }

    fn load(routes: &str, suppressions: &str) -> Result<Routing, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        std::fs::write(dir.path().join(ROUTES_FILE), routes).map_err(|e| e.to_string())?;
        std::fs::write(dir.path().join(SUPPRESSIONS_FILE), suppressions)
            .map_err(|e| e.to_string())?;
        Routing::load(dir.path())
    }

    #[test]
    fn the_first_matching_route_wins_once_its_wait_has_passed() -> Result<(), String> {
        let routing = load(
            "routes:\n  - match: {rule: hunt_field_missing, severity: [critical, warning]}\n    for: 2 runs\n    to: tuning_queue\n  - match: {rule: no_data}\n    for: 2h\n    to: {alert: {queue: data_health}}\n    repeat: 24h\n  - to: dashboard\n",
            "suppressions: []\n",
        )?;
        let now = Utc::now();
        assert_eq!(
            routing.decide(
                &subject("hunt_field_missing", Severity::Warning, &[], 1),
                now
            ),
            None
        );
        assert_eq!(
            routing
                .decide(
                    &subject("hunt_field_missing", Severity::Warning, &[], 2),
                    now
                )
                .map(|d| d.target),
            Some(Target::TuningQueue)
        );
        assert_eq!(
            routing.decide(&subject("no_data", Severity::Critical, &[], 9), now),
            None
        );
        let later = routing.decide(
            &subject("no_data", Severity::Critical, &[], 9),
            now + TimeDelta::hours(3),
        );
        assert_eq!(
            later.map(|d| (d.target, d.repeat)),
            Some((
                Target::Alert {
                    queue: "data_health".into()
                },
                Some(TimeDelta::hours(24))
            ))
        );
        Ok(())
    }

    #[test]
    fn suppressions_need_an_expiry_and_become_findings_after_it() -> Result<(), String> {
        assert!(
            load(
                "routes: []\n",
                "suppressions:\n  - {source: s, reason: r}\n"
            )
            .is_err()
        );
        let routing = load(
            "routes: []\n",
            "suppressions:\n  - {source: s, rule: no_data, until: '2026-01-31', reason: maintenance}\n",
        )?;
        let before = DateTime::parse_from_rfc3339("2026-01-31T23:00:00Z")
            .map_err(|e| e.to_string())?
            .to_utc();
        assert!(routing.suppressed("s", Some("no_data"), before).is_some());
        assert!(
            routing
                .suppressed("s", Some("query_error"), before)
                .is_none()
        );
        assert!(routing.expired_findings(before).is_empty());
        let after = before + TimeDelta::days(1);
        assert!(routing.suppressed("s", Some("no_data"), after).is_none());
        assert_eq!(routing.expired_findings(after).len(), 1);
        Ok(())
    }
}
