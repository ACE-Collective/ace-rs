//! The memory between runs: which findings are open, and what changed when a run reports (ace3's
//! `data_health_monitor/jobs.py`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::report::{Finding, HuntRef, Report, Severity, Status};
use crate::rules;

/// A `query_error` is often a rate limit or timeout that clears on its own: it opens only when two
/// runs in a row hit it.
const QUERY_ERROR_CONFIRM_RUNS: u32 = 2;
/// A finding resolves after this many runs in a row checked its source and did not report it, so
/// one lucky sample does not close it.
const RESOLVE_AFTER_CLEAN_RUNS: u32 = 2;
/// The sources and hunts a finding lists.
const SHOWN_HUNTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Seen, but not yet often enough to open.
    Pending,
    Open,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tracked {
    pub id: String,
    pub source_id: String,
    pub rule: String,
    pub severity: Severity,
    pub score: u32,
    pub message: String,
    pub hunts: Vec<String>,
    pub hunt_count: usize,
    /// Every dependent hunt, for sending one to the tuning queue.
    pub hunt_refs: Vec<HuntRef>,
    pub fields: Vec<String>,
    /// A sender finding's feed and device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub status: State,
    #[serde(default)]
    pub seen_runs: u32,
    #[serde(default)]
    pub clean_runs: u32,
    pub first_seen: DateTime<Utc>,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_notified: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Transitions {
    pub opened: Vec<Tracked>,
    pub escalated: Vec<Tracked>,
    pub resolved: Vec<Tracked>,
    /// Findings still critical a reminder interval after the last notice.
    pub reminders: Vec<Tracked>,
}

#[derive(Debug, Clone, Copy)]
pub struct Tracking {
    /// The least severe finding tracked from run to run.
    pub threshold: Severity,
    pub reminder: TimeDelta,
}

/// How much of the sources a report covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every source: one missing from it is gone, not skipped.
    Full,
    /// A re-check an analyst asked for: a fresh sample taken for exactly its findings.
    Recheck,
}

fn finding(
    source_id: &str,
    f: &Finding,
    hunts: &[String],
    refs: &[HuntRef],
    now: DateTime<Utc>,
) -> Tracked {
    Tracked {
        id: f.id.clone(),
        source_id: source_id.to_owned(),
        rule: f.rule.clone(),
        severity: f.severity,
        score: f.score,
        message: f.message.clone(),
        hunts: hunts.iter().take(SHOWN_HUNTS).cloned().collect(),
        hunt_count: hunts.len(),
        hunt_refs: refs.to_vec(),
        fields: f.fields.clone(),
        feed: None,
        feed_name: None,
        sender: None,
        tier: None,
        status: State::Open,
        seen_runs: 0,
        clean_runs: 0,
        first_seen: now,
        last_seen: None,
        last_notified: None,
        resolved_at: None,
        resolved_reason: None,
    }
}

struct Reported {
    findings: BTreeMap<String, Tracked>,
    /// Sources the run judged: a source whose query failed is reported only with that finding.
    checked: BTreeSet<String>,
    reported: BTreeSet<String>,
}

fn reported(report: &Report, threshold: Severity, now: DateTime<Utc>) -> Reported {
    let mut found = Reported {
        findings: BTreeMap::new(),
        checked: BTreeSet::new(),
        reported: BTreeSet::new(),
    };
    // severities order most severe first, so anything past the threshold is not tracked
    let tracked = |f: &Finding| f.severity <= threshold && !f.id.is_empty();
    for feed in report.senders.iter().flat_map(|c| &c.feeds) {
        found.reported.insert(feed.source_id.clone());
        if feed.status != Status::QueryError.as_str() {
            found.checked.insert(feed.source_id.clone());
        }
        let own = feed.findings.iter().map(|f| (None, f));
        let senders = feed
            .senders
            .iter()
            .flat_map(|s| s.findings.iter().map(move |f| (Some(s), f)));
        for (sender, f) in own.chain(senders).filter(|(_, f)| tracked(f)) {
            let mut entry = finding(&feed.source_id, f, &[], &[], now);
            entry.feed = Some(feed.feed_id.clone());
            entry.feed_name = Some(feed.name.clone());
            entry.sender = sender.map(|s| s.sender.clone());
            entry.tier = Some(sender.map_or_else(|| feed.tier.clone(), |s| s.tier.clone()));
            found.findings.insert(f.id.clone(), entry);
        }
    }
    for source in &report.sources {
        found.reported.insert(source.source_id.clone());
        if source.status != Status::QueryError {
            found.checked.insert(source.source_id.clone());
        }
        for f in source.findings.iter().filter(|f| tracked(f)) {
            let entry = finding(
                &source.source_id,
                f,
                &source.dependent_hunts,
                &source.dependent_hunt_refs,
                now,
            );
            found.findings.insert(f.id.clone(), entry);
        }
    }
    found
}

/// The findings after `report`, and what changed.
pub fn update(
    previous: &BTreeMap<String, Tracked>,
    report: &Report,
    tracking: Tracking,
    scope: Scope,
    now: DateTime<Utc>,
) -> (BTreeMap<String, Tracked>, Transitions) {
    let Reported {
        findings,
        checked,
        reported,
    } = reported(report, tracking.threshold, now);
    let mut state = BTreeMap::new();
    let mut t = Transitions::default();
    for (id, current) in &findings {
        match previous.get(id) {
            None => open_or_pend(&mut state, &mut t, id, current.clone(), None, now),
            Some(old) if old.status == State::Pending => {
                open_or_pend(&mut state, &mut t, id, current.clone(), Some(old), now)
            }
            Some(old) => {
                let mut entry = Tracked {
                    status: State::Open,
                    seen_runs: old.seen_runs + 1,
                    clean_runs: 0,
                    first_seen: old.first_seen,
                    last_seen: Some(now),
                    last_notified: old.last_notified,
                    ..current.clone()
                };
                if current.severity < old.severity {
                    entry.last_notified = Some(now);
                    t.escalated.push(entry.clone());
                } else if current.severity == Severity::Critical
                    && old
                        .last_notified
                        .is_none_or(|n| now - n >= tracking.reminder)
                {
                    entry.last_notified = Some(now);
                    t.reminders.push(entry.clone());
                }
                state.insert(id.clone(), entry);
            }
        }
    }
    for (id, old) in previous
        .iter()
        .filter(|(id, _)| !findings.contains_key(*id))
    {
        if !checked.contains(&old.source_id) {
            if scope == Scope::Full && !reported.contains(&old.source_id) {
                if old.status == State::Open {
                    t.resolved.push(Tracked {
                        resolved_at: Some(now),
                        resolved_reason: Some("source no longer checked".to_owned()),
                        ..old.clone()
                    });
                }
                continue;
            }
            // not checked this run (a narrower run, or its query failed): no news either way
            state.insert(id.clone(), old.clone());
            continue;
        }
        if old.status == State::Pending {
            continue;
        }
        let clean = old.clean_runs + 1;
        let enough = if scope == Scope::Recheck || old.rule == rules::QUERY_ERROR {
            1
        } else {
            RESOLVE_AFTER_CLEAN_RUNS
        };
        if clean >= enough {
            t.resolved.push(Tracked {
                resolved_at: Some(now),
                ..old.clone()
            });
        } else {
            state.insert(
                id.clone(),
                Tracked {
                    clean_runs: clean,
                    ..old.clone()
                },
            );
        }
    }
    (state, t)
}

fn open_or_pend(
    state: &mut BTreeMap<String, Tracked>,
    t: &mut Transitions,
    id: &str,
    current: Tracked,
    old: Option<&Tracked>,
    now: DateTime<Utc>,
) {
    let runs = old.map_or(0, |o| o.seen_runs) + 1;
    let needed = if current.rule == rules::QUERY_ERROR {
        QUERY_ERROR_CONFIRM_RUNS
    } else {
        1
    };
    let first_seen = old.map_or(now, |o| o.first_seen);
    if runs < needed {
        state.insert(
            id.to_owned(),
            Tracked {
                status: State::Pending,
                seen_runs: runs,
                first_seen,
                ..current
            },
        );
        return;
    }
    let entry = Tracked {
        status: State::Open,
        seen_runs: runs,
        first_seen,
        last_seen: Some(now),
        last_notified: Some(now),
        ..current
    };
    t.opened.push(entry.clone());
    state.insert(id.to_owned(), entry);
}

/// `report` with each source of a one-source re-check swapped in and the totals recounted. A
/// source whose re-check failed to query keeps its earlier row: the failure says nothing about it.
pub fn merge_recheck(report: &Report, rechecked: &Report) -> Report {
    let mut fresh: BTreeMap<&str, _> = rechecked
        .sources
        .iter()
        .filter(|s| s.status != Status::QueryError)
        .map(|s| {
            (
                s.source_id.as_str(),
                crate::report::SourceHealth {
                    checked_at: rechecked.checked_at,
                    ..s.clone()
                },
            )
        })
        .collect();
    let mut merged = report.clone();
    for source in &mut merged.sources {
        if let Some(found) = fresh.remove(source.source_id.as_str()) {
            *source = found;
        }
    }
    merged.sources.extend(fresh.into_values());
    let sender_findings = merged.senders.iter().flat_map(|c| &c.feeds).flat_map(|f| {
        f.findings
            .iter()
            .chain(f.senders.iter().flat_map(|s| &s.findings))
    });
    let severities: Vec<Severity> = merged
        .sources
        .iter()
        .flat_map(|s| &s.findings)
        .chain(sender_findings)
        .map(|f| f.severity)
        .collect();
    for (name, count) in &mut merged.summary {
        *count = merged
            .sources
            .iter()
            .filter(|s| s.status.as_str() == name)
            .count() as u64;
    }
    for severity in Severity::ALL {
        merged.alerts.insert(
            severity.as_str().to_owned(),
            severities.iter().filter(|s| **s == severity).count() as u64,
        );
    }
    merged
}

/// One full check, small enough to keep two weeks of: the totals, and only the sources that were
/// not healthy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub checked_at: DateTime<Utc>,
    pub duration_seconds: Option<i64>,
    pub summary: BTreeMap<String, u64>,
    pub alerts: BTreeMap<String, u64>,
    pub open: BTreeMap<String, u64>,
    pub sources: BTreeMap<String, Status>,
    pub sources_checked: usize,
    pub feeds: BTreeMap<String, serde_json::Value>,
}

pub fn run_summary(
    report: &Report,
    findings: &BTreeMap<String, Tracked>,
    now: DateTime<Utc>,
    duration_seconds: Option<i64>,
) -> RunSummary {
    RunSummary {
        checked_at: report.checked_at.unwrap_or(now),
        duration_seconds,
        summary: report.summary.clone(),
        alerts: report.alerts.clone(),
        open: Severity::ALL
            .iter()
            .map(|s| {
                let count = findings
                    .values()
                    .filter(|f| f.status == State::Open && f.severity == *s)
                    .count();
                (s.as_str().to_owned(), count as u64)
            })
            .collect(),
        sources: report
            .sources
            .iter()
            .filter(|s| s.status != Status::Healthy)
            .map(|s| (s.source_id.clone(), s.status))
            .collect(),
        sources_checked: report.sources.len(),
        feeds: report
            .senders
            .iter()
            .flat_map(|c| &c.feeds)
            .map(|f| {
                (
                    f.feed_id.clone(),
                    serde_json::json!({"status": f.status, "counts": f.extra.get("counts")}),
                )
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::SourceHealth;

    fn source(id: &str, status: Status, findings: Vec<Finding>) -> SourceHealth {
        SourceHealth {
            source_id: id.to_owned(),
            backend: "b".to_owned(),
            status,
            severity: None,
            score: 0,
            query_scope: String::new(),
            query: String::new(),
            lookback_minutes: 60,
            sample_count: 0,
            min_sample: 20,
            missing_fields: Vec::new(),
            dependent_hunts: vec!["h".to_owned()],
            unverified_fields: Vec::new(),
            findings,
            errors: Vec::new(),
            dependent_hunt_refs: Vec::new(),
            last_seen: None,
            per_hour: None,
            last_received: None,
            event_lag_minutes: None,
            kind: "event".to_owned(),
            pipe: None,
            pipe_alive: None,
            checked_at: None,
        }
    }

    fn found(rule: &str, severity: Severity) -> Finding {
        Finding {
            id: rule.to_owned(),
            rule: rule.to_owned(),
            severity,
            score: 1,
            score_breakdown: None,
            message: String::new(),
            fields: Vec::new(),
        }
    }

    fn report(sources: Vec<SourceHealth>) -> Report {
        Report {
            sources,
            ..Report::default()
        }
    }

    fn tracking() -> Tracking {
        Tracking {
            threshold: Severity::Warning,
            reminder: TimeDelta::hours(24),
        }
    }

    #[test]
    fn a_query_error_opens_on_its_second_run_and_one_clean_run_closes_it() {
        let now = Utc::now();
        let failing = report(vec![source(
            "s",
            Status::QueryError,
            vec![found(rules::QUERY_ERROR, Severity::Warning)],
        )]);
        let (first, t) = update(&BTreeMap::new(), &failing, tracking(), Scope::Full, now);
        assert!(t.opened.is_empty());
        assert_eq!(first[rules::QUERY_ERROR].status, State::Pending);
        let (second, t) = update(&first, &failing, tracking(), Scope::Full, now);
        assert_eq!(t.opened.len(), 1);
        let (third, t) = update(
            &second,
            &report(vec![source("s", Status::Healthy, vec![])]),
            tracking(),
            Scope::Full,
            now,
        );
        assert!(third.is_empty());
        assert_eq!(t.resolved.len(), 1);
    }

    #[test]
    fn a_finding_needs_two_clean_runs_unless_rechecked_and_a_failed_query_is_no_news() {
        let now = Utc::now();
        let missing = report(vec![source(
            "s",
            Status::NoData,
            vec![found(rules::NO_DATA, Severity::Critical)],
        )]);
        let (open, _) = update(&BTreeMap::new(), &missing, tracking(), Scope::Full, now);
        let clean = report(vec![source("s", Status::Healthy, vec![])]);
        let (once, t) = update(&open, &clean, tracking(), Scope::Full, now);
        assert!(t.resolved.is_empty());
        assert_eq!(once[rules::NO_DATA].clean_runs, 1);
        assert_eq!(
            update(&open, &clean, tracking(), Scope::Recheck, now)
                .1
                .resolved
                .len(),
            1
        );
        let failed = report(vec![source("s", Status::QueryError, vec![])]);
        assert_eq!(update(&open, &failed, tracking(), Scope::Full, now).0, open);
        let (gone, t) = update(&open, &report(vec![]), tracking(), Scope::Full, now);
        assert!(gone.is_empty());
        assert_eq!(
            t.resolved[0].resolved_reason.as_deref(),
            Some("source no longer checked")
        );
    }

    #[test]
    fn info_findings_are_not_tracked_and_critical_ones_are_reminded() {
        let now = Utc::now();
        let info = report(vec![source(
            "s",
            Status::NoData,
            vec![found(rules::NO_DATA, Severity::Info)],
        )]);
        assert!(
            update(&BTreeMap::new(), &info, tracking(), Scope::Full, now)
                .0
                .is_empty()
        );
        let critical = report(vec![source(
            "s",
            Status::NoData,
            vec![found(rules::NO_DATA, Severity::Critical)],
        )]);
        let (open, _) = update(&BTreeMap::new(), &critical, tracking(), Scope::Full, now);
        let later = now + TimeDelta::hours(25);
        assert_eq!(
            update(&open, &critical, tracking(), Scope::Full, later)
                .1
                .reminders
                .len(),
            1
        );
    }
}
