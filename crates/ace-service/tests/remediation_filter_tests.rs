// PLAN.md 5.16 & issue #64: the alert list's Remediation column and filter, ace3's b8b921e7,
// bedc57e3, 99b48d1f and d73567ff. Both the column (`queue.remediation_coverage`) and the filter
// (`queue.remediation_coverage_states`) read persisted values produced by `assemble_coverage`, and
// every case here runs through both.

use crate::common::*;
use ace_results::types::email::DeliveryReason;
use ace_service::filters::REMEDIATION_STATES;

const ANY: &str = "Any";

/// One of ACE's remediations of a target.
#[derive(Debug, Clone)]
struct Ace {
    remediator: &'static str,
    action: &'static str,
    status: &'static str,
    result: Option<&'static str>,
}

fn removal(result: &'static str) -> Ace {
    Ace {
        remediator: "email_remediator",
        action: "remove",
        status: "COMPLETED",
        result: Some(result),
    }
}

fn removed() -> Ace {
    removal("SUCCESS")
}

fn in_flight(action: &'static str, status: &'static str) -> Ace {
    Ace {
        action,
        status,
        result: None,
        ..removed()
    }
}

impl Ace {
    fn by(self, remediator: &'static str) -> Ace {
        Ace { remediator, ..self }
    }
}

/// One of the alert's remediation checks, of one recipient's delivery.
#[derive(Debug, Clone)]
struct Check {
    who: &'static str,
    probe: &'static str,
    status: &'static str,
    result: Option<&'static str>,
    message: Option<String>,
    events: bool,
}

fn watching(who: &'static str) -> Check {
    Check {
        who,
        probe: "fake_probe",
        status: "NEW",
        result: None,
        message: None,
        events: false,
    }
}

fn finished(who: &'static str, result: &'static str) -> Check {
    Check {
        status: "COMPLETED",
        result: Some(result),
        ..watching(who)
    }
}

fn confirmed(who: &'static str) -> Check {
    Check {
        events: true,
        ..finished(who, "CONFIRMED")
    }
}

fn superseded(who: &'static str, message: String) -> Check {
    Check {
        message: Some(message),
        ..finished(who, "SUPERSEDED")
    }
}

impl Check {
    fn by(self, probe: &'static str) -> Check {
        Check { probe, ..self }
    }

    fn status(self, status: &'static str) -> Check {
        Check { status, ..self }
    }
}

/// An alert's email targets and the rows behind its Remediation column: ace3's `_scenario`.
#[derive(Debug, Clone)]
struct Scenario {
    targets: Vec<&'static str>,
    ace: Vec<(&'static str, Vec<Ace>)>,
    checks: Vec<Check>,
    undelivered: Vec<(&'static str, DeliveryReason)>,
}

impl Default for Scenario {
    fn default() -> Self {
        Scenario {
            targets: vec!["alice", "bob"],
            ace: Vec::new(),
            checks: Vec::new(),
            undelivered: Vec::new(),
        }
    }
}

fn targets(targets: &[&'static str]) -> Scenario {
    Scenario {
        targets: targets.to_vec(),
        ..Scenario::default()
    }
}

impl Scenario {
    fn ace(mut self, who: &'static str, rows: Vec<Ace>) -> Scenario {
        self.ace.push((who, rows));
        self
    }

    fn check(mut self, check: Check) -> Scenario {
        self.checks.push(check);
        self
    }

    fn undelivered(mut self, who: &'static str, reason: DeliveryReason) -> Scenario {
        self.undelivered.push((who, reason));
        self
    }

    /// Only the source's rows: what the filter means by naming one. A probe's SUPERSEDED row
    /// isn't one of them, since it records another source's confirmation (d73567ff).
    fn seen_by(&self, source: &str) -> Scenario {
        if source == ANY {
            return self.clone();
        }
        Scenario {
            ace: self
                .ace
                .iter()
                .map(|(who, rows)| {
                    (
                        *who,
                        rows.iter()
                            .filter(|row| row.remediator == source)
                            .cloned()
                            .collect(),
                    )
                })
                .collect(),
            checks: self
                .checks
                .iter()
                .filter(|c| c.probe == source && c.result != Some("SUPERSEDED"))
                .cloned()
                .collect(),
            ..self.clone()
        }
    }
}

const RECIPIENTS: &[&str] = &["alice", "bob", "carol", "dl", "zoë"];

/// A recipient's delivery of scenario `n`'s message, so scenarios in one database share no value
/// (ACE's remediations of a value show on every alert that has it).
fn value(n: usize, who: &str) -> String {
    if who == "zoë" {
        format!("<msg-ü-{n}@example.com>|zoë@example.com")
    } else {
        format!("<msg-{n}@example.com>|{who}@example.com")
    }
}

fn events() -> Value {
    json!([{
        "source": "Fake Source", "event_type": "auto_remediated",
        "timestamp": "2026-05-13T12:00:00Z", "description": "Auto-Remediated",
        "target": "alice@example.com"
    }])
}

/// The scenario's coverage as the column computes it from rows in hand: ace3's `_assemble`.
fn assemble(n: usize, scenario: &Scenario) -> ace_service::Coverage {
    let rows = scenario
        .ace
        .iter()
        .map(|(who, rows)| {
            (
                value(n, who),
                rows.iter()
                    .map(|row| ace_service::CoverageRemediation {
                        action: Some(row.action.to_owned()),
                        status: row.status.to_owned(),
                        result: row.result.map(str::to_owned),
                    })
                    .collect(),
            )
        })
        .collect();
    let checks: Vec<ace_service::CoverageCheck> = scenario
        .checks
        .iter()
        .map(|c| ace_service::CoverageCheck {
            value: value(n, c.who),
            handler: c.probe.to_owned(),
            status: c.status.to_owned(),
            result: c.result.map(str::to_owned),
            result_message: c.message.clone(),
            events: c.events.then(events),
        })
        .collect();
    ace_service::assemble_coverage(
        scenario.targets.iter().map(|who| value(n, who)).collect(),
        &rows,
        &checks,
        scenario
            .undelivered
            .iter()
            .map(|(who, reason)| (value(n, who), *reason))
            .collect(),
    )
}

/// The scenario as an alert, with its rows: ace3's `insert_alert_with_email_targets`.
async fn insert(db: &Db, n: usize, scenario: &Scenario) -> Uuid {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    for who in &scenario.targets {
        let mut observable = NewObservable::new(ObservableKind::EmailDelivery, value(n, who));
        if let Some((_, reason)) = scenario.undelivered.iter().find(|(w, _)| w == who) {
            observable
                .tags
                .push(reason.tag().expect("a delivery tag").to_owned());
        }
        tree::upsert_observable(&mut tx, root.id, &observable)
            .await
            .expect("adds");
    }
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    for (who, rows) in &scenario.ace {
        for row in rows {
            sqlx::query(
                "INSERT INTO queue.actions
                   (kind, handler, observable_type, observable_value, action, status, result)
                 VALUES ('remediation', $1, 'email_delivery', $2, $3, $4, $5)",
            )
            .bind(row.remediator)
            .bind(value(n, who))
            .bind(row.action)
            .bind(row.status)
            .bind(row.result)
            .execute(db.pool())
            .await
            .expect("a remediation");
        }
    }
    for check in &scenario.checks {
        checked(db, root.id, &value(n, check.who), check, "email_delivery").await;
    }
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[root.id])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    root.id
}

async fn checked(db: &Db, root: Uuid, value: &str, check: &Check, kind: &str) {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions
           (kind, handler, observable_type, observable_value, status, result, result_message, events)
         VALUES ('remediation_check', $1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(check.probe)
    .bind(kind)
    .bind(value)
    .bind(check.status)
    .bind(check.result)
    .bind(check.message.as_deref())
    .bind(check.events.then(events))
    .fetch_one(db.pool())
    .await
    .expect("a check");
    sqlx::query("INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)")
        .bind(id)
        .bind(root)
        .execute(db.pool())
        .await
        .expect("attaches");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[root])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
}

/// The alert's state as the alert list's Remediation filter decides it: the one state whose filter
/// lists the alert, each state's inverse listing it exactly when the state doesn't.
async fn sql_state(db: &Db, alert: Uuid, source: &str) -> String {
    let service = service(db);
    let actor = admin(db).await;
    let mut states = Vec::new();
    for state in REMEDIATION_STATES {
        let mut listed = [false; 2];
        for (at, inverted) in [false, true].into_iter().enumerate() {
            let query = AlertQuery {
                filters: vec![remediation(inverted, &[(source, *state)])],
                ..AlertQuery::default()
            };
            let page = service
                .alerts(&actor, &query, Some(1000), None)
                .await
                .expect("lists");
            assert!(page.next.is_none(), "one page holds them all");
            listed[at] = page.alerts.iter().any(|row| row.id == alert);
        }
        assert_ne!(listed[0], listed[1], "{state}: inverted is the complement");
        if listed[0] {
            states.push(*state);
        }
    }
    assert_eq!(states.len(), 1, "one state: {states:?}");
    states[0].to_owned()
}

/// The alerts' states as the column reads them, a page of them at once.
async fn column_states(db: &Db, alerts: &[Uuid]) -> BTreeMap<Uuid, &'static str> {
    service(db)
        .remediation_coverage(&admin(db).await, alerts)
        .await
        .expect("reads")
        .iter()
        .map(|(alert, coverage)| (*alert, coverage.filter_value()))
        .collect()
}

use std::collections::BTreeMap;

/// Another alert, whose probes confirmed every value of every scenario. The SQL reads one alert of
/// many, so a part of it that stopped reading only that alert's rows reads this one's too and
/// changes the answer (bedc57e3).
async fn decoy(db: &Db, scenarios: usize) -> Uuid {
    let mut checks = Vec::new();
    for n in 0..scenarios {
        for who in RECIPIENTS {
            for probe in ["fake_probe", "other_probe"] {
                checks.push((n, confirmed(who).by(probe)));
            }
        }
    }
    let decoy = insert(db, usize::MAX, &targets(&[])).await;
    for (n, check) in &checks {
        checked(db, decoy, &value(*n, check.who), check, "email_delivery").await;
    }
    decoy
}

/// ace3's `SCENARIOS`, but its two of a removal that completed without a result, which
/// `queue.actions` refuses (`actions_completed_has_a_result`).
fn scenarios() -> Vec<(&'static str, Scenario, &'static str)> {
    use DeliveryReason::{Expanded, Forwarded, NotJournaled};
    let unknown = || "???".to_owned();
    vec![
        ("no_targets", targets(&[]), "none"),
        ("no_activity", Scenario::default(), "none"),
        (
            "ace_success",
            Scenario::default()
                .ace("alice", vec![removed()])
                .ace("bob", vec![removed()]),
            "remediated",
        ),
        (
            "restored_after_removal",
            targets(&["alice"]).ace(
                "alice",
                vec![
                    removed(),
                    Ace {
                        action: "restore",
                        ..removed()
                    },
                ],
            ),
            "not_remediated",
        ),
        (
            "removed_after_failure",
            targets(&["alice"]).ace("alice", vec![removal("FAILED"), removed()]),
            "remediated",
        ),
        (
            "confirmed_and_watching",
            Scenario::default()
                .check(confirmed("alice"))
                .check(watching("bob")),
            "partial",
        ),
        (
            "ace_failed",
            Scenario::default()
                .ace("alice", vec![removal("FAILED")])
                .ace("bob", vec![removed()]),
            "failed",
        ),
        (
            "ace_error",
            Scenario::default().ace("alice", vec![removal("ERROR")]),
            "failed",
        ),
        (
            "ace_failed_but_vendor_confirmed",
            Scenario::default()
                .ace("alice", vec![removal("FAILED")])
                .ace("bob", vec![removed()])
                .check(confirmed("alice")),
            "remediated",
        ),
        (
            "not_found",
            targets(&["alice"]).ace("alice", vec![removal("NOT_FOUND")]),
            "not_in_mailbox",
        ),
        (
            "not_found_while_watching",
            targets(&["alice"])
                .ace("alice", vec![removal("NOT_FOUND")])
                .check(watching("alice")),
            "not_in_mailbox",
        ),
        (
            "not_found_then_vendor_confirmed",
            targets(&["alice"])
                .ace("alice", vec![removal("NOT_FOUND")])
                .check(confirmed("alice")),
            "remediated",
        ),
        (
            "not_found_and_removed",
            Scenario::default()
                .ace("alice", vec![removal("NOT_FOUND")])
                .ace("bob", vec![removed()]),
            "remediated",
        ),
        (
            "not_found_removed_and_watching",
            targets(&["alice", "bob", "carol"])
                .ace("alice", vec![removal("NOT_FOUND")])
                .ace("bob", vec![removed()])
                .check(watching("carol")),
            "partial",
        ),
        (
            "not_found_and_watching",
            Scenario::default()
                .ace("alice", vec![removal("NOT_FOUND")])
                .check(watching("bob")),
            "not_in_mailbox",
        ),
        (
            "probes_watching",
            Scenario::default()
                .check(watching("alice"))
                .check(watching("bob").status("IN_PROGRESS")),
            "watching",
        ),
        (
            "removal_in_flight",
            Scenario::default()
                .ace("alice", vec![in_flight("remove", "IN_PROGRESS")])
                .check(watching("bob").status("IN_PROGRESS")),
            "remediating",
        ),
        (
            "restore_in_flight",
            targets(&["alice"]).ace("alice", vec![in_flight("restore", "NEW")]),
            "watching",
        ),
        (
            "probes_finished_unconfirmed",
            Scenario::default()
                .check(finished("alice", "EXPIRED"))
                .check(finished("bob", "NOT_FOUND")),
            "not_remediated",
        ),
        (
            "superseded",
            Scenario::default()
                .check(superseded("alice", unknown()))
                .check(superseded("bob", unknown())),
            "remediated",
        ),
        (
            "removal_cancelled",
            targets(&["alice"]).ace("alice", vec![removal("CANCELLED")]),
            "not_remediated",
        ),
        (
            "check_only_target_confirmed",
            targets(&["alice"]).check(confirmed("bob")),
            "partial",
        ),
        (
            "check_only_target_watching",
            targets(&[]).check(watching("bob")),
            "watching",
        ),
        (
            "check_only_target_confirmed_by_a_sibling",
            targets(&[])
                .check(finished("bob", "EXPIRED"))
                .check(confirmed("bob")),
            "remediated",
        ),
        (
            "check_only_target_beside_a_removed_one",
            targets(&["alice"])
                .ace("alice", vec![removed()])
                .check(finished("bob", "EXPIRED")),
            "partial",
        ),
        (
            "non_ascii_value",
            targets(&["zoë"]).check(confirmed("zoë")),
            "remediated",
        ),
        (
            "distribution_list_failure_left_out",
            targets(&["alice", "dl"])
                .ace("alice", vec![removed()])
                .ace("dl", vec![removal("FAILED")])
                .undelivered("dl", Expanded),
            "remediated",
        ),
        (
            "unjournaled_failure_still_fails",
            targets(&["alice", "dl"])
                .ace("alice", vec![removed()])
                .ace("dl", vec![removal("FAILED")])
                .undelivered("dl", NotJournaled),
            "failed",
        ),
        (
            "forwarded_error_still_fails",
            targets(&["alice", "dl"])
                .ace("alice", vec![removed()])
                .ace("dl", vec![removal("ERROR")])
                .undelivered("dl", Forwarded),
            "failed",
        ),
        (
            "undelivered_address_still_counts_while_pending",
            targets(&["alice", "dl"])
                .ace("alice", vec![removed()])
                .ace("dl", vec![in_flight("remove", "IN_PROGRESS")])
                .undelivered("dl", Forwarded),
            "partial",
        ),
        (
            "undelivered_address_still_counts_while_a_probe_watches",
            targets(&["alice", "dl"])
                .ace("alice", vec![removed()])
                .ace("dl", vec![removal("FAILED")])
                .check(watching("dl"))
                .undelivered("dl", Expanded),
            "failed",
        ),
        (
            "superseded_after_the_journal_left_it_out",
            targets(&["alice", "dl"])
                .ace("dl", vec![removal("FAILED")])
                .check(superseded("dl", unknown()))
                .undelivered("dl", Expanded),
            "none",
        ),
    ]
}

/// ace3's `test_filter_value`, and its `test_scenarios_cover_every_filter_value`.
#[test]
fn the_column_gives_each_scenario_ace3_s_state() {
    let mut seen = BTreeSet::new();
    for (n, (name, scenario, expected)) in scenarios().into_iter().enumerate() {
        assert_eq!(assemble(n, &scenario).filter_value(), expected, "{name}");
        seen.insert(expected);
    }
    assert_eq!(seen, REMEDIATION_STATES.iter().copied().collect());
}

/// ace3's `test_the_filter_agrees_with_the_column`: each scenario's alert, beside the others and a
/// decoy, has the same state in the column, read for the whole page at once, and in the filter.
#[tokio::test]
async fn the_filter_agrees_with_the_column() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let scenarios = scenarios();
    decoy(db, scenarios.len()).await;
    let mut alerts = Vec::new();
    for (n, (_, scenario, _)) in scenarios.iter().enumerate() {
        alerts.push(insert(db, n, scenario).await);
    }
    let column = column_states(db, &alerts).await;
    for ((name, _, expected), alert) in scenarios.iter().zip(&alerts) {
        assert_eq!(
            (column[alert], sql_state(db, *alert, ANY).await.as_str()),
            (*expected, *expected),
            "{name}"
        );
    }
}

/// ace3's `test_the_filter_agrees_with_the_column_for_one_source`: naming a source is the rule over
/// that source's rows alone.
#[tokio::test]
async fn the_filter_agrees_with_the_column_for_one_source() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let scenarios = scenarios();
    decoy(db, scenarios.len()).await;
    for (n, (name, scenario, _)) in scenarios.iter().enumerate() {
        let alert = insert(db, n, scenario).await;
        for source in ["email_remediator", "fake_probe"] {
            assert_eq!(
                sql_state(db, alert, source).await,
                assemble(n, &scenario.seen_by(source)).filter_value(),
                "{name} from {source}"
            );
        }
    }
}

/// ace3's `MIXED_SOURCES`: ACE's removal of alice failed and a probe confirmed it; another
/// remediator removed bob, whom another probe is still watching.
#[tokio::test]
async fn a_source_reads_only_its_own_rows() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    decoy(db, 1).await;
    let mixed = Scenario::default()
        .ace("alice", vec![removal("FAILED")])
        .ace("bob", vec![removed().by("other_remediator")])
        .check(confirmed("alice"))
        .check(watching("bob").by("other_probe"));
    let alert = insert(db, 0, &mixed).await;
    for (source, expected) in [
        (ANY, "remediated"),
        ("email_remediator", "failed"),
        ("other_remediator", "partial"),
        ("fake_probe", "partial"),
        ("other_probe", "watching"),
        ("nobody", "none"),
    ] {
        assert_eq!(
            assemble(0, &mixed.seen_by(source)).filter_value(),
            expected,
            "the column's rule from {source}"
        );
        assert_eq!(sql_state(db, alert, source).await, expected, "{source}");
    }
}

/// d73567ff: a probe still watching a target when another source confirms it is finalized
/// SUPERSEDED, and that row records the other source's result, not anything the probe did.
#[tokio::test]
async fn a_source_is_not_credited_with_what_superseded_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    decoy(db, 3).await;
    let by_fake_probe = || ace_core::actions::probe_supersede_reason("fake_probe", None);
    let cases = [
        (
            "by_a_sibling_probe",
            targets(&["alice"])
                .check(confirmed("alice"))
                .check(superseded("alice", by_fake_probe()).by("other_probe")),
            vec![
                (ANY, "remediated"),
                ("fake_probe", "remediated"),
                ("other_probe", "none"),
            ],
        ),
        (
            "by_ace",
            targets(&["alice"])
                .ace("alice", vec![removed()])
                .check(superseded(
                    "alice",
                    ace_core::actions::ace_supersede_reason(7, None),
                )),
            vec![
                (ANY, "remediated"),
                ("email_remediator", "remediated"),
                ("fake_probe", "none"),
            ],
        ),
        (
            // the other probe gave up on bob: on this alert that's a miss, not a partial remediation
            "beside_its_own_miss",
            Scenario::default()
                .check(confirmed("alice"))
                .check(superseded("alice", by_fake_probe()).by("other_probe"))
                .check(finished("bob", "EXPIRED").by("other_probe")),
            vec![
                (ANY, "partial"),
                ("fake_probe", "partial"),
                ("other_probe", "not_remediated"),
            ],
        ),
    ];
    for (n, (name, scenario, expected)) in cases.into_iter().enumerate() {
        let alert = insert(db, n, &scenario).await;
        for (source, state) in expected {
            assert_eq!(
                assemble(n, &scenario.seen_by(source)).filter_value(),
                state,
                "{name}: the column's rule from {source}"
            );
            assert_eq!(
                sql_state(db, alert, source).await,
                state,
                "{name} from {source}"
            );
        }
    }
}

/// ace3's `test_the_filter_reads_only_the_alerts_own_checks_and_tags`: ACE's rows are the value's
/// and show on every alert that has it; checks and the journal's delivery tags are the alert's.
#[tokio::test]
async fn the_filter_reads_only_the_alerts_own_checks_and_tags() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let left_out = insert(
        db,
        0,
        &targets(&["dl"])
            .ace("dl", vec![removal("FAILED")])
            .undelivered("dl", DeliveryReason::Expanded)
            .check(confirmed("bob")),
    )
    .await;
    let other = insert(db, 0, &targets(&["bob", "dl"])).await;
    let column = column_states(db, &[left_out, other]).await;
    assert_eq!(column[&left_out], "remediated");
    assert_eq!(sql_state(db, left_out, ANY).await, "remediated");
    assert_eq!(column[&other], "failed");
    assert_eq!(sql_state(db, other, ANY).await, "failed");
}

/// ace3's `test_the_filter_ignores_other_observable_types`.
#[tokio::test]
async fn the_filter_ignores_other_observable_types() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alert = insert(db, 0, &targets(&["alice"])).await;
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'url_remediator', 'url', $1, 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .bind(value(0, "alice"))
    .execute(db.pool())
    .await
    .expect("a removal of a url");
    checked(db, alert, &value(0, "alice"), &confirmed("alice"), "url").await;
    let not_email = alert_of_fqdn(db).await;
    let column = column_states(db, &[alert, not_email]).await;
    for alert in [alert, not_email] {
        assert_eq!(
            (column[&alert], sql_state(db, alert, ANY).await.as_str()),
            ("none", "none")
        );
    }
}

async fn alert_of_fqdn(db: &Db) -> Uuid {
    let root = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    root
}

/// ace3's `test_a_check_only_target_never_takes_ace_rows`: alice is removed through the alert that
/// has her; the other only has a probe watching her, so for it she is still being watched. The
/// column says so too when both alerts are on one page, where ace3's gives the second alert the
/// first's rows.
#[tokio::test]
async fn a_check_only_target_never_takes_ace_rows() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let removing = insert(db, 0, &targets(&["alice"]).ace("alice", vec![removed()])).await;
    let watching = insert(db, 0, &targets(&[]).check(watching("alice"))).await;
    assert_eq!(sql_state(db, watching, ANY).await, "watching");
    let column = column_states(db, &[removing, watching]).await;
    assert_eq!(column[&removing], "remediated");
    assert_eq!(column[&watching], "watching");
}

fn remediation(inverted: bool, values: &[(&str, &str)]) -> FilterEntry {
    FilterEntry::new(
        "Remediation",
        inverted,
        values
            .iter()
            .map(|(source, state)| FilterValue::Pair((*source).to_owned(), (*state).to_owned()))
            .collect(),
    )
}

fn states(inverted: bool, states: &[&str]) -> Vec<FilterEntry> {
    let values: Vec<(&str, &str)> = states.iter().map(|state| (ANY, *state)).collect();
    vec![remediation(inverted, &values)]
}

/// ace3's `TestRemediationFilter`, through the alert list.
#[tokio::test]
async fn the_alert_list_filters_by_remediation_state() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let failed = insert(
        db,
        0,
        &targets(&["alice"]).ace("alice", vec![removal("FAILED")]),
    )
    .await;
    let remediated = insert(db, 0, &targets(&["bob"]).ace("bob", vec![removed()])).await;
    let watching = insert(db, 0, &targets(&["carol"]).check(watching("carol"))).await;
    // ACE removed it with another remediator
    let other = insert(
        db,
        1,
        &targets(&["alice"]).ace("alice", vec![removed().by("other")]),
    )
    .await;
    let no_email = alert_of_fqdn(db).await;
    let list = |filters: Vec<FilterEntry>| {
        let service = &service;
        let actor = &actor;
        async move { matching(service, actor, filters).await }
    };
    assert_eq!(list(states(false, &["failed"])).await, [failed]);
    assert_eq!(list(states(false, &["none"])).await, [no_email]);
    // the values of one entry are ORed
    assert_eq!(
        list(states(false, &["failed", "watching"])).await,
        sorted(vec![failed, watching])
    );
    // a source reads only its own rows
    assert_eq!(
        list(states(false, &["remediated"])).await,
        sorted(vec![remediated, other])
    );
    assert_eq!(
        list(vec![remediation(false, &[("other", "remediated")])]).await,
        [other]
    );
    assert_eq!(
        list(vec![remediation(false, &[("fake_probe", "watching")])]).await,
        [watching]
    );
    // to a probe, ACE's removals are no attempt at all
    assert!(
        list(vec![remediation(false, &[("fake_probe", "none")])])
            .await
            .contains(&remediated)
    );
    // pairs of different sources are ORed
    assert_eq!(
        list(vec![remediation(
            false,
            &[("other", "remediated"), ("fake_probe", "watching")]
        )])
        .await,
        sorted(vec![other, watching])
    );
    // an alert with rows from one pair's source is still 'none' to the other's
    assert_eq!(
        list(vec![remediation(
            false,
            &[("other", "failed"), ("fake_probe", "none")]
        )])
        .await,
        sorted(vec![failed, remediated, other, no_email])
    );
    // inverted is the exact complement: an alert with no email isn't a failed one
    assert_eq!(
        list(states(true, &["failed"])).await,
        sorted(vec![remediated, watching, other, no_email])
    );
    assert!(!list(states(true, &["none"])).await.contains(&no_email));
    // multiple 'none' sources ORed: matches alerts that are 'none' for at least one source
    let both_probes = insert(
        db,
        2,
        &targets(&["alice"])
            .check(self::watching("alice"))
            .check(confirmed("alice").by("other_probe")),
    )
    .await;
    assert_eq!(
        list(vec![remediation(
            false,
            &[("fake_probe", "none"), ("other_probe", "none")]
        )])
        .await,
        sorted(vec![failed, remediated, watching, other, no_email])
    );
    assert_eq!(
        list(vec![remediation(
            true,
            &[("fake_probe", "none"), ("other_probe", "none")]
        )])
        .await,
        [both_probes]
    );
    // 'none' combined with a non-'none' state on the same source
    assert_eq!(
        list(vec![remediation(false, &[(ANY, "none"), (ANY, "failed")])]).await,
        sorted(vec![failed, no_email])
    );
    assert_eq!(
        list(vec![remediation(true, &[(ANY, "none"), (ANY, "failed")])]).await,
        sorted(vec![remediated, watching, other, both_probes])
    );
}

/// Issue #64: `Service::remediation_coverage` reads ONLY from `queue.remediation_coverage`
/// without falling back to recomputing from `queue.actions`, and surfaces corrupted persisted
/// JSON as a database decode error.
#[tokio::test]
async fn remediation_coverage_reads_persisted_row_without_recomputing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;

    let alert = insert(db, 0, &targets(&["alice"]).ace("alice", vec![removed()])).await;

    // Delete the underlying queue.actions row via raw SQL without refreshing coverage.
    // Reading coverage must still return the persisted `remediated` row (no recompute fallback).
    sqlx::query("DELETE FROM queue.actions")
        .execute(db.pool())
        .await
        .expect("deletes raw action");
    let cov = service
        .remediation_coverage(&actor, &[alert])
        .await
        .expect("reads persisted coverage");
    assert_eq!(cov[&alert].state(), CoverageState::Remediated);
    assert_eq!(cov[&alert].filter_value(), "remediated");

    // Corrupted JSON in queue.remediation_coverage returns DbError::Decode.
    sqlx::query("UPDATE queue.remediation_coverage SET coverage = '\"not-an-object\"'::jsonb WHERE root_id = $1")
        .bind(alert)
        .execute(db.pool())
        .await
        .expect("corrupts coverage json");
    let err = service
        .remediation_coverage(&actor, &[alert])
        .await
        .expect_err("corrupted coverage must fail");
    assert!(
        matches!(
            err,
            ServiceError::Orchestrator(OrchestratorError::Db(ace_core::DbError::Decode(_)))
        ),
        "expected Decode error, got {err:?}"
    );
}

/// The state comes from remediations, which `remediation:read` reads, as the event page's coverage
/// badges need it: a viewer without it can list alerts but not filter them by it.
#[tokio::test]
async fn filtering_by_remediation_needs_remediation_read() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = UserId(Uuid::from_u128(0x5E));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    let reader = user(reader);
    let alert = insert(db, 0, &targets(&["alice"]).ace("alice", vec![removed()])).await;
    assert_eq!(matching(&service, &reader, Vec::new()).await, [alert]);
    for inverted in [false, true] {
        let query = AlertQuery {
            filters: states(inverted, &["remediated"]),
            ..AlertQuery::default()
        };
        assert!(matches!(
            service.alerts(&reader, &query, None, None).await,
            Err(ServiceError::PermissionDenied { .. })
        ));
    }
    grant(
        db,
        &Holder::User(UserId(Uuid::from_u128(0x5E))),
        "remediation",
        "read",
        Effect::Allow,
    )
    .await;
    assert_eq!(
        matching(&service, &reader, states(false, &["remediated"])).await,
        [alert]
    );
}

/// ace3's `test_remediation_values_are_source_state_pairs`, of the screen and of a share link.
#[test]
fn a_value_is_a_source_and_a_state() {
    assert_eq!(
        filter_model::check(
            FilterScreen::Alerts,
            &[remediation(
                false,
                &[("any", "Failed"), (" defender_probe ", "not_in_mailbox")]
            )]
        )
        .expect("checks"),
        [remediation(
            false,
            &[("Any", "failed"), ("defender_probe", "not_in_mailbox")]
        )]
    );
    for bad in [
        text("Remediation", false, &["failed"]),
        remediation(false, &[("Any", "gone")]),
        remediation(false, &[("", "failed")]),
        remediation(false, &[(" ", "failed")]),
    ] {
        assert!(
            matches!(
                filter_model::check(FilterScreen::Alerts, std::slice::from_ref(&bad)),
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }
    let entries = [remediation(
        true,
        &[("Any", "not_in_mailbox"), ("defender_probe", "partial")],
    )];
    let link = filter_model::encode(FilterScreen::Alerts, &entries).expect("encodes");
    assert_eq!(
        link,
        ["!remediation:Any:not_in_mailbox,defender_probe:partial"]
    );
    assert_eq!(
        filter_model::decode(FilterScreen::Alerts, &link, true).expect("decodes"),
        (entries.to_vec(), Vec::new())
    );
    // a link names the source: remediation:failed is the search box's shorthand, not a link's
    assert!(
        filter_model::decode(
            FilterScreen::Alerts,
            &["remediation:failed".to_owned()],
            true
        )
        .is_err()
    );
}

/// ace3's `test_syntax.py` cases: the search box takes `remediation:<state>` for every source and
/// `remediation:<source>:<state>` for one, split at the last colon.
#[test]
fn the_search_box_takes_a_state_or_a_source_and_a_state() {
    use ace_service::search::syntax;
    let parsed = syntax::parse("remediation:Failed,email_remediator:watching -remediation:none");
    assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
    assert_eq!(
        parsed.filters,
        [
            remediation(
                false,
                &[("Any", "failed"), ("email_remediator", "watching")]
            ),
            remediation(true, &[("Any", "none")]),
        ]
    );
    let parsed = syntax::parse("remediation:gone remediation:any:partial");
    assert_eq!(parsed.filters, [remediation(false, &[("Any", "partial")])]);
    assert_eq!(parsed.errors.len(), 1, "{:?}", parsed.errors);
    assert!(parsed.errors[0].contains("gone"), "{:?}", parsed.errors);
}
