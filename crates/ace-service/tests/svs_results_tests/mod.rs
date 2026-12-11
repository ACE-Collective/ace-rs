//! PLAN.md 7.10 batch 5, part 5b: ace3's tests/saq/svs/test_results.py (38) and test_run_filters.py (3),
//! each test named for the ace3 case it ports, then the lists, feeds, comments, preconditions and
//! permissions ace3's router tests cover (`tests/aceapi_v2/svs/`), whose HTTP halves are `ace-api`'s.
//!
//! What differs in how they're set up: ace3's `overlapping_runs` fixture lets several runs hold one test
//! host, and here each run gets a test host of its own, since one run per host is the rule (5a). An
//! attribution is a row of `svs.attributions` on a real alert's detection, inserted directly: batch 6's
//! attribution writes them. A hunt is what the hunter recorded of its file (`hunts.hunts.svs`), and a
//! YARA rule is a signature of the current ruleset's row.
//!
//! `test_what_fired_only_in_the_cleanup`'s last assertion reads a review's blockers, which batch 7b
//! brought. The log records ace3's cases read with `caplog` are checked on the `ComputedResult` the log
//! lines are written from; the records themselves are batch 9's logging contract
//! (`svs_attribution_tests::association::review::logging`).

use crate::common::*;
use ace_service::{
    ComputedResult, Expectation, ExpectationQuery, ExpectationState, IgnoreQuery,
    ObservationSource, Precondition, Registration, Run, RunQuery, SvsFeed, TargetSpec,
};
use chrono::{DateTime, TimeDelta, Utc};
use std::sync::atomic::{AtomicU32, Ordering};

const GUID: &str = "aaaaaaaa-1111-4111-8111-111111111111";
const OTHER_GUID: &str = "bbbbbbbb-2222-4222-8222-222222222222";
const MULTI: &str = "eeeeeeee-5555-4555-8555-555555555555";
const HUNT: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const YARA: &str = "22222222-bbbb-4bbb-8bbb-222222222222";
const NOISE: &str = "33333333-cccc-4ccc-8ccc-333333333333";
const OTHER: &str = "44444444-dddd-4ddd-8ddd-444444444444";
const NEVER: &str = "55555555-eeee-4eee-8eee-555555555555";

/// The tests' "now".
fn t0() -> DateTime<Utc> {
    "2026-10-14T12:00:00Z".parse().expect("a time")
}

fn minutes(n: i64) -> TimeDelta {
    TimeDelta::minutes(n)
}

fn hours(n: i64) -> TimeDelta {
    TimeDelta::hours(n)
}

fn timers() -> Actor {
    component("scheduler:svs_run_timers")
}

pub(crate) async fn catalog_test(db: &Db, guid: &str, technique: &str, platforms: &[&str]) {
    let platforms: Vec<String> = platforms.iter().map(|p| (*p).to_owned()).collect();
    sqlx::query(
        "INSERT INTO svs.catalog_tests
             (guid, repository, technique, name, platforms, test, content_hash, commit, path)
         VALUES ($1::uuid, 'atomic-red-team', $2, 'a test of ' || $2, $3, '{}', repeat('0', 64),
                 repeat('a', 40), 'atomics/' || $2 || '/' || $2 || '.yaml')
         ON CONFLICT (guid) DO NOTHING",
    )
    .bind(guid)
    .bind(technique)
    .bind(platforms)
    .execute(db.pool())
    .await
    .expect("adds a catalog test");
}

pub(crate) struct Fx {
    pub(super) service: Service,
    pub(super) admin: Actor,
    hosts: AtomicU32,
    prefix: &'static str,
    _cache: tempfile::TempDir,
}

/// test_results.py's `setup`: two catalog tests, and a service whose changed-since pages hold
/// nothing back.
async fn fixture(db: &Db) -> Fx {
    let fx = fixture_named(db, "host").await;
    catalog_test(db, GUID, "T1059.001", &["windows"]).await;
    catalog_test(db, OTHER_GUID, "T1105", &["windows"]).await;
    fx
}

pub(crate) async fn fixture_named(db: &Db, prefix: &'static str) -> Fx {
    let (bucket, cache) = bucket(db).await;
    Fx {
        service: service(db)
            .with_bucket(bucket)
            .with_feed_settle(TimeDelta::zero()),
        admin: admin(db).await,
        hosts: AtomicU32::new(0),
        prefix,
        _cache: cache,
    }
}

/// `_multi_platform_test`: MULTI, a test of windows and linux.
async fn multi_platform_test(db: &Db) {
    catalog_test(db, MULTI, "T1003", &["windows", "linux"]).await;
}

impl Fx {
    /// A test host of its own for each run.
    pub(super) async fn host(&self, platform: &str) -> String {
        let name = format!(
            "{}-{}",
            self.prefix,
            self.hosts.fetch_add(1, Ordering::Relaxed)
        );
        self.service
            .create_test_host(&self.admin, &host_fields(&name, &[], Some(platform)))
            .await
            .expect("adds a test host");
        name
    }

    pub(super) async fn registered(
        &self,
        guid: &str,
        platform: &str,
        batch: Option<&str>,
        at: DateTime<Utc>,
    ) -> Run {
        let host = self.host(platform).await;
        self.service
            .register_svs_run(
                &self.admin,
                &Registration {
                    test_guid: guid.to_owned(),
                    targets: vec![TargetSpec::new(&host, None)],
                    launcher: "art".to_owned(),
                    batch_id: batch.map(str::to_owned),
                    extra: json!({}),
                },
                at,
            )
            .await
            .expect("registers")
    }

    /// conftest.py's `started_run`, on a platform.
    pub(super) async fn started_on(&self, guid: &str, platform: &str, at: DateTime<Utc>) -> Run {
        let run = self.registered(guid, platform, None, at).await;
        self.service
            .start_svs_run(&self.admin, run.uuid, at)
            .await
            .expect("starts")
    }

    /// `_run(ended=False)`: a run of the test started `ago` ago.
    async fn started(&self, guid: &str, ago: TimeDelta) -> Run {
        self.started_on(guid, "windows", t0() - ago).await
    }

    /// `_run()`: a run of the test started two hours ago and ended half an hour ago.
    pub(super) async fn run(&self, db: &Db, guid: &str) -> Run {
        let run = self.started(guid, hours(2)).await;
        ended(db, run.uuid, t0() - minutes(30)).await;
        self.reload(run.uuid).await
    }

    pub(super) async fn reload(&self, uuid: Uuid) -> Run {
        self.service
            .svs_run(&self.admin, uuid)
            .await
            .expect("reads the run")
            .run
    }

    pub(super) async fn compute(&self, run: &Run) -> ComputedResult {
        self.service
            .compute_svs_result(&timers(), run.uuid, t0())
            .await
            .expect("computes")
    }

    pub(super) async fn expect(
        &self,
        guid: &str,
        signature: &str,
        state: &str,
        platform: &str,
    ) -> Expectation {
        self.service
            .set_svs_expectation(
                &self.admin,
                guid,
                Some(platform),
                signature,
                state,
                None,
                None,
                Precondition::None,
                t0(),
            )
            .await
            .expect("decides")
    }

    pub(super) async fn ignore(&self, signature: &str, test: Option<&str>) {
        self.service
            .set_svs_ignore(&self.admin, signature, test, None, Precondition::None, t0())
            .await
            .expect("ignores");
    }
}

/// The run, ended at `at`, as the tests' fixtures have it: its state set, and nothing computed.
pub(crate) async fn ended(db: &Db, run: Uuid, at: DateTime<Utc>) {
    sqlx::query("UPDATE svs.runs SET state = 'ended', ended_at = $2 WHERE uuid = $1")
        .bind(run)
        .bind(at)
        .execute(db.pool())
        .await
        .expect("ends the run");
}

pub(crate) async fn run_row_id(db: &Db, run: Uuid) -> i64 {
    sqlx::query_scalar("SELECT id FROM svs.runs WHERE uuid = $1")
        .bind(run)
        .fetch_one(db.pool())
        .await
        .expect("the run")
}

/// An alert: a root a detection made one.
pub(crate) async fn new_alert(db: &Db, at: DateTime<Utc>) -> Uuid {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = $2 WHERE id = $1")
        .bind(root.id)
        .bind(at)
        .execute(db.pool())
        .await
        .expect("alerts");
    root.id
}

pub(crate) async fn detection(db: &Db, root: Uuid, signature: Option<&str>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO analysis.detections (root_id, description, signature_uuid, signature_family)
         VALUES ($1, 'a detection', $2, 'yara') RETURNING id",
    )
    .bind(root)
    .bind(signature)
    .fetch_one(db.pool())
    .await
    .expect("detects")
}

/// How `_attribute` attributes: by a marker, on time, to a new alert, unless said otherwise.
#[derive(Default)]
pub(crate) struct Attr {
    pub(super) alert: Option<Uuid>,
    pub(super) late: bool,
    pub(super) context: bool,
    pub(super) removed: bool,
    pub(super) event_time: Option<DateTime<Utc>>,
    pub(super) source: Option<&'static str>,
}

/// `_attribute`: one detection of an alert attributed to the run, as batch 6's attribution will
/// write it. The alert it's on.
pub(crate) async fn attribute(db: &Db, run: &Run, signature: &str, attr: Attr) -> Uuid {
    let alert = match attr.alert {
        Some(alert) => alert,
        None => new_alert(db, t0() - hours(1)).await,
    };
    let detection = detection(db, alert, Some(signature)).await;
    sqlx::query(
        "INSERT INTO svs.attributions
             (run_id, root_id, detection_id, confidence, late, event_time, event_time_source,
              source, actor, removed_at, removed_by)
         VALUES ((SELECT id FROM svs.runs WHERE uuid = $1), $2, $3,
                 $4::svs.attribution_confidence, $5, $6, $7, 'router',
                 '{\"kind\": \"internal\", \"id\": \"svs\"}',
                 CASE WHEN $8 THEN now() END,
                 CASE WHEN $8 THEN '{\"kind\": \"internal\", \"id\": \"svs\"}'::jsonb END)",
    )
    .bind(run.uuid)
    .bind(alert)
    .bind(detection)
    .bind(if attr.context { "context" } else { "marker" })
    .bind(attr.late)
    .bind(attr.event_time)
    .bind(attr.source)
    .bind(attr.removed)
    .execute(db.pool())
    .await
    .expect("attributes");
    alert
}

async fn fires(db: &Db, run: &Run, signature: &str) -> Uuid {
    attribute(db, run, signature, Attr::default()).await
}

/// `_statuses`: the run's result rows' live statuses, by signature.
pub(crate) async fn statuses(db: &Db, run: &Run) -> BTreeMap<String, Option<String>> {
    sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT signature_uuid, status FROM svs.run_results
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1)",
    )
    .bind(run.uuid)
    .fetch_all(db.pool())
    .await
    .expect("reads")
    .into_iter()
    .collect()
}

fn of(pairs: &[(&str, &str)]) -> BTreeMap<String, Option<String>> {
    pairs
        .iter()
        .map(|(signature, status)| ((*signature).to_owned(), Some((*status).to_owned())))
        .collect()
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    status: Option<String>,
    signature_family: Option<String>,
    signature_name: Option<String>,
    alert_count: i32,
    late_only: bool,
    context_only: bool,
    fallback_time: bool,
    content_hash: Option<String>,
    suppressing_root_id: Option<Uuid>,
    reviewed_status: Option<String>,
}

/// `_row`.
async fn row(db: &Db, run: &Run, signature: &str) -> Row {
    sqlx::query_as(
        "SELECT status, signature_family, signature_name, alert_count, late_only, context_only,
                fallback_time, content_hash, suppressing_root_id, reviewed_status
         FROM svs.run_results
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1) AND signature_uuid = $2",
    )
    .bind(run.uuid)
    .bind(signature)
    .fetch_one(db.pool())
    .await
    .expect("the row")
}

/// `_state`: (stale, generation, computed_generation, computed), or None for a run nothing marked.
async fn state(db: &Db, run: &Run) -> Option<(bool, i64, Option<i64>, bool)> {
    sqlx::query_as(
        "SELECT stale, generation, computed_generation, computed_at IS NOT NULL
         FROM svs.run_result_state
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1)",
    )
    .bind(run.uuid)
    .fetch_optional(db.pool())
    .await
    .expect("reads")
}

async fn is_stale(db: &Db, run: &Run) -> bool {
    state(db, run).await.is_some_and(|state| state.0)
}

/// How `_hunt` writes HUNT's file: a hunt that suppresses for a day and whose latency is an hour,
/// unless said otherwise.
struct Hunt {
    suppression: Option<TimeDelta>,
    grouped: bool,
    latency: TimeDelta,
}

impl Default for Hunt {
    fn default() -> Self {
        Hunt {
            suppression: Some(TimeDelta::days(1)),
            grouped: false,
            latency: hours(1),
        }
    }
}

fn hunt_hash() -> String {
    "c".repeat(64)
}

fn recorded(uuid: &str, name: &str, hunt: &Hunt) -> Value {
    json!({
        "uuid": uuid, "name": name, "enabled": true,
        "latency_seconds": hunt.latency.num_seconds(),
        "suppression_seconds": hunt.suppression.map(|span| span.num_seconds()),
        "per_group": hunt.grouped, "content_hash": hunt_hash(), "tags": [],
    })
}

/// What the hunter recorded of these hunt files (`hunts.hunts.svs`), which is all SVS reads of a hunt.
async fn hunts(f: &Fx, files: &[(&str, Value)]) {
    let rows: Vec<LoadedHuntRow> = files
        .iter()
        .map(|(path, svs)| LoadedHuntRow {
            svs: Some(serde_json::from_value(svs.clone()).expect("a recorded hunt")),
            ..loaded_hunt(path)
        })
        .collect();
    f.service
        .sync_hunts(&hunter(), "splunk", &rows)
        .await
        .expect("records the hunts");
}

/// `_hunt`.
async fn hunt(f: &Fx, hunt: Hunt) {
    hunts(
        f,
        &[("hunt.yaml", recorded(HUNT, "suspicious powershell", &hunt))],
    )
    .await;
}

/// `_suppressed_match`: the hunter's record that the hunt dropped a match during the run, for its
/// suppression, or with `dedup_key` as a duplicate. Batch 6's attribution writes these.
async fn suppressed_match(db: &Db, run: &Run, dedup_key: Option<&str>) {
    sqlx::query(
        "INSERT INTO svs.suppressed_matches (run_id, hunt_uuid, group_value, dedup_key, event_time)
         VALUES ((SELECT id FROM svs.runs WHERE uuid = $1), $2,
                 CASE WHEN $3::text IS NULL THEN 'win10-01' END, $3, $4)",
    )
    .bind(run.uuid)
    .bind(HUNT)
    .bind(dedup_key)
    .bind(run.started_at.expect("started") + minutes(5))
    .execute(db.pool())
    .await
    .expect("records");
}

/// `_hunt_alert`: an alert of the hunt (one carrying a detection of it), made an alert at `at`.
async fn hunt_alert(db: &Db, at: DateTime<Utc>) -> Uuid {
    let alert = new_alert(db, at).await;
    detection(db, alert, Some(HUNT)).await;
    alert
}

fn started_at(run: &Run) -> DateTime<Utc> {
    run.started_at.expect("started")
}

// TestStatuses

/// `test_each_status`.
#[tokio::test]
async fn each_status() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    for signature in [HUNT, YARA, NOISE, OTHER] {
        fires(db, &run, signature).await;
    }
    f.expect(GUID, HUNT, "expected", "windows").await;
    f.expect(GUID, YARA, "rejected", "windows").await;
    f.service
        .set_svs_ignore(
            &f.admin,
            NOISE,
            None,
            Some("winrm"),
            Precondition::None,
            t0(),
        )
        .await
        .expect("ignores");
    // expected and never fired
    f.expect(GUID, NEVER, "expected", "windows").await;

    let computed = f.compute(&run).await;
    assert_eq!(
        statuses(db, &run).await,
        of(&[
            (HUNT, "hit"),
            (YARA, "rejected"),
            (NOISE, "ignored"),
            (OTHER, "candidate"),
            (NEVER, "missing"),
        ])
    );
    assert!(computed.current && computed.wrote);
    assert_eq!(computed.counts.values().sum::<i64>(), 5);
}

/// `test_what_fired_only_in_the_cleanup`.
#[tokio::test]
async fn what_fired_only_in_the_cleanup() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    let cleanup_at = started_at(&run) + minutes(10);
    sqlx::query("UPDATE svs.runs SET cleanup_at = $2 WHERE uuid = $1")
        .bind(run.uuid)
        .bind(cleanup_at)
        .execute(db.pool())
        .await
        .expect("sets the cleanup");
    let (before, after) = (cleanup_at - minutes(1), cleanup_at);
    let at = |event_time| Attr {
        event_time: Some(event_time),
        ..Attr::default()
    };
    // fired by the test and again by its cleanup: counted by the test's alerts alone
    attribute(db, &run, HUNT, at(before)).await;
    attribute(db, &run, HUNT, at(after)).await;
    attribute(db, &run, HUNT, at(after)).await;
    // fired only by the cleanup: not a candidate
    attribute(db, &run, OTHER, at(after)).await;
    // expected, and fired only by the cleanup: missing
    attribute(db, &run, YARA, at(after + minutes(1))).await;
    f.expect(GUID, YARA, "expected", "windows").await;
    // an attribution with no event time is the test's
    fires(db, &run, NOISE).await;

    f.compute(&run).await;
    assert_eq!(
        statuses(db, &run).await,
        of(&[
            (HUNT, "candidate"),
            (OTHER, "cleanup"),
            (YARA, "missing"),
            (NOISE, "candidate"),
        ])
    );
    assert_eq!(row(db, &run, HUNT).await.alert_count, 1);
    assert_eq!(row(db, &run, OTHER).await.alert_count, 1);
    // nothing the cleanup fired stands in the way of a review, which only an ended run can have
    sqlx::query("UPDATE svs.runs SET state = 'ended' WHERE uuid = $1")
        .bind(run.uuid)
        .execute(db.pool())
        .await
        .expect("ends the run");
    let blockers = f
        .service
        .svs_review_blockers(&f.admin, run.uuid)
        .await
        .expect("reads")
        .expect("an ended run's blockers");
    let mut candidates = vec![HUNT.to_owned(), NOISE.to_owned()];
    candidates.sort();
    assert_eq!(blockers.candidates, candidates);
}

/// `test_a_signature_judged_by_a_fallback_time_says_so`.
#[tokio::test]
async fn a_signature_judged_by_a_fallback_time_says_so() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    let by = |source| Attr {
        source: Some(source),
        ..Attr::default()
    };
    attribute(db, &run, HUNT, by("event")).await;
    attribute(db, &run, HUNT, by("query_time")).await;
    attribute(db, &run, YARA, by("event")).await;
    attribute(db, &run, OTHER, by("insert_time")).await;
    attribute(db, &run, NEVER, by("now")).await;
    // one whose source wasn't kept
    fires(db, &run, NOISE).await;

    f.compute(&run).await;
    for (signature, fallback) in [
        (HUNT, true),
        (YARA, false),
        (OTHER, true),
        (NEVER, true),
        (NOISE, false),
    ] {
        assert_eq!(
            row(db, &run, signature).await.fallback_time,
            fallback,
            "{signature}"
        );
    }
}

/// `test_an_ignore_wins_over_an_expectation`.
#[tokio::test]
async fn an_ignore_wins_over_an_expectation() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, HUNT).await;
    f.expect(GUID, HUNT, "expected", "windows").await;
    f.expect(GUID, YARA, "expected", "windows").await;
    f.ignore(HUNT, Some(GUID)).await;
    f.ignore(YARA, Some(GUID)).await;

    f.compute(&run).await;
    // an ignored signature that fired is ignored, and one that didn't is not missing
    assert_eq!(statuses(db, &run).await, of(&[(HUNT, "ignored")]));
}

/// `test_another_tests_decisions_do_not_apply`.
#[tokio::test]
async fn another_tests_decisions_do_not_apply() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, HUNT).await;
    f.expect(OTHER_GUID, HUNT, "expected", "windows").await;
    f.ignore(HUNT, Some(OTHER_GUID)).await;
    f.compute(&run).await;
    assert_eq!(statuses(db, &run).await, of(&[(HUNT, "candidate")]));
}

/// `test_another_platforms_decisions_do_not_apply`.
#[tokio::test]
async fn another_platforms_decisions_do_not_apply() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    let run = f.started_on(MULTI, "linux", t0() - hours(2)).await;
    assert_eq!(run.platform, "linux");
    fires(db, &run, HUNT).await;
    f.expect(MULTI, HUNT, "rejected", "windows").await;
    f.expect(MULTI, YARA, "expected", "windows").await;
    f.compute(&run).await;
    assert_eq!(statuses(db, &run).await, of(&[(HUNT, "candidate")]));

    // but the test's ignores apply on every platform
    f.ignore(HUNT, Some(MULTI)).await;
    f.compute(&run).await;
    assert_eq!(statuses(db, &run).await, of(&[(HUNT, "ignored")]));
}

/// `test_signatures_that_stand_for_many_never_count`.
#[tokio::test]
async fn signatures_that_stand_for_many_never_count() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    for signature in ace_core::svs::results::untracked_signatures() {
        fires(db, &run, &signature).await;
    }
    fires(db, &run, "").await;
    // a detection with no signature at all
    let alert = new_alert(db, t0()).await;
    let unsigned = detection(db, alert, None).await;
    sqlx::query(
        "INSERT INTO svs.attributions (run_id, root_id, detection_id, confidence, source, actor)
         VALUES ((SELECT id FROM svs.runs WHERE uuid = $1), $2, $3, 'marker', 'router',
                 '{\"kind\": \"internal\", \"id\": \"svs\"}')",
    )
    .bind(run.uuid)
    .bind(alert)
    .bind(unsigned)
    .execute(db.pool())
    .await
    .expect("attributes");
    let computed = f.compute(&run).await;
    assert_eq!(statuses(db, &run).await, BTreeMap::new());
    assert!(!computed.wrote, "nothing to write, so no audit row");
}

/// `test_alerts_late_and_context`.
#[tokio::test]
async fn alerts_late_and_context() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    let late_context = |alert| Attr {
        alert,
        late: true,
        context: true,
        ..Attr::default()
    };
    let alert = attribute(db, &run, HUNT, late_context(None)).await;
    attribute(db, &run, HUNT, late_context(Some(alert))).await;
    attribute(db, &run, HUNT, late_context(None)).await;
    attribute(
        db,
        &run,
        YARA,
        Attr {
            late: true,
            ..Attr::default()
        },
    )
    .await;
    fires(db, &run, YARA).await;
    attribute(
        db,
        &run,
        OTHER,
        Attr {
            removed: true,
            ..Attr::default()
        },
    )
    .await;

    f.compute(&run).await;
    let (hunt, yara) = (row(db, &run, HUNT).await, row(db, &run, YARA).await);
    assert_eq!(
        (hunt.alert_count, hunt.late_only, hunt.context_only),
        (2, true, true)
    );
    assert_eq!(
        (yara.alert_count, yara.late_only, yara.context_only),
        (2, false, false)
    );
    // a removed attribution doesn't count
    assert!(!statuses(db, &run).await.contains_key(OTHER));
}

/// The current ruleset's row, with what SVS reads of these rules.
pub(crate) async fn ruleset(db: &Db, signatures: Value) {
    sqlx::query(
        "INSERT INTO yara.rulesets
             (key, commit, tree, sources_sha256, yara_x_version, files, left_out, qa_rules,
              signatures)
         VALUES (repeat('a', 64), md5(random()::text), 'tree', 'sources', $1, '[]', '[]', '[]', $2)",
    )
    .bind(ace_core::rulesets::YARA_X_VERSION)
    .bind(signatures)
    .execute(db.pool())
    .await
    .expect("a ruleset");
}

/// `test_names_and_rule_hashes`: a YARA rule is named by the ruleset the pools scan with, and a
/// hunt by what the hunter recorded of its file.
#[tokio::test]
async fn names_and_rule_hashes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, YARA).await;
    let rule_hash = "d".repeat(64);
    ruleset(
        db,
        json!([{"uuid": YARA, "name": "Suspicious_Macro", "content_hash": rule_hash,
                "tags": [], "counts": true}]),
    )
    .await;
    hunt(&f, Hunt::default()).await;
    f.expect(GUID, HUNT, "expected", "windows").await;

    f.compute(&run).await;
    let (yara, hunt) = (row(db, &run, YARA).await, row(db, &run, HUNT).await);
    assert_eq!(
        (
            yara.signature_name.as_deref(),
            yara.signature_family.as_deref(),
            yara.content_hash.as_deref()
        ),
        (
            Some("Suspicious_Macro"),
            Some("yara"),
            Some(rule_hash.as_str())
        )
    );
    // a missing signature records its rule hash too: coverage needs it
    assert_eq!(
        (
            hunt.signature_name.as_deref(),
            hunt.signature_family.as_deref(),
            hunt.content_hash.as_deref()
        ),
        (
            Some("suspicious powershell"),
            Some("hunt"),
            Some(hunt_hash().as_str())
        )
    );

    // a built-in is named by ACE's own table, with ace3's hash of a built-in
    let builtin = "14564014-a223-440a-914f-03a1f322e1bf";
    fires(db, &run, builtin).await;
    f.compute(&run).await;
    let tag = row(db, &run, builtin).await;
    assert_eq!(
        (
            tag.signature_name.as_deref(),
            tag.signature_family.as_deref()
        ),
        (Some("alertable_tag"), Some("builtin"))
    );
    assert_eq!(tag.content_hash.map(|hash| hash.len()), Some(64));
}

/// `test_an_unknown_signature_keeps_what_was_known`.
#[tokio::test]
async fn an_unknown_signature_keeps_what_was_known() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, OTHER).await;
    f.compute(&run).await;
    let row = row(db, &run, OTHER).await;
    assert_eq!(
        (
            row.signature_family.as_deref(),
            row.signature_name,
            row.content_hash
        ),
        (Some("yara"), None, None)
    );
}

// TestSuppression: HUNT is expected of the test

async fn expecting_the_hunt(db: &Db) -> Fx {
    let f = fixture(db).await;
    f.expect(GUID, HUNT, "expected", "windows").await;
    f
}

/// `test_a_hunt_alert_within_its_suppression_period`.
#[tokio::test]
async fn a_hunt_alert_within_its_suppression_period() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = expecting_the_hunt(db).await;
    hunt(&f, Hunt::default()).await;
    let run = f.run(db, GUID).await;
    let before = hunt_alert(db, started_at(&run) - hours(3)).await;
    let during = hunt_alert(db, started_at(&run) + minutes(10)).await;

    f.compute(&run).await;
    let row = row(db, &run, HUNT).await;
    assert_eq!(row.status.as_deref(), Some("possibly_suppressed"));
    assert_eq!(row.suppressing_root_id, Some(during));
    assert_ne!(during, before);
}

/// `test_a_duplicate_the_collector_recorded`, both parameters: the hunter dropped the run's match as
/// a duplicate of its key, whatever the hunt's suppression. Certain, and the hunt's alert is not
/// named, since it may be another key's.
#[tokio::test]
async fn a_duplicate_the_hunter_recorded() {
    for suppression in [Some(TimeDelta::days(1)), None] {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let f = expecting_the_hunt(db).await;
        hunt(
            &f,
            Hunt {
                suppression,
                ..Hunt::default()
            },
        )
        .await;
        let run = f.run(db, GUID).await;
        hunt_alert(db, started_at(&run) - hours(3)).await;
        suppressed_match(db, &run, Some(&format!("{HUNT}:win10-01"))).await;
        f.compute(&run).await;
        let row = row(db, &run, HUNT).await;
        assert_eq!(
            (row.status.as_deref(), row.suppressing_root_id),
            (Some("possibly_suppressed"), None),
            "{suppression:?}"
        );
    }
}

/// `test_a_grouped_hunt_the_hunter_recorded_as_suppressed`: certain, whatever its alerts; none is
/// named, since the latest may be another group's. ace3's log record is the computed result's
/// change, which the line is written from.
#[tokio::test]
async fn a_grouped_hunt_the_hunter_recorded_as_suppressed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = expecting_the_hunt(db).await;
    hunt(
        &f,
        Hunt {
            grouped: true,
            ..Hunt::default()
        },
    )
    .await;
    let run = f.run(db, GUID).await;
    hunt_alert(db, started_at(&run) + minutes(10)).await;
    suppressed_match(db, &run, None).await;

    let computed = f.compute(&run).await;
    let row = row(db, &run, HUNT).await;
    assert_eq!(
        (row.status.as_deref(), row.suppressing_root_id),
        (Some("possibly_suppressed"), None)
    );
    let [(changed, previous)] = computed.changed.as_slice() else {
        panic!("one change: {:?}", computed.changed)
    };
    assert_eq!(
        (
            changed.signature_uuid.as_str(),
            changed.status,
            previous.as_deref()
        ),
        (HUNT, ace_service::ResultStatus::PossiblySuppressed, None)
    );
}

/// `test_a_grouped_hunt_the_hunter_did_not_suppress_is_missing`: an alert of the hunt within its
/// suppression period, of another group, or a record of another run, does not make it suppressed.
#[tokio::test]
async fn a_grouped_hunt_the_hunter_did_not_suppress_is_missing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = expecting_the_hunt(db).await;
    hunt(
        &f,
        Hunt {
            grouped: true,
            ..Hunt::default()
        },
    )
    .await;
    let run = f.run(db, GUID).await;
    hunt_alert(db, started_at(&run) + minutes(10)).await;
    let other = f.run(db, OTHER_GUID).await;
    suppressed_match(db, &other, None).await;

    f.compute(&run).await;
    assert_eq!(row(db, &run, HUNT).await.status.as_deref(), Some("missing"));
}

/// `test_another_runs_alert_of_an_ungrouped_hunt_still_suppresses`.
#[tokio::test]
async fn another_runs_alert_of_an_ungrouped_hunt_still_suppresses() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = expecting_the_hunt(db).await;
    hunt(&f, Hunt::default()).await;
    let run = f.run(db, GUID).await;
    let other = f.started(GUID, hours(30)).await;
    let alert = hunt_alert(db, started_at(&run) - hours(3)).await;
    attribute(
        db,
        &other,
        YARA,
        Attr {
            alert: Some(alert),
            ..Attr::default()
        },
    )
    .await;
    f.compute(&run).await;
    assert_eq!(
        row(db, &run, HUNT).await.status.as_deref(),
        Some("possibly_suppressed")
    );
}

/// `test_missing`, both parameters: an alert before the suppression period, and a hunt that doesn't
/// suppress.
#[tokio::test]
async fn missing() {
    for (suppression, offset) in [
        (Some(TimeDelta::days(1)), -TimeDelta::days(2)),
        (None, -hours(3)),
    ] {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let f = expecting_the_hunt(db).await;
        hunt(
            &f,
            Hunt {
                suppression,
                ..Hunt::default()
            },
        )
        .await;
        let run = f.run(db, GUID).await;
        hunt_alert(db, started_at(&run) + offset).await;
        f.compute(&run).await;
        assert_eq!(
            row(db, &run, HUNT).await.status.as_deref(),
            Some("missing"),
            "{suppression:?}"
        );
    }
}

/// `test_an_alert_after_the_window_or_of_the_run_itself_does_not_suppress`.
#[tokio::test]
async fn an_alert_after_the_window_or_of_the_run_itself_does_not_suppress() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = expecting_the_hunt(db).await;
    hunt(&f, Hunt::default()).await;
    let run = f.run(db, GUID).await;
    hunt_alert(db, run.ended_at.expect("ended") + minutes(1)).await;
    let own = hunt_alert(db, started_at(&run) + minutes(5)).await;
    // the run's own alert, attributed by another of its detections
    attribute(
        db,
        &run,
        YARA,
        Attr {
            alert: Some(own),
            ..Attr::default()
        },
    )
    .await;

    f.compute(&run).await;
    assert_eq!(row(db, &run, HUNT).await.status.as_deref(), Some("missing"));
}

// TestKeepingRows

/// `test_a_row_that_left_the_result_is_deleted_unless_it_holds_the_reviewed_result`.
#[tokio::test]
async fn a_row_that_left_the_result_is_deleted_unless_it_holds_the_reviewed_result() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, YARA).await;
    fires(db, &run, OTHER).await;
    f.compute(&run).await;
    sqlx::query(
        "UPDATE svs.run_results SET reviewed_status = 'candidate'
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1) AND signature_uuid = $2",
    )
    .bind(run.uuid)
    .bind(YARA)
    .execute(db.pool())
    .await
    .expect("signs it off");
    sqlx::query(
        "UPDATE svs.attributions
         SET removed_at = now(), removed_by = '{\"kind\": \"internal\", \"id\": \"analyst\"}'
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1)",
    )
    .bind(run.uuid)
    .execute(db.pool())
    .await
    .expect("removes");

    f.compute(&run).await;
    assert_eq!(
        statuses(db, &run).await,
        BTreeMap::from([(YARA.to_owned(), None)])
    );
    assert_eq!(
        row(db, &run, YARA).await.reviewed_status.as_deref(),
        Some("candidate")
    );
}

async fn computed_events(f: &Fx, run: &Run) -> Vec<Value> {
    f.service
        .svs_run_events(&f.admin, run.uuid, None, None)
        .await
        .expect("reads the events")
        .into_iter()
        .filter(|event| event.kind == "result_computed")
        .map(|event| event.details.expect("details"))
        .collect()
}

/// `test_an_event_and_a_record_only_when_the_result_changes`.
#[tokio::test]
async fn an_event_and_a_record_only_when_the_result_changes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, YARA).await;
    f.expect(GUID, HUNT, "expected", "windows").await;

    let first = f.compute(&run).await;
    let audits = audit_rows(db).await.len();
    let second = f.compute(&run).await;

    assert_eq!(
        computed_events(&f, &run).await,
        [json!({"counts": {"candidate": 1, "missing": 1}, "previous": {}})]
    );
    // each computation says what it found; only the first found the hunt newly missing
    let counts = BTreeMap::from([("candidate".to_owned(), 1), ("missing".to_owned(), 1)]);
    assert_eq!((&first.counts, &second.counts), (&counts, &counts));
    let newly_missing: Vec<&str> = first
        .changed
        .iter()
        .filter(|(row, _)| row.status.is_missing())
        .map(|(row, _)| row.signature_uuid.as_str())
        .collect();
    assert_eq!(newly_missing, [HUNT]);
    assert!(second.changed.is_empty() && !second.wrote);
    assert!(first.rows.iter().any(|row| row.signature_uuid == YARA));
    // and a computation that changed nothing has no audit row
    assert_eq!(audit_rows(db).await.len(), audits);
}

// TestStaleness

/// `test_a_computation_clears_stale`. The mark is a decision's.
#[tokio::test]
async fn a_computation_clears_stale() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    f.ignore(YARA, None).await;
    assert_eq!(state(db, &run).await, Some((true, 1, None, false)));

    let computed = f.compute(&run).await;
    assert!(computed.current);
    assert_eq!(state(db, &run).await, Some((false, 1, Some(1), true)));

    // a run nothing ever marked gets a row that isn't stale
    let unmarked = f.started(OTHER_GUID, hours(1)).await;
    sqlx::query("DELETE FROM svs.run_result_state WHERE run_id = $1")
        .bind(run_row_id(db, unmarked.uuid).await)
        .execute(db.pool())
        .await
        .expect("forgets");
    assert!(f.compute(&unmarked).await.current);
    assert_eq!(state(db, &unmarked).await, Some((false, 0, Some(0), true)));
}

/// `test_a_change_while_computing_keeps_the_run_stale`. ace3 patches a write into the middle of the
/// computation; here a trigger marks the run stale when the computation inserts its first row, which
/// is a mark made after the generation was read.
#[tokio::test]
async fn a_change_while_computing_keeps_the_run_stale() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, YARA).await;
    f.ignore(OTHER, None).await;
    sqlx::raw_sql(
        "CREATE FUNCTION svs.a_write_lands() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             UPDATE svs.run_result_state SET generation = generation + 1, stale = true
             WHERE run_id = NEW.run_id;
             RETURN NEW;
         END $$;
         CREATE TRIGGER a_write_lands AFTER INSERT ON svs.run_results
             FOR EACH ROW EXECUTE FUNCTION svs.a_write_lands();",
    )
    .execute(db.pool())
    .await
    .expect("adds the trigger");
    assert!(!f.compute(&run).await.current);
    assert_eq!(state(db, &run).await, Some((true, 2, None, false)));

    sqlx::raw_sql("DROP TRIGGER a_write_lands ON svs.run_results")
        .execute(db.pool())
        .await
        .expect("drops the trigger");
    assert_eq!(
        f.service
            .recompute_stale_svs_results(&timers(), t0(), None)
            .await
            .expect("recomputes"),
        1
    );
    assert!(!is_stale(db, &run).await);
}

/// `test_only_runs_in_result_states_are_marked`. The mark is a global ignore's, which marks every
/// run that has a result.
#[tokio::test]
async fn only_runs_in_result_states_are_marked() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let (started, ended) = (f.started(GUID, hours(2)).await, f.run(db, GUID).await);
    let canceled = f.started(GUID, hours(2)).await;
    f.service
        .cancel_svs_run(&f.admin, canceled.uuid, t0())
        .await
        .expect("cancels");
    let created = f.registered(GUID, "windows", None, t0()).await;
    f.ignore(YARA, None).await;
    assert!(is_stale(db, &started).await && is_stale(db, &ended).await);
    assert_eq!(state(db, &canceled).await, None);
    assert_eq!(state(db, &created).await, None);
}

/// `test_the_timers_recompute_ended_runs_only`.
#[tokio::test]
async fn the_timers_recompute_ended_runs_only() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    // a run started a moment ago, still inside its window
    let (started, ended) = (f.started(GUID, minutes(1)).await, f.run(db, GUID).await);
    fires(db, &ended, YARA).await;
    fires(db, &started, YARA).await;
    f.ignore(OTHER, None).await;

    let result = f
        .service
        .run_svs_timers(&timers(), t0())
        .await
        .expect("runs the timers");
    assert_eq!(result.results_computed, 1, "{result:?}");
    assert_eq!(statuses(db, &ended).await, of(&[(YARA, "candidate")]));
    assert_eq!(statuses(db, &started).await, BTreeMap::new());
    assert!(is_stale(db, &started).await);
}

/// `test_a_run_is_computed_as_it_ends`, by the timers and by a person.
#[tokio::test]
async fn a_run_is_computed_as_it_ends() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.started(GUID, hours(2)).await;
    fires(db, &run, YARA).await;
    let result = f
        .service
        .run_svs_timers(
            &timers(),
            run.observation_ends_at.expect("a window") + TimeDelta::seconds(1),
        )
        .await
        .expect("runs the timers");
    assert_eq!(
        (result.ended, result.results_computed),
        (1, 0),
        "{result:?}"
    );
    assert_eq!(statuses(db, &run).await, of(&[(YARA, "candidate")]));
    assert!(!is_stale(db, &run).await);

    let by_hand = f.started(OTHER_GUID, minutes(5)).await;
    fires(db, &by_hand, HUNT).await;
    f.service
        .end_svs_run(&f.admin, by_hand.uuid, "nothing more will fire", t0())
        .await
        .expect("ends");
    assert_eq!(statuses(db, &by_hand).await, of(&[(HUNT, "candidate")]));
    assert!(!is_stale(db, &by_hand).await);
    assert_eq!(
        computed_events(&f, &by_hand).await,
        [json!({"counts": {"candidate": 1}, "previous": {}})]
    );
}

/// `test_a_failed_computation_leaves_the_end_and_the_run_stale`, by the timers and by a person. ace3
/// patches the computation to raise; here a trigger refuses the result's rows.
#[tokio::test]
async fn a_failed_computation_leaves_the_end_and_the_run_stale() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.started(GUID, hours(2)).await;
    let by_hand = f.started(OTHER_GUID, minutes(5)).await;
    fires(db, &run, YARA).await;
    fires(db, &by_hand, YARA).await;
    sqlx::raw_sql(
        "CREATE FUNCTION svs.database_down() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'database down'; END $$;
         CREATE TRIGGER database_down BEFORE INSERT ON svs.run_results
             FOR EACH ROW EXECUTE FUNCTION svs.database_down();",
    )
    .execute(db.pool())
    .await
    .expect("adds the trigger");
    let result = f
        .service
        .run_svs_timers(
            &timers(),
            run.observation_ends_at.expect("a window") + TimeDelta::seconds(1),
        )
        .await
        .expect("the pass goes on");
    assert_eq!(
        (result.ended, result.results_computed),
        (1, 0),
        "{result:?}"
    );
    assert_eq!(f.reload(run.uuid).await.state, RunState::Ended);
    assert!(is_stale(db, &run).await);

    let ended = f
        .service
        .end_svs_run(&f.admin, by_hand.uuid, "nothing more will fire", t0())
        .await
        .expect("the end stands");
    assert_eq!(ended.state, RunState::Ended);
    assert!(is_stale(db, &by_hand).await);
    assert_eq!(statuses(db, &by_hand).await, BTreeMap::new());
}

// TestDecisionsMarkRunsStale

async fn clear(f: &Fx, runs: &[&Run]) {
    for run in runs {
        f.compute(run).await;
    }
}

/// `test_a_decision_marks_only_the_platforms_runs`.
#[tokio::test]
async fn a_decision_marks_only_the_platforms_runs() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    let linux = f.started_on(MULTI, "linux", t0() - hours(1)).await;
    let windows = f.started_on(MULTI, "windows", t0() - hours(1)).await;
    clear(&f, &[&linux, &windows]).await;
    f.expect(MULTI, YARA, "expected", "linux").await;
    assert!(is_stale(db, &linux).await && !is_stale(db, &windows).await);

    clear(&f, &[&linux]).await;
    f.service
        .remove_svs_expectation(&f.admin, MULTI, "linux", YARA)
        .await
        .expect("removes");
    assert!(is_stale(db, &linux).await && !is_stale(db, &windows).await);
}

/// `test_a_tests_decision_marks_its_runs`.
#[tokio::test]
async fn a_tests_decision_marks_its_runs() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let (mine, other) = (f.run(db, GUID).await, f.run(db, OTHER_GUID).await);
    clear(&f, &[&mine, &other]).await;
    f.expect(GUID, YARA, "expected", "windows").await;
    assert!(is_stale(db, &mine).await && !is_stale(db, &other).await);

    clear(&f, &[&mine]).await;
    f.ignore(YARA, Some(GUID)).await;
    assert!(is_stale(db, &mine).await && !is_stale(db, &other).await);
}

/// `test_a_global_ignore_marks_every_run`.
#[tokio::test]
async fn a_global_ignore_marks_every_run() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let (mine, other) = (f.run(db, GUID).await, f.run(db, OTHER_GUID).await);
    clear(&f, &[&mine, &other]).await;
    f.ignore(YARA, None).await;
    assert!(is_stale(db, &mine).await && is_stale(db, &other).await);

    clear(&f, &[&mine, &other]).await;
    f.service
        .remove_svs_ignore(&f.admin, YARA, None)
        .await
        .expect("removes");
    assert!(is_stale(db, &mine).await && is_stale(db, &other).await);
}

// TestDecisions

/// `test_an_expectation_made_from_a_run_is_in_its_event_log`.
#[tokio::test]
async fn an_expectation_made_from_a_run_is_in_its_event_log() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.run(db, GUID).await;
    fires(db, &run, YARA).await;
    f.compute(&run).await;
    let expectation = f
        .service
        .set_svs_expectation(
            &f.admin,
            GUID,
            None,
            YARA,
            "expected",
            Some("the macro"),
            Some(run.uuid),
            Precondition::None,
            t0(),
        )
        .await
        .expect("decides");
    assert_eq!(
        (
            expectation.decided_from_run,
            expectation.signature_family.as_deref(),
            expectation.platform.as_str()
        ),
        (Some(run.uuid), Some("yara"), "windows")
    );
    let events = f
        .service
        .svs_run_events(&f.admin, run.uuid, None, None)
        .await
        .expect("reads the events");
    let decisions: Vec<_> = events
        .iter()
        .filter(|event| event.kind == "candidate_decision")
        .collect();
    let [event] = decisions.as_slice() else {
        panic!("one decision: {decisions:?}")
    };
    assert_eq!(
        event.details,
        Some(
            json!({"signature_uuid": YARA, "platform": "windows", "state": "expected",
                    "reason": "the macro"})
        )
    );
    assert_eq!(event.actor.as_ref().map(|a| a.kind.as_str()), Some("user"));
}

fn invalid(error: &ServiceError, expected: &str) -> bool {
    matches!(error, ServiceError::InvalidRequest(why) if why.contains(expected))
}

/// `test_a_decision_is_about_one_of_the_tests_platforms`.
#[tokio::test]
async fn a_decision_is_about_one_of_the_tests_platforms() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    let linux = f.started_on(MULTI, "linux", t0()).await;
    let decide = async |platform: Option<&str>, run: Option<Uuid>| {
        f.service
            .set_svs_expectation(
                &f.admin,
                MULTI,
                platform,
                YARA,
                "expected",
                None,
                run,
                Precondition::None,
                t0(),
            )
            .await
    };
    for platform in [Some("macos"), None] {
        let error = decide(platform, None).await.expect_err("refused");
        assert!(invalid(&error, "is not one of"), "{error}");
    }
    let error = decide(Some("windows"), Some(linux.uuid))
        .await
        .expect_err("refused");
    assert!(invalid(&error, "is on linux"), "{error}");
    // from a run, the decision is about the run's platform
    assert_eq!(
        decide(None, Some(linux.uuid))
            .await
            .expect("decides")
            .platform,
        "linux"
    );
    assert!(matches!(
        f.service
            .svs_expectation(&f.admin, MULTI, "windows", YARA)
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

/// `test_a_run_of_another_test_is_refused`.
#[tokio::test]
async fn a_run_of_another_test_is_refused() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let other = f.run(db, OTHER_GUID).await;
    let error = f
        .service
        .set_svs_expectation(
            &f.admin,
            GUID,
            None,
            YARA,
            "expected",
            None,
            Some(other.uuid),
            Precondition::None,
            t0(),
        )
        .await
        .expect_err("refused");
    assert!(invalid(&error, "is not a run of test"), "{error}");
    // nor a run that isn't there
    let error = f
        .service
        .set_svs_expectation(
            &f.admin,
            GUID,
            None,
            YARA,
            "expected",
            None,
            Some(Uuid::from_u128(9)),
            Precondition::None,
            t0(),
        )
        .await
        .expect_err("refused");
    assert!(invalid(&error, "is not a run of test"), "{error}");
}

/// `test_refused`, its three parameters: an unknown test, a signature that isn't one, and a state
/// that isn't one.
#[tokio::test]
async fn refused() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let decide = async |test: &str, signature: &str, state: &str| {
        f.service
            .set_svs_expectation(
                &f.admin,
                test,
                Some("windows"),
                signature,
                state,
                None,
                None,
                Precondition::None,
                t0(),
            )
            .await
            .expect_err("refused")
    };
    assert!(matches!(
        decide("cccccccc-0000-4000-8000-000000000000", YARA, "expected").await,
        ServiceError::NotFound(_)
    ));
    assert!(matches!(
        decide("not a guid", YARA, "expected").await,
        ServiceError::NotFound(_)
    ));
    let error = decide(GUID, "not a uuid", "expected").await;
    assert!(invalid(&error, "is not a signature uuid"), "{error}");
    let error = decide(GUID, YARA, "candidate").await;
    assert!(invalid(&error, "state must be one of"), "{error}");
    let error = f
        .service
        .set_svs_expectation(
            &f.admin,
            GUID,
            Some("windows"),
            YARA,
            "expected",
            Some(&"x".repeat(4097)),
            None,
            Precondition::None,
            t0(),
        )
        .await
        .expect_err("refused");
    assert!(invalid(&error, "at most 4096"), "{error}");
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM svs.expectations")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(none, 0);
}

/// `test_deciding_again_replaces_the_decision_and_removing_it_forgets_it`.
#[tokio::test]
async fn deciding_again_replaces_the_decision_and_removing_it_forgets_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    f.expect(GUID, YARA, "expected", "windows").await;
    assert_eq!(
        f.expect(GUID, YARA, "rejected", " Windows ").await.state,
        ExpectationState::Rejected
    );
    f.service
        .remove_svs_expectation(&f.admin, GUID, "windows", YARA)
        .await
        .expect("removes");
    assert!(matches!(
        f.service
            .svs_expectation(&f.admin, GUID, "windows", YARA)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        f.service
            .remove_svs_expectation(&f.admin, GUID, "windows", YARA)
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

/// `test_settings_are_bounded`.
#[tokio::test]
async fn settings_are_bounded() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let max = f.service.max_svs_observation_minutes();
    for minutes in [0, i32::try_from(max).expect("fits") + 1] {
        let error = f
            .service
            .set_svs_test_settings(&f.admin, GUID, Some(minutes), false)
            .await
            .expect_err("refused");
        assert!(
            invalid(
                &error,
                &format!("observation_minutes must be from 1 to {max}")
            ),
            "{error}"
        );
    }
    let set = f
        .service
        .set_svs_test_settings(&f.admin, GUID, Some(90), true)
        .await
        .expect("sets");
    assert_eq!((set.observation_minutes, set.holds_host), (Some(90), true));
    assert_eq!(
        f.service
            .svs_test_settings(&f.admin, GUID)
            .await
            .expect("reads"),
        Some(set)
    );
    f.service
        .remove_svs_test_settings(&f.admin, GUID)
        .await
        .expect("removes");
    assert_eq!(
        f.service
            .svs_test_settings(&f.admin, GUID)
            .await
            .expect("reads"),
        None
    );
    assert!(matches!(
        f.service.remove_svs_test_settings(&f.admin, GUID).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        f.service
            .svs_test_settings(&f.admin, "cccccccc-0000-4000-8000-000000000000")
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

/// test_expectations.py's `TestExclusions` (batch 10) that the service answers: `test_errors` (an
/// unknown test, a blank reason, nothing written), `test_the_store_refuses_a_reason_longer_than_the_api_allows`,
/// and `test_exclude_read_replace_and_bring_back`'s read, replace and bring back with the decisions and
/// ignores untouched. ace3's `test_a_config_key_is_refused` has the opposite here: who excludes is an
/// actor, so a key that belongs to nobody excludes and is recorded (`svs_decisions`' docs).
#[tokio::test]
async fn exclusions_are_read_replaced_and_brought_back() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    f.expect(GUID, YARA, "expected", "windows").await;
    f.ignore(NOISE, Some(GUID)).await;
    let unknown = "cccccccc-0000-4000-8000-000000000000";
    assert!(matches!(
        f.service.svs_test_exclusion(&f.admin, unknown).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        f.service
            .set_svs_test_exclusion(&f.admin, unknown, "x", t0())
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        f.service.remove_svs_test_exclusion(&f.admin, unknown).await,
        Err(ServiceError::NotFound(_))
    ));
    let audits = audit_rows(db).await.len();
    for (reason, expected) in [
        ("", "an exclusion needs a reason"),
        ("   ", "an exclusion needs a reason"),
        (&*"x".repeat(4097), "longer than 4096"),
    ] {
        let error = f
            .service
            .set_svs_test_exclusion(&f.admin, GUID, reason, t0())
            .await
            .expect_err("refused");
        assert!(invalid(&error, expected), "{error}");
    }
    assert_eq!(
        f.service
            .svs_test_exclusion(&f.admin, GUID)
            .await
            .expect("reads"),
        None
    );
    assert_eq!(audit_rows(db).await.len(), audits);

    // 4096 characters is the most, whatever their width
    let longest = "é".repeat(4096);
    let first = f
        .service
        .set_svs_test_exclusion(&f.admin, GUID, &longest, t0())
        .await
        .expect("excludes");
    assert_eq!(first.reason, longest);
    assert_eq!(
        f.service
            .svs_test_exclusion(&f.admin, GUID)
            .await
            .expect("reads"),
        Some(first.clone())
    );
    // excluding again replaces who, when and why
    let nobodys = Actor::ApiKey {
        id: ApiKeyId(Uuid::from_u128(0x5C)),
        name: "ci".to_owned(),
        owner: None,
    };
    grant(
        db,
        &Holder::ApiKey(ApiKeyId(Uuid::from_u128(0x5C))),
        "svs",
        "run_manage",
        Effect::Allow,
    )
    .await;
    let later = t0() + hours(1);
    let replaced = f
        .service
        .set_svs_test_exclusion(&nobodys, GUID, "retired software", later)
        .await
        .expect("a key that belongs to nobody excludes");
    assert_eq!(
        (
            replaced.reason.as_str(),
            replaced.excluded_by.kind.as_str(),
            replaced.excluded_by.name.as_deref(),
            replaced.excluded_at
        ),
        ("retired software", "api_key", Some("ci"), later)
    );
    f.service
        .remove_svs_test_exclusion(&f.admin, GUID)
        .await
        .expect("brings it back");
    assert!(matches!(
        f.service.remove_svs_test_exclusion(&f.admin, GUID).await,
        Err(ServiceError::NotFound(_))
    ));
    // its decisions and ignores were never touched
    let expectations = f
        .service
        .svs_expectations(
            &f.admin,
            &ExpectationQuery {
                test: Some(GUID.to_owned()),
                ..ExpectationQuery::default()
            },
            None,
            None,
        )
        .await
        .expect("lists")
        .expectations;
    assert_eq!(
        expectations
            .iter()
            .map(|e| e.signature_uuid.as_str())
            .collect::<Vec<_>>(),
        [YARA]
    );
    let ignores = f
        .service
        .svs_ignores(
            &f.admin,
            &IgnoreQuery {
                test: Some(GUID.to_owned()),
                ..IgnoreQuery::default()
            },
            None,
            None,
        )
        .await
        .expect("lists")
        .ignores;
    assert_eq!(
        ignores
            .iter()
            .map(|i| i.signature_uuid.as_str())
            .collect::<Vec<_>>(),
        [NOISE]
    );
}

/// An exclusion's reads need `svs:run_read` and its writes `svs:run_manage`: test_expectations.py's
/// `test_permissions` lines. A reader neither excludes nor brings back, and writes nothing.
#[tokio::test]
async fn exclusions_need_their_permissions() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let reader = user(UserId(Uuid::from_u128(0x5D)));
    grant(
        db,
        &Holder::User(UserId(Uuid::from_u128(0x5D))),
        "svs",
        "run_read",
        Effect::Allow,
    )
    .await;
    let outsider = user(UserId(Uuid::from_u128(0x5E)));
    exists(db, &Holder::User(UserId(Uuid::from_u128(0x5E)))).await;
    assert_eq!(
        f.service
            .svs_test_exclusion(&reader, GUID)
            .await
            .expect("reads"),
        None
    );
    let refused = f.service.svs_test_exclusion(&outsider, GUID).await;
    assert!(
        matches!(&refused, Err(ServiceError::PermissionDenied { .. })),
        "{refused:?}"
    );
    assert!(matches!(
        f.service
            .set_svs_test_exclusion(&reader, GUID, "x", t0())
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    f.service
        .set_svs_test_exclusion(&f.admin, GUID, "x", t0())
        .await
        .expect("excludes");
    assert!(matches!(
        f.service.remove_svs_test_exclusion(&reader, GUID).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(
        f.service
            .svs_test_exclusion(&reader, GUID)
            .await
            .expect("reads")
            .is_some()
    );
}

// TestWindows

/// The registration's event's `observation_source`.
async fn source_of(f: &Fx, run: &Run) -> String {
    let events = f
        .service
        .svs_run_events(&f.admin, run.uuid, None, None)
        .await
        .expect("reads the events");
    events
        .iter()
        .find(|event| event.kind == "registered")
        .and_then(|event| event.details.as_ref())
        .and_then(|details| details["observation_source"].as_str())
        .expect("a source")
        .to_owned()
}

fn source(source: ObservationSource) -> &'static str {
    source.as_str()
}

/// `test_all_hunts_without_expectations`.
#[tokio::test]
async fn all_hunts_without_expectations() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    hunt(
        &f,
        Hunt {
            latency: hours(10),
            ..Hunt::default()
        },
    )
    .await;
    let run = f.registered(GUID, "windows", None, t0()).await;
    assert_eq!(
        source_of(&f, &run).await,
        source(ObservationSource::AllHunts)
    );
    assert_eq!(
        i64::from(run.observation_seconds),
        (hours(10) + minutes(30)).num_seconds()
    );
}

/// `test_the_expected_signatures`.
#[tokio::test]
async fn the_expected_signatures() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let slow = Hunt {
        latency: hours(20),
        ..Hunt::default()
    };
    let fast = Hunt {
        latency: hours(2),
        ..Hunt::default()
    };
    hunts(
        &f,
        &[
            ("slow.yaml", recorded(OTHER, "slow", &slow)),
            ("hunt.yaml", recorded(HUNT, "suspicious powershell", &fast)),
        ],
    )
    .await;
    f.expect(GUID, HUNT, "expected", "windows").await;
    f.expect(GUID, OTHER, "expected", "windows").await;
    // an ignored expectation doesn't hold the window open
    f.ignore(OTHER, Some(GUID)).await;

    let run = f.registered(GUID, "windows", None, t0()).await;
    assert_eq!(
        source_of(&f, &run).await,
        source(ObservationSource::Expected)
    );
    assert_eq!(
        i64::from(run.observation_seconds),
        (hours(2) + minutes(30)).num_seconds()
    );
}

/// `test_only_the_runs_platforms_expected_signatures`.
#[tokio::test]
async fn only_the_runs_platforms_expected_signatures() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    hunt(
        &f,
        Hunt {
            latency: hours(2),
            ..Hunt::default()
        },
    )
    .await;
    f.expect(MULTI, HUNT, "expected", "linux").await;
    let linux = f.registered(MULTI, "linux", None, t0()).await;
    let windows = f.registered(MULTI, "windows", None, t0()).await;
    assert_eq!(
        source_of(&f, &linux).await,
        source(ObservationSource::Expected)
    );
    assert_eq!(
        source_of(&f, &windows).await,
        source(ObservationSource::AllHunts)
    );
}

/// `test_the_tests_override`.
#[tokio::test]
async fn the_tests_override() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    f.service
        .set_svs_test_settings(&f.admin, GUID, Some(15), false)
        .await
        .expect("sets");
    let run = f.registered(GUID, "windows", None, t0()).await;
    assert_eq!(
        source_of(&f, &run).await,
        source(ObservationSource::Override)
    );
    // used as it is: no slack, no floor
    assert_eq!(run.observation_seconds, 15 * 60);
}

// test_run_filters.py

/// A filter of the runs screen: its name, whether it's inverted, and its values.
type Filter<'a> = (&'a str, bool, &'a [&'a str]);

fn filtered(filters: &[Filter<'_>]) -> RunQuery {
    RunQuery {
        filters: filters
            .iter()
            .map(|(name, inverted, values)| FilterEntry::text(name, *inverted, values))
            .collect(),
        ..RunQuery::default()
    }
}

/// The uuids of the runs the filters match.
async fn matching(f: &Fx, filters: &[Filter<'_>]) -> BTreeSet<Uuid> {
    let query = filtered(filters);
    let page = f
        .service
        .svs_runs(&f.admin, &query, None, Some(1000))
        .await
        .expect("lists");
    let runs: BTreeSet<Uuid> = page.runs.iter().map(|row| row.run.uuid).collect();
    assert_eq!(
        f.service
            .svs_run_count(&f.admin, &query)
            .await
            .expect("counts"),
        runs.len() as i64,
        "the count is the list's"
    );
    runs
}

/// `_run`: a run of the test put in a state, as the fixtures have it.
async fn in_state(f: &Fx, db: &Db, state: &str, changed_since_review: bool) -> Uuid {
    let run = f.registered(GUID, "windows", None, t0()).await;
    sqlx::query(
        "UPDATE svs.runs SET state = $2::svs.run_state, changed_since_review = $3 WHERE uuid = $1",
    )
    .bind(run.uuid)
    .bind(state)
    .bind(changed_since_review)
    .execute(db.pool())
    .await
    .expect("sets the state");
    run.uuid
}

const STATES: [&str; 7] = [
    "created", "started", "ended", "reviewed", "canceled", "error", "closed",
];

/// `test_needs_attention`: ended and not reviewed, failed, or reviewed and changed since; nothing
/// else.
#[tokio::test]
async fn needs_attention() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let mut plain = BTreeMap::new();
    for state in STATES {
        plain.insert(state, in_state(&f, db, state, false).await);
    }
    let mut changed = BTreeMap::new();
    for state in ["reviewed", "closed"] {
        changed.insert(state, in_state(&f, db, state, true).await);
    }
    // the flag means nothing outside reviewed
    let needing = BTreeSet::from([plain["ended"], plain["error"], changed["reviewed"]]);
    assert_eq!(
        matching(&f, &[("Needs Attention", false, &["true"])]).await,
        needing
    );
    let all = f
        .service
        .svs_runs(&f.admin, &RunQuery::default(), None, Some(1000))
        .await
        .expect("lists");
    assert_eq!(all.runs.len(), 9);
    for row in &all.runs {
        assert_eq!(
            row.needs_attention,
            needing.contains(&row.run.uuid),
            "{:?}",
            row.run.state
        );
    }
    // its inverse, and false, are every other run; both values filter nothing
    let others: BTreeSet<Uuid> = all
        .runs
        .iter()
        .map(|row| row.run.uuid)
        .filter(|run| !needing.contains(run))
        .collect();
    assert_eq!(
        matching(&f, &[("Needs Attention", true, &["true"])]).await,
        others
    );
    assert_eq!(
        matching(&f, &[("Needs Attention", false, &["false"])]).await,
        others
    );
    assert_eq!(
        matching(&f, &[("Needs Attention", false, &["true", "false"])])
            .await
            .len(),
        9
    );
    assert!(
        matching(&f, &[("Needs Attention", true, &["true", "false"])])
            .await
            .is_empty()
    );
}

/// conftest.py's `attribute_to_run`: a run in a state that holds the alert.
async fn attribute_to_run(f: &Fx, db: &Db, alert: Uuid, state: &str, removed: bool) -> Uuid {
    let run = in_state(f, db, state, false).await;
    attribute(
        db,
        &f.reload(run).await,
        YARA,
        Attr {
            alert: Some(alert),
            removed,
            ..Attr::default()
        },
    )
    .await;
    run
}

/// `test_terminal_runs_holding_open_alerts_need_attention`.
#[tokio::test]
async fn terminal_runs_holding_open_alerts_need_attention() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let open_alert = new_alert(db, t0()).await;
    let closed_alert = new_alert(db, t0()).await;
    sqlx::query(
        "UPDATE analysis.roots
         SET disposition = 'FALSE_POSITIVE', dispositioned_at = now(),
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
         WHERE id = $1",
    )
    .bind(closed_alert)
    .execute(db.pool())
    .await
    .expect("dispositions");

    let mut holding = BTreeMap::new();
    for state in ["closed", "reviewed", "canceled"] {
        holding.insert(
            state,
            attribute_to_run(&f, db, open_alert, state, false).await,
        );
    }
    let done = attribute_to_run(&f, db, closed_alert, "closed", false).await;
    let removed = attribute_to_run(&f, db, open_alert, "closed", true).await;

    // a canceled run still attributes: it is not done with yet
    assert_eq!(
        matching(&f, &[("Needs Attention", false, &["true"])]).await,
        BTreeSet::from([holding["closed"], holding["reviewed"]])
    );
    assert_eq!(
        matching(&f, &[("Has Open Alerts", false, &["true"])]).await,
        holding.values().copied().collect()
    );
    assert_eq!(
        matching(&f, &[("Has Open Alerts", false, &["false"])]).await,
        BTreeSet::from([done, removed])
    );
}

/// `test_the_reason_filter_finds_the_reason_a_run_ended_early`.
#[tokio::test]
async fn the_reason_filter_finds_the_reason_a_run_ended_early() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let ended_early = in_state(&f, db, "ended", false).await;
    let closed = in_state(&f, db, "closed", false).await;
    let failed = in_state(&f, db, "error", false).await;
    for (run, column, reason) in [
        (ended_early, "end_reason", "the test failed to run"),
        (closed, "close_reason", "start timeout"),
        (failed, "error_reason", "the launcher reported a failure"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE svs.runs SET {column} = $2 WHERE uuid = $1"
        )))
        .bind(run)
        .bind(reason)
        .execute(db.pool())
        .await
        .expect("sets the reason");
    }
    let reason = async |value: &str| matching(&f, &[("Reason", false, &[value])]).await;
    assert_eq!(reason("failed to run").await, BTreeSet::from([ended_early]));
    assert_eq!(reason("FAIL").await, BTreeSet::from([ended_early, failed]));
    assert_eq!(reason("timeout").await, BTreeSet::from([closed]));
    // a wildcard character is itself, and the inverse keeps the runs with no reason at all
    assert!(reason("%").await.is_empty());
    assert_eq!(
        matching(&f, &[("Reason", true, &["fail"])]).await,
        BTreeSet::from([closed])
    );
}

// The runs screen: ace3's tests/aceapi_v2/svs/test_run_reads.py, test_run_results.py and
// test_run_page_reads.py, over the service.

/// `TestListing`, `TestChangedSince`, `TestCount` and `TestBatches`: newest first in pages, a row's
/// result and alerts, each filter, the changed-since order with its settle, and the batches.
#[tokio::test]
async fn runs_are_listed_filtered_paged_and_summed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    hunt(&f, Hunt::default()).await;
    // three runs a minute apart, the newest last: two in one batch, whose id differs by case
    let first = f.registered(GUID, "windows", Some("Nightly-1"), t0()).await;
    let second = f
        .registered(OTHER_GUID, "windows", Some("nightly-1"), t0() + minutes(1))
        .await;
    let third = f
        .registered(MULTI, "linux", Some("adhoc"), t0() + minutes(2))
        .await;
    let fourth = f.registered(GUID, "windows", None, t0() + minutes(3)).await;
    for run in [&first, &second] {
        f.service
            .start_svs_run(&f.admin, run.uuid, run.created_at)
            .await
            .expect("starts");
    }
    ended(db, first.uuid, t0() + hours(1)).await;
    let first = f.reload(first.uuid).await;

    // the first run's result: a hit, a missing hunt, a candidate; and its alerts
    f.expect(GUID, YARA, "expected", "windows").await;
    f.expect(GUID, HUNT, "expected", "windows").await;
    fires(db, &first, YARA).await;
    let context_alert = attribute(
        db,
        &first,
        OTHER,
        Attr {
            late: true,
            context: true,
            ..Attr::default()
        },
    )
    .await;
    attribute(
        db,
        &first,
        NOISE,
        Attr {
            alert: Some(context_alert),
            context: true,
            ..Attr::default()
        },
    )
    .await;
    f.compute(&first).await;

    let page = async |query: &RunQuery, cursor: Option<&str>, limit: u32| {
        f.service
            .svs_runs(&f.admin, query, cursor, Some(limit))
            .await
            .expect("lists")
    };
    let uuids = |page: &ace_service::RunPage| -> Vec<Uuid> {
        page.runs.iter().map(|row| row.run.uuid).collect()
    };

    // test_newest_first_in_pages
    let all = RunQuery::default();
    let one = page(&all, None, 3).await;
    assert_eq!(uuids(&one), [fourth.uuid, third.uuid, second.uuid]);
    let two = page(&all, one.next_cursor.as_deref(), 3).await;
    assert_eq!(uuids(&two), [first.uuid]);
    assert_eq!(two.next_cursor, None);

    // test_a_row, test_a_rows_result_and_alerts
    let row = &two.runs[0];
    assert_eq!(
        (
            row.test_name.as_deref(),
            row.technique.as_deref(),
            row.run.state,
            row.needs_attention,
            row.owner.as_deref(),
            row.reviewer.as_deref(),
            row.changed_since_review
        ),
        (
            Some("a test of T1059.001"),
            Some("T1059.001"),
            RunState::Ended,
            true,
            None,
            None,
            false
        )
    );
    assert_eq!(row.run.targets.len(), 1);
    let summary = &row.summary;
    assert_eq!(
        (
            summary.hit,
            summary.expected(),
            summary.all_missing(),
            summary.possibly_suppressed,
            summary.candidate,
            summary.result_stale
        ),
        (1, 2, 1, 0, 2, false)
    );
    assert_eq!(
        (
            summary.alerts,
            summary.marker_alerts,
            summary.context_alerts,
            summary.late_alerts
        ),
        (2, 1, 1, 1)
    );
    assert_eq!(
        f.service
            .svs_run_row(&f.admin, first.uuid)
            .await
            .expect("reads"),
        *row
    );
    assert!(matches!(
        f.service.svs_run_row(&f.admin, Uuid::from_u128(1)).await,
        Err(ServiceError::NotFound(_))
    ));
    // a decision made since marks the summary stale until the timers recompute it
    f.ignore(NOISE, None).await;
    assert!(
        f.service
            .svs_run_row(&f.admin, first.uuid)
            .await
            .expect("reads")
            .summary
            .result_stale
    );
    f.compute(&first).await;

    // test_filters
    let host = [first.targets[0].host.as_str()];
    let cases: Vec<(Vec<Filter<'_>>, Vec<Uuid>)> = vec![
        (vec![("State", false, &["ended"])], vec![first.uuid]),
        (
            vec![("State", false, &["ended", "started"])],
            vec![first.uuid, second.uuid],
        ),
        (
            vec![("State", true, &["created"])],
            vec![first.uuid, second.uuid],
        ),
        (
            vec![("Test", false, &[GUID])],
            vec![first.uuid, fourth.uuid],
        ),
        (vec![("Test Name", false, &["of t1105"])], vec![second.uuid]),
        // a technique finds its sub-techniques, and a sub-technique only itself
        (
            vec![("Technique", false, &["t1059"])],
            vec![first.uuid, fourth.uuid],
        ),
        (vec![("Technique", false, &["T1059.002"])], vec![]),
        (
            vec![("Technique", true, &["T1059"])],
            vec![second.uuid, third.uuid],
        ),
        (vec![("Target", false, &host)], vec![first.uuid]),
        (vec![("Target", false, &["not a host"])], vec![]),
        (vec![("Platform", false, &["Linux"])], vec![third.uuid]),
        (
            vec![("Launcher", false, &["AR"])],
            vec![first.uuid, second.uuid, third.uuid, fourth.uuid],
        ),
        (vec![("Launcher", false, &["cobalt"])], vec![]),
        // a batch id compares without case
        (
            vec![("Batch", false, &["NIGHTLY-1"])],
            vec![first.uuid, second.uuid],
        ),
        (
            vec![("Batch", true, &["nightly-1"])],
            vec![third.uuid, fourth.uuid],
        ),
        (
            vec![("Created", false, &["10-14-2026 12:01 - 10-14-2026 12:02"])],
            vec![second.uuid, third.uuid],
        ),
        (
            vec![("Started", false, &["10-14-2026 12:00 - 10-14-2026 12:00"])],
            vec![first.uuid],
        ),
        // the inverse of a date keeps the runs that have none
        (
            vec![("Started", true, &["10-14-2026 12:00 - 10-14-2026 12:00"])],
            vec![second.uuid, third.uuid, fourth.uuid],
        ),
        (
            vec![("Ended", false, &["10-14-2026 13:00 - 10-14-2026 13:00"])],
            vec![first.uuid],
        ),
        (vec![("Reviewed", false, &["-7d"])], vec![]),
        (vec![("Owner", false, &["nobody"])], vec![]),
        (
            vec![("Owner", true, &["nobody"])],
            vec![first.uuid, second.uuid, third.uuid, fourth.uuid],
        ),
        (vec![("Reviewer", false, &["nobody"])], vec![]),
        (vec![("Changed Since Review", false, &["true"])], vec![]),
        (vec![("Has Missing", false, &["true"])], vec![first.uuid]),
        (vec![("Has Possibly Suppressed", false, &["true"])], vec![]),
        (vec![("Has Candidates", false, &["true"])], vec![first.uuid]),
        (
            vec![("Has Candidates", false, &["false"])],
            vec![second.uuid, third.uuid, fourth.uuid],
        ),
        (vec![("Has Late", false, &["true"])], vec![first.uuid]),
        (
            vec![("Has Context Only", false, &["true"])],
            vec![first.uuid],
        ),
        // filters are ANDed
        (
            vec![("Test", false, &[GUID]), ("State", false, &["created"])],
            vec![fourth.uuid],
        ),
        // a flag and its own inverse match nothing
        (
            vec![
                ("Has Late", false, &["true"]),
                ("Has Late", true, &["true"]),
            ],
            vec![],
        ),
    ];
    for (filters, expected) in cases {
        assert_eq!(
            matching(&f, &filters).await,
            expected.iter().copied().collect::<BTreeSet<_>>(),
            "{filters:?}"
        );
    }

    // test_a_bad_filter_is_422
    for (name, value) in [
        ("State", "finished"),
        ("Test", "not a guid"),
        ("Technique", "1059"),
        ("Has Late", "maybe"),
        ("Created", "soon"),
        ("Surprise", "x"),
    ] {
        let query = filtered(&[(name, false, &[value])]);
        let error = f
            .service
            .svs_runs(&f.admin, &query, None, None)
            .await
            .expect_err("refused");
        assert!(
            matches!(error, ServiceError::InvalidRequest(_)),
            "{name}: {error}"
        );
    }

    // test_a_changed_run_comes_back, test_the_future_is_empty, test_a_bad_cursor_is_400: with
    // changed_since the pages are in (updated_at, id) order
    let since = |at| RunQuery {
        changed_since: Some(at),
        ..RunQuery::default()
    };
    let long_ago = since(t0() - TimeDelta::days(365));
    let changed = page(&long_ago, None, 2).await;
    assert_eq!(changed.runs.len(), 2);
    let rest = page(&long_ago, changed.next_cursor.as_deref(), 2).await;
    let mut order = uuids(&changed);
    order.extend(uuids(&rest));
    // the first run changed last, when it was ended
    assert_eq!(order.last(), Some(&first.uuid));
    assert_eq!(order.len(), 4);
    assert!(
        page(&since(Utc::now() + TimeDelta::days(1)), None, 10)
            .await
            .runs
            .is_empty()
    );
    for (query, cursor) in [
        (&all, changed.next_cursor.as_deref()),
        (&long_ago, one.next_cursor.as_deref()),
        (&all, Some("garbage")),
    ] {
        let error = f
            .service
            .svs_runs(&f.admin, query, cursor, None)
            .await
            .expect_err("refused");
        assert!(matches!(error, ServiceError::InvalidRequest(_)), "{error}");
    }
    // test_an_unsettled_run_waits: a run changed in the last seconds isn't in a changed-since page
    let settling = f.service.clone().with_feed_settle(TimeDelta::hours(1));
    assert!(
        settling
            .svs_runs(&f.admin, &long_ago, None, None)
            .await
            .expect("lists")
            .runs
            .is_empty()
    );
    assert_eq!(
        settling
            .svs_runs(&f.admin, &all, None, None)
            .await
            .expect("lists")
            .runs
            .len(),
        4,
        "the list itself waits for nothing"
    );

    // TestBatches: test_a_batch, test_the_filters_pick_the_runs_counted, test_paging
    let batches = f
        .service
        .svs_run_batches(&f.admin, &all, None, Some(1))
        .await
        .expect("lists");
    let [adhoc] = batches.batches.as_slice() else {
        panic!("one batch a page")
    };
    assert_eq!(
        (adhoc.batch_id.as_str(), adhoc.runs, adhoc.needs_attention),
        ("adhoc", 1, 0)
    );
    let next = f
        .service
        .svs_run_batches(&f.admin, &all, batches.next_cursor.as_deref(), Some(1))
        .await
        .expect("lists");
    assert_eq!(next.next_cursor, None);
    let [nightly] = next.batches.as_slice() else {
        panic!("one batch")
    };
    assert_eq!(
        (
            nightly.batch_id.as_str(),
            nightly.runs,
            nightly.needs_attention,
            nightly.first_created_at,
            nightly.last_created_at
        ),
        ("Nightly-1", 2, 1, t0(), t0() + minutes(1))
    );
    let states: BTreeMap<&str, i64> = nightly
        .states
        .iter()
        .map(|(state, count)| (state.as_str(), *count))
        .collect();
    assert_eq!(states.len(), 7, "every state is named");
    assert_eq!(
        (states["ended"], states["started"], states["created"]),
        (1, 1, 0)
    );
    assert_eq!(
        (
            nightly.result_hit,
            nightly.result_expected,
            nightly.result_missing,
            nightly.result_candidate
        ),
        (1, 2, 1, 1)
    );
    let only_ended = f
        .service
        .svs_run_batches(
            &f.admin,
            &filtered(&[("State", false, &["started"])]),
            None,
            None,
        )
        .await
        .expect("lists");
    let [started_only] = only_ended.batches.as_slice() else {
        panic!("one batch")
    };
    assert_eq!(
        (
            started_only.runs,
            started_only.result_hit,
            started_only.needs_attention
        ),
        (1, 0, 0),
        "only the runs the filters match are counted"
    );
    assert!(matches!(
        f.service
            .svs_run_batches(&f.admin, &all, one.next_cursor.as_deref(), None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // what an export bounds itself by
    for (feed, expected) in [
        (SvsFeed::Runs(&all), 4),
        (SvsFeed::Batches(&all), 2),
        (SvsFeed::RunResults(first.uuid), 4),
        (SvsFeed::TestHosts(None), 4),
    ] {
        assert_eq!(
            f.service
                .svs_feed_count(&f.admin, &feed, 100)
                .await
                .expect("counts"),
            expected
        );
    }
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::Runs(&all), 2)
            .await
            .expect("counts"),
        3,
        "counted to one past the bound"
    );
}

/// `TestEvents`' feed, test_run_results.py and test_run_page_reads.py's `TestHistory`: the event and
/// result feeds take the runs' filters and wait for rows to settle; a run's result pages by id and
/// says whether it's stale; its history is the test's earlier runs on its platform.
#[tokio::test]
async fn feeds_results_and_history() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    let older = f.run(db, GUID).await;
    let other = f.run(db, OTHER_GUID).await;
    fires(db, &older, YARA).await;
    fires(db, &older, HUNT).await;
    fires(db, &other, NOISE).await;
    f.compute(&older).await;
    f.compute(&other).await;

    // test_the_feed, test_unsettled_events_wait
    let all = RunQuery::default();
    let feed = f
        .service
        .svs_run_event_feed(&f.admin, &all, None, Some(3))
        .await
        .expect("reads");
    assert_eq!(feed.events.len(), 3);
    let mut events = feed.events.clone();
    let mut cursor = feed.next_cursor.clone();
    while let Some(next) = cursor {
        let page = f
            .service
            .svs_run_event_feed(&f.admin, &all, Some(&next), Some(3))
            .await
            .expect("reads");
        events.extend(page.events);
        cursor = page.next_cursor;
    }
    // every event of both runs' logs: registered, started, and a computed result for each
    let mut logged = 0;
    for run in [&older, &other] {
        logged += f
            .service
            .svs_run_events(&f.admin, run.uuid, None, None)
            .await
            .expect("reads the events")
            .len();
    }
    assert_eq!(events.len(), logged, "{events:?}");
    assert!(logged >= 6);
    let keys: Vec<_> = events.iter().map(|e| (e.updated_at, e.id)).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "in (updated_at, id) order");
    let of_test = filtered(&[("Test", false, &[OTHER_GUID])]);
    let others = f
        .service
        .svs_run_event_feed(&f.admin, &of_test, None, None)
        .await
        .expect("reads");
    assert_eq!(others.events.len(), logged / 2);
    assert!(others.events.iter().all(|event| event.run == other.uuid));
    let settling = f.service.clone().with_feed_settle(hours(1));
    assert!(
        settling
            .svs_run_event_feed(&f.admin, &all, None, None)
            .await
            .expect("reads")
            .events
            .is_empty()
    );
    let future = RunQuery {
        changed_since: Some(Utc::now() + TimeDelta::days(1)),
        ..RunQuery::default()
    };
    assert!(
        f.service
            .svs_run_event_feed(&f.admin, &future, None, None)
            .await
            .expect("reads")
            .events
            .is_empty()
    );
    assert!(matches!(
        f.service
            .svs_run_event_feed(&f.admin, &all, Some("garbage"), None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // test_the_feed_takes_the_runs_filters, test_the_feed_waits_for_rows_to_settle
    let results = f
        .service
        .svs_run_result_feed(&f.admin, &all, None, Some(2))
        .await
        .expect("reads");
    assert_eq!(results.results.len(), 2);
    let rest = f
        .service
        .svs_run_result_feed(&f.admin, &all, results.next_cursor.as_deref(), Some(2))
        .await
        .expect("reads");
    assert_eq!((rest.results.len(), rest.next_cursor.is_none()), (1, true));
    let noise = f
        .service
        .svs_run_result_feed(&f.admin, &of_test, None, None)
        .await
        .expect("reads");
    let [only] = noise.results.as_slice() else {
        panic!("one row")
    };
    assert_eq!(
        (
            only.run,
            only.signature_uuid.as_str(),
            only.status.as_deref(),
            only.alert_count
        ),
        (other.uuid, NOISE, Some("candidate"), 1)
    );
    assert!(
        settling
            .svs_run_result_feed(&f.admin, &all, None, None)
            .await
            .expect("reads")
            .results
            .is_empty()
    );
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::Results(&all), 100)
            .await
            .expect("counts"),
        3
    );
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::Events(&of_test), 100)
            .await
            .expect("counts"),
        (logged / 2) as i64
    );
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::RunEvents(other.uuid), 100)
            .await
            .expect("counts"),
        (logged / 2) as i64
    );

    // test_a_runs_result, test_a_run_without_a_result
    let result = f
        .service
        .svs_run_results(&f.admin, older.uuid, None, Some(1))
        .await
        .expect("reads");
    assert_eq!((result.results.len(), result.stale), (1, false));
    assert!(result.computed_at.is_some());
    let after = result.results[0].id;
    let second = f
        .service
        .svs_run_results(&f.admin, older.uuid, Some(after), None)
        .await
        .expect("reads");
    let signatures: BTreeSet<&str> = result
        .results
        .iter()
        .chain(&second.results)
        .map(|row| row.signature_uuid.as_str())
        .collect();
    assert_eq!(signatures, BTreeSet::from([YARA, HUNT]));
    f.ignore(OTHER, None).await;
    assert!(
        f.service
            .svs_run_results(&f.admin, older.uuid, None, None)
            .await
            .expect("reads")
            .stale
    );
    let fresh = f.registered(GUID, "windows", None, t0()).await;
    let none = f
        .service
        .svs_run_results(&f.admin, fresh.uuid, None, None)
        .await
        .expect("reads");
    assert_eq!(
        (none.results.len(), none.stale, none.computed_at),
        (0, false, None),
        "a run whose result was never computed or marked isn't stale: it has none yet"
    );
    assert!(matches!(
        f.service
            .svs_run_results(&f.admin, Uuid::from_u128(1), None, None)
            .await,
        Err(ServiceError::NotFound(_))
    ));

    // test_history, test_only_runs_on_the_same_platform, test_a_first_run, test_bad_requests
    let first = f
        .service
        .svs_run_history(&f.admin, older.uuid, None)
        .await
        .expect("reads");
    assert!(first.runs.is_empty(), "a first run has no earlier ones");
    assert_eq!(
        first
            .signatures
            .iter()
            .map(|s| (s.signature_uuid.as_str(), s.statuses.len()))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([(YARA, 0), (HUNT, 0)])
    );
    // two later runs of the test: one reviewed, whose signed-off status is what counts
    let reviewed = f.started_on(GUID, "windows", t0() + minutes(1)).await;
    fires(db, &reviewed, YARA).await;
    ended(db, reviewed.uuid, t0() + hours(1)).await;
    f.compute(&f.reload(reviewed.uuid).await).await;
    sqlx::query(
        "UPDATE svs.run_results SET reviewed_status = 'hit'
         WHERE run_id = (SELECT id FROM svs.runs WHERE uuid = $1)",
    )
    .bind(reviewed.uuid)
    .execute(db.pool())
    .await
    .expect("signs it off");
    sqlx::query("UPDATE svs.runs SET state = 'reviewed', reviewed_at = $2 WHERE uuid = $1")
        .bind(reviewed.uuid)
        .bind(t0() + hours(2))
        .execute(db.pool())
        .await
        .expect("reviews");
    // a run of the same test on another platform, and one not ended, are not compared with
    let latest = f.started_on(GUID, "windows", t0() + minutes(3)).await;
    f.started_on(MULTI, "linux", t0() + minutes(2)).await;
    fires(db, &latest, YARA).await;
    fires(db, &latest, OTHER).await;
    ended(db, latest.uuid, t0() + hours(1)).await;
    f.compute(&f.reload(latest.uuid).await).await;
    let history = f
        .service
        .svs_run_history(&f.admin, latest.uuid, None)
        .await
        .expect("reads");
    assert_eq!(
        history
            .runs
            .iter()
            .map(|run| (run.run, run.state, run.reviewed_at))
            .collect::<Vec<_>>(),
        [
            (reviewed.uuid, RunState::Reviewed, Some(t0() + hours(2))),
            (older.uuid, RunState::Ended, None),
        ],
        "newest first"
    );
    let by: BTreeMap<&str, &Vec<Option<String>>> = history
        .signatures
        .iter()
        .map(|s| (s.signature_uuid.as_str(), &s.statuses))
        .collect();
    assert_eq!(
        by[YARA],
        &vec![Some("hit".to_owned()), Some("candidate".to_owned())]
    );
    assert_eq!(by[OTHER], &vec![None, None]);
    assert_eq!(
        f.service
            .svs_run_history(&f.admin, latest.uuid, Some(1))
            .await
            .expect("reads")
            .runs
            .len(),
        1
    );
    for runs in [0, 51] {
        assert!(matches!(
            f.service
                .svs_run_history(&f.admin, latest.uuid, Some(runs))
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert!(matches!(
        f.service
            .svs_run_history(&f.admin, Uuid::from_u128(1), None)
            .await,
        Err(ServiceError::NotFound(_))
    ));

    // TestSuppressionShare: nothing reviewed, then the share of the signed-off results
    let share = f
        .service
        .svs_suppression_share(&f.admin, t0())
        .await
        .expect("reads");
    assert_eq!(
        (
            share.missing,
            share.possibly_suppressed,
            share.share(),
            share.reviewed_runs,
            share.trigger_reached,
            share.reconsider()
        ),
        (0, 0, None, 1, false, false)
    );
    for (signature, status) in [
        ("s-1", "missing"),
        ("s-2", "possibly_suppressed"),
        ("s-3", "missing"),
    ] {
        sqlx::query(
            "INSERT INTO svs.run_results (run_id, signature_uuid, reviewed_status)
             VALUES ((SELECT id FROM svs.runs WHERE uuid = $1), $2, $3)",
        )
        .bind(reviewed.uuid)
        .bind(signature)
        .bind(status)
        .execute(db.pool())
        .await
        .expect("signs off");
    }
    let run_id = run_row_id(db, reviewed.uuid).await;
    sqlx::query(
        "INSERT INTO svs.run_events (run_id, kind, actor, created_at)
         VALUES ($1, 'reviewed', '{\"kind\": \"internal\", \"id\": \"test\"}', $2)",
    )
    .bind(run_id)
    .bind(t0())
    .execute(db.pool())
    .await
    .expect("records the review");
    // test_the_trigger: 90 days after the first review; test_at_most_the_threshold...: a third is
    // above a tenth
    let early = f
        .service
        .svs_suppression_share(&f.admin, t0() + TimeDelta::days(89))
        .await
        .expect("reads");
    assert_eq!(
        (
            early.missing,
            early.possibly_suppressed,
            early.trigger_reached
        ),
        (3, 1, false)
    );
    assert!(!early.reconsider());
    let due = f
        .service
        .svs_suppression_share(&f.admin, t0() + TimeDelta::days(90))
        .await
        .expect("reads");
    assert_eq!(due.first_reviewed_at, Some(t0()));
    assert!(due.trigger_reached && due.reconsider());
    assert!((due.share().expect("a share") - 1.0 / 3.0).abs() < 1e-9);
}

/// The run page's comments (ace3's `run_comments.py`, and test_review.py's comment cases): anyone
/// who manages runs adds one, only its author changes or deletes it, and each write is audited.
#[tokio::test]
async fn comments() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    let run = f.registered(GUID, "windows", None, t0()).await;
    let other_run = f.registered(GUID, "windows", None, t0()).await;
    let manager = holding(
        &f.service,
        db,
        "svs-manager",
        &[("svs", "run_manage"), ("svs", "run_read")],
    )
    .await;
    let reader = holding(&f.service, db, "svs-reader", &[("svs", "run_read")]).await;

    let added = f
        .service
        .add_svs_run_comment(&f.admin, run.uuid, "  first\r\nline two  ", t0())
        .await
        .expect("adds");
    assert_eq!(
        (added.comment.as_str(), added.run, added.created_at),
        ("first\nline two", run.uuid, t0())
    );
    assert!(added.user.is_some());
    let second = f
        .service
        .add_svs_run_comment(&manager, run.uuid, "<b>mine</b>", t0())
        .await
        .expect("adds");
    assert_eq!(second.user.as_deref(), Some("svs-manager"));
    let listed = f
        .service
        .svs_run_comments(&reader, run.uuid)
        .await
        .expect("lists");
    assert_eq!(listed, [added.clone(), second.clone()], "oldest first");
    assert!(
        f.service
            .svs_run_comments(&reader, other_run.uuid)
            .await
            .expect("lists")
            .is_empty()
    );

    // only its author changes or deletes it
    for refused in [
        f.service
            .update_svs_run_comment(&manager, run.uuid, added.id, "theirs")
            .await
            .map(|_| ()),
        f.service
            .delete_svs_run_comment(&manager, run.uuid, added.id)
            .await,
    ] {
        assert!(
            matches!(&refused, Err(ServiceError::Forbidden(why))
                if why == "only its author changes or deletes a comment"),
            "{refused:?}"
        );
    }
    let changed = f
        .service
        .update_svs_run_comment(&manager, run.uuid, second.id, "edited")
        .await
        .expect("changes");
    assert_eq!(changed.comment, "edited");
    assert!(changed.updated_at > second.updated_at);
    // a change to nothing writes nothing
    let audits = audit_rows(db).await.len();
    f.service
        .update_svs_run_comment(&manager, run.uuid, second.id, " edited ")
        .await
        .expect("the same");
    assert_eq!(audit_rows(db).await.len(), audits);

    // what's refused: no text, too much, a comment of another run, an unknown run, a reader, and a
    // key that belongs to nobody
    for text in ["", "   \r\n ", &"x".repeat(16385)] {
        assert!(matches!(
            f.service
                .add_svs_run_comment(&f.admin, run.uuid, text, t0())
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert!(matches!(
        f.service
            .update_svs_run_comment(&manager, other_run.uuid, second.id, "x")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        f.service
            .delete_svs_run_comment(&manager, run.uuid, 999_999)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    for unknown in [
        f.service
            .add_svs_run_comment(&f.admin, Uuid::from_u128(1), "x", t0())
            .await
            .map(|_| ()),
        f.service
            .svs_run_comments(&reader, Uuid::from_u128(1))
            .await
            .map(|_| ()),
    ] {
        assert!(matches!(unknown, Err(ServiceError::NotFound(_))));
    }
    assert!(matches!(
        f.service
            .add_svs_run_comment(&reader, run.uuid, "x", t0())
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    let key_id = ApiKeyId(Uuid::from_u128(0x5C));
    exists(db, &Holder::ApiKey(key_id)).await;
    f.service
        .grant(
            &f.admin,
            &Holder::ApiKey(key_id),
            &pattern("svs", "run_manage"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let nobody = f
        .service
        .add_svs_run_comment(&key(key_id, None), run.uuid, "x", t0())
        .await
        .expect_err("refused");
    assert!(
        matches!(&nobody, ServiceError::InvalidRequest(why) if why.contains("records who took it")),
        "{nobody}"
    );

    f.service
        .delete_svs_run_comment(&manager, run.uuid, second.id)
        .await
        .expect("deletes");
    assert_eq!(
        f.service
            .svs_run_comments(&reader, run.uuid)
            .await
            .expect("lists"),
        [added]
    );
}

/// ace3's tests/aceapi_v2/svs/test_expectations.py over the service: `TestConflictingDecisions`
/// (a candidate decided twice, an ignore added twice and a stale reason), the lists with their
/// filters, paging and changed-since order, and who may decide what.
#[tokio::test]
async fn decisions_are_listed_and_guarded() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    multi_platform_test(db).await;
    let decide = async |state: &str, precondition: Precondition| {
        f.service
            .set_svs_expectation(
                &f.admin,
                GUID,
                Some("windows"),
                YARA,
                state,
                None,
                None,
                precondition,
                t0(),
            )
            .await
    };

    // test_a_candidate_decided_twice: two people decide the same candidate from one page
    let first = decide("expected", Precondition::Absent)
        .await
        .expect("decides");
    let second = decide("rejected", Precondition::Absent)
        .await
        .expect_err("refused");
    assert!(
        matches!(&second, ServiceError::StaleWrite(why)
            if why.ends_with("was decided by someone else since you loaded it")),
        "{second}"
    );
    assert_eq!(
        f.service
            .svs_expectation(&f.admin, GUID, "windows", YARA)
            .await
            .expect("reads")
            .state,
        ExpectationState::Expected
    );
    // made from the row as it was read, the change applies once
    let changed = decide("rejected", Precondition::UpdatedAt(first.updated_at))
        .await
        .expect("changes");
    let stale = decide("expected", Precondition::UpdatedAt(first.updated_at))
        .await
        .expect_err("refused");
    assert!(
        matches!(&stale, ServiceError::StaleWrite(why)
            if why.ends_with("was changed by someone else since you loaded it")),
        "{stale}"
    );
    f.service
        .remove_svs_expectation(&f.admin, GUID, "windows", YARA)
        .await
        .expect("removes");
    let gone = decide("expected", Precondition::UpdatedAt(changed.updated_at))
        .await
        .expect_err("refused");
    assert!(
        matches!(&gone, ServiceError::StaleWrite(why)
            if why.ends_with("was removed by someone else since you loaded it")),
        "{gone}"
    );
    let none: i64 = sqlx::query_scalar("SELECT count(*) FROM svs.expectations")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(none, 0, "a refused write changes nothing");

    // test_an_ignore_added_twice_and_a_stale_reason, for a test's and a global one
    for test in [Some(GUID), None] {
        let ignore = async |reason: &str, precondition: Precondition| {
            f.service
                .set_svs_ignore(&f.admin, NOISE, test, Some(reason), precondition, t0())
                .await
        };
        let added = ignore("winrm", Precondition::Absent).await.expect("adds");
        assert_eq!(
            added.scope(),
            if test.is_some() { "test" } else { "global" }
        );
        assert!(matches!(
            ignore("again", Precondition::Absent).await,
            Err(ServiceError::StaleWrite(_))
        ));
        let replaced = ignore(
            "the launcher's own",
            Precondition::UpdatedAt(added.updated_at),
        )
        .await
        .expect("replaces the reason");
        assert_eq!(
            (replaced.reason.as_deref(), replaced.created_at),
            (Some("the launcher's own"), added.created_at)
        );
        assert!(matches!(
            ignore("stale", Precondition::UpdatedAt(added.updated_at)).await,
            Err(ServiceError::StaleWrite(_))
        ));
        // with no precondition, setting it again replaces its reason
        assert_eq!(
            ignore("as a script sets it", Precondition::None)
                .await
                .expect("sets")
                .reason
                .as_deref(),
            Some("as a script sets it")
        );
        assert_eq!(
            f.service
                .svs_ignore(&f.admin, NOISE, test)
                .await
                .expect("reads")
                .reason
                .as_deref(),
            Some("as a script sets it")
        );
    }
    for missing in [
        f.service.remove_svs_ignore(&f.admin, YARA, None).await,
        f.service
            .remove_svs_ignore(&f.admin, YARA, Some(GUID))
            .await,
        f.service
            .remove_svs_ignore(
                &f.admin,
                NOISE,
                Some("cccccccc-0000-4000-8000-000000000000"),
            )
            .await,
    ] {
        assert!(
            matches!(missing, Err(ServiceError::NotFound(_))),
            "{missing:?}"
        );
    }
    assert!(matches!(
        f.service
            .set_svs_ignore(&f.admin, "not a uuid", None, None, Precondition::None, t0())
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // test_decide_list_and_remove, test_per_platform, test_paging_changed_since_and_exports
    f.expect(GUID, YARA, "expected", "windows").await;
    f.expect(GUID, HUNT, "rejected", "windows").await;
    f.expect(MULTI, YARA, "expected", "linux").await;
    f.expect(MULTI, YARA, "rejected", "windows").await;
    let list = async |query: ExpectationQuery| {
        f.service
            .svs_expectations(&f.admin, &query, None, None)
            .await
            .expect("lists")
            .expectations
            .into_iter()
            .map(|e| {
                (
                    e.test_guid.to_string(),
                    e.platform,
                    e.signature_uuid,
                    e.state,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(list(ExpectationQuery::default()).await.len(), 4);
    assert_eq!(
        list(ExpectationQuery {
            test: Some(MULTI.to_owned()),
            platform: Some(" Linux ".to_owned()),
            ..ExpectationQuery::default()
        })
        .await,
        [(
            MULTI.to_owned(),
            "linux".to_owned(),
            YARA.to_owned(),
            ExpectationState::Expected
        )]
    );
    assert_eq!(
        list(ExpectationQuery {
            signature: Some(YARA.to_owned()),
            state: Some("rejected".to_owned()),
            ..ExpectationQuery::default()
        })
        .await
        .len(),
        1
    );
    assert!(
        list(ExpectationQuery {
            test: Some("not a guid".to_owned()),
            ..ExpectationQuery::default()
        })
        .await
        .is_empty()
    );
    assert!(matches!(
        f.service
            .svs_expectations(
                &f.admin,
                &ExpectationQuery {
                    state: Some("candidate".to_owned()),
                    ..ExpectationQuery::default()
                },
                None,
                None
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let all = ExpectationQuery::default();
    let one = f
        .service
        .svs_expectations(&f.admin, &all, None, Some(3))
        .await
        .expect("lists");
    let two = f
        .service
        .svs_expectations(&f.admin, &all, one.next_cursor.as_deref(), Some(3))
        .await
        .expect("lists");
    assert_eq!(
        (
            one.expectations.len(),
            two.expectations.len(),
            two.next_cursor
        ),
        (3, 1, None)
    );
    let since = ExpectationQuery {
        changed_since: Some(t0() - TimeDelta::days(365)),
        ..ExpectationQuery::default()
    };
    let changed_first = f
        .service
        .svs_expectations(&f.admin, &since, None, Some(3))
        .await
        .expect("lists");
    assert_eq!(changed_first.expectations.len(), 3);
    // a cursor of one order doesn't page the other
    for (query, cursor) in [
        (&all, &changed_first.next_cursor),
        (&since, &one.next_cursor),
    ] {
        assert!(matches!(
            f.service
                .svs_expectations(&f.admin, query, cursor.as_deref(), None)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let settling = f.service.clone().with_feed_settle(hours(1));
    assert!(
        settling
            .svs_expectations(&f.admin, &since, None, None)
            .await
            .expect("lists")
            .expectations
            .is_empty()
    );
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::Expectations(&all), 100)
            .await
            .expect("counts"),
        4
    );

    // test_a_tests_and_global_ignores: a test's list holds its own and the global ones
    let ignores = async |query: IgnoreQuery| {
        f.service
            .svs_ignores(&f.admin, &query, None, None)
            .await
            .expect("lists")
            .ignores
            .into_iter()
            .map(|i| (i.scope(), i.test_guid.map(|t| t.to_string())))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ignores(IgnoreQuery::default()).await,
        [("test", Some(GUID.to_owned())), ("global", None)]
    );
    assert_eq!(
        ignores(IgnoreQuery {
            test: Some(OTHER_GUID.to_owned()),
            ..IgnoreQuery::default()
        })
        .await,
        [("global", None)]
    );
    assert_eq!(
        ignores(IgnoreQuery {
            scope: Some("test".to_owned()),
            signature: Some(NOISE.to_owned()),
            ..IgnoreQuery::default()
        })
        .await
        .len(),
        1
    );
    assert!(matches!(
        f.service
            .svs_ignores(
                &f.admin,
                &IgnoreQuery {
                    scope: Some("everywhere".to_owned()),
                    ..IgnoreQuery::default()
                },
                None,
                None
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(
        f.service
            .svs_feed_count(&f.admin, &SvsFeed::Ignores(&IgnoreQuery::default()), 100)
            .await
            .expect("counts"),
        2
    );
    let paged = f
        .service
        .svs_ignores(&f.admin, &IgnoreQuery::default(), None, Some(1))
        .await
        .expect("lists");
    assert!(paged.next_cursor.is_some());

    // test_permissions: a manager decides and ignores for a test; only an admin ignores globally;
    // a reader reads
    let manager = holding(
        &f.service,
        db,
        "decider",
        &[("svs", "run_manage"), ("svs", "run_read")],
    )
    .await;
    let reader = holding(&f.service, db, "onlooker", &[("svs", "run_read")]).await;
    let outsider = holding(&f.service, db, "outsider", &[("alert", "read")]).await;
    let denied = |result: Result<(), ServiceError>| {
        assert!(
            matches!(result, Err(ServiceError::PermissionDenied { .. })),
            "{result:?}"
        );
    };
    f.service
        .set_svs_ignore(&manager, OTHER, Some(GUID), None, Precondition::None, t0())
        .await
        .expect("a manager ignores for a test");
    denied(
        f.service
            .set_svs_ignore(&manager, OTHER, None, None, Precondition::None, t0())
            .await
            .map(|_| ()),
    );
    denied(f.service.remove_svs_ignore(&manager, NOISE, None).await);
    for actor in [&reader, &outsider] {
        denied(
            f.service
                .set_svs_expectation(
                    actor,
                    GUID,
                    Some("windows"),
                    OTHER,
                    "expected",
                    None,
                    None,
                    Precondition::None,
                    t0(),
                )
                .await
                .map(|_| ()),
        );
        denied(
            f.service
                .remove_svs_expectation(actor, GUID, "windows", YARA)
                .await,
        );
        denied(
            f.service
                .set_svs_ignore(actor, OTHER, Some(GUID), None, Precondition::None, t0())
                .await
                .map(|_| ()),
        );
        denied(f.service.remove_svs_ignore(actor, NOISE, Some(GUID)).await);
        denied(
            f.service
                .set_svs_test_settings(actor, GUID, Some(5), false)
                .await
                .map(|_| ()),
        );
        denied(f.service.remove_svs_test_settings(actor, GUID).await);
        denied(
            f.service
                .compute_svs_result(actor, Uuid::from_u128(1), t0())
                .await
                .map(|_| ()),
        );
        denied(
            f.service
                .recompute_stale_svs_results(actor, t0(), None)
                .await
                .map(|_| ()),
        );
    }
    let run = f.registered(GUID, "windows", None, t0()).await;
    let none = RunQuery::default();
    for read in [
        f.service
            .svs_runs(&outsider, &none, None, None)
            .await
            .map(|_| ()),
        f.service.svs_run_row(&outsider, run.uuid).await.map(|_| ()),
        f.service.svs_run_count(&outsider, &none).await.map(|_| ()),
        f.service
            .svs_run_batches(&outsider, &none, None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_run_event_feed(&outsider, &none, None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_run_result_feed(&outsider, &none, None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_run_results(&outsider, run.uuid, None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_run_history(&outsider, run.uuid, None)
            .await
            .map(|_| ()),
        f.service
            .svs_run_comments(&outsider, run.uuid)
            .await
            .map(|_| ()),
        f.service
            .svs_suppression_share(&outsider, t0())
            .await
            .map(|_| ()),
        f.service
            .svs_feed_count(&outsider, &SvsFeed::Runs(&none), 1)
            .await
            .map(|_| ()),
        f.service
            .svs_expectations(&outsider, &all, None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_expectation(&outsider, GUID, "windows", YARA)
            .await
            .map(|_| ()),
        f.service
            .svs_ignores(&outsider, &IgnoreQuery::default(), None, None)
            .await
            .map(|_| ()),
        f.service
            .svs_ignore(&outsider, NOISE, None)
            .await
            .map(|_| ()),
        f.service
            .svs_test_settings(&outsider, GUID)
            .await
            .map(|_| ()),
        f.service
            .test_hosts_page(&outsider, None, None, None)
            .await
            .map(|_| ()),
    ] {
        denied(read);
    }
    f.service
        .svs_runs(&reader, &none, None, None)
        .await
        .expect("a reader reads the runs");
    f.service
        .svs_expectations(&reader, &all, None, None)
        .await
        .expect("and the decisions");
}

/// test_test_hosts.py's `test_the_listing_pages_by_hostname` and `test_a_change_from_a_stale_form_
/// is_refused`, over the service.
#[tokio::test]
async fn test_hosts_page_by_name_and_refuse_a_stale_form() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let f = fixture(db).await;
    for name in ["c-host", "a-host", "b-host"] {
        f.service
            .create_test_host(&f.admin, &HostFields::new(name))
            .await
            .expect("adds");
    }
    let page = async |cursor: Option<&str>, limit: u32| {
        f.service
            .test_hosts_page(&f.admin, None, cursor, Some(limit))
            .await
            .expect("lists")
    };
    let names = |page: &ace_service::TestHostPage| -> Vec<String> {
        page.hosts
            .iter()
            .map(|host| host.hostname.clone())
            .collect()
    };
    let first = page(None, 2).await;
    assert_eq!(names(&first), ["a-host", "b-host"]);
    let second = page(first.next_cursor.as_deref(), 2).await;
    assert_eq!(
        (names(&second), second.next_cursor),
        (vec!["c-host".to_owned()], None)
    );
    assert!(matches!(
        f.service
            .test_hosts_page(&f.admin, None, Some("garbage"), None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        f.service
            .test_hosts_page(&f.admin, None, None, Some(0))
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let future = f
        .service
        .test_hosts_page(&f.admin, Some(Utc::now() + TimeDelta::days(1)), None, None)
        .await
        .expect("lists");
    assert!(future.hosts.is_empty());
    let since = f
        .service
        .test_hosts_page(&f.admin, Some(Utc::now() - TimeDelta::days(1)), None, None)
        .await
        .expect("lists");
    assert_eq!(since.hosts.len(), 3);

    // two people change a host from the same form
    let host = first.hosts[0].clone();
    let seen = Precondition::UpdatedAt(host.updated_at);
    let noted = HostFields {
        notes: Some("lab 4".to_owned()),
        ..HostFields::new("a-host")
    };
    let changed = f
        .service
        .update_test_host(&f.admin, host.id, &noted, seen)
        .await
        .expect("the first applies");
    let with_users = host_fields("a-host", &["svc_art"], None);
    let refused = f
        .service
        .update_test_host(&f.admin, host.id, &with_users, seen)
        .await
        .expect_err("the second is refused");
    assert!(
        matches!(&refused, ServiceError::StaleWrite(why)
            if why == "test host a-host was changed by someone else since you loaded it"),
        "{refused}"
    );
    let current = f.service.test_host(&f.admin, host.id).await.expect("reads");
    assert_eq!(
        (current.notes.as_deref(), current.usernames.len()),
        (Some("lab 4"), 0)
    );
    f.service
        .update_test_host(
            &f.admin,
            host.id,
            &with_users,
            Precondition::UpdatedAt(changed.updated_at),
        )
        .await
        .expect("made from what's there, it applies");
    // a host can't be claimed absent
    assert!(matches!(
        f.service
            .update_test_host(&f.admin, host.id, &with_users, Precondition::Absent)
            .await,
        Err(ServiceError::StaleWrite(_))
    ));
}

// The audit tests' rows (PLAN.md 5.3), one for each write here. Their database has other tests'
// rows, so these use a catalog test and hosts of their own.

const AUDIT_GUID: &str = "acacacac-1111-4111-8111-111111111111";
const AUDIT_SIGNATURE: &str = "acacacac-2222-4222-8222-222222222222";

async fn audit_fixture(db: &Db, prefix: &'static str) -> Fx {
    let fx = fixture_named(db, prefix).await;
    catalog_test(db, AUDIT_GUID, "T1059.001", &["windows"]).await;
    fx
}

fn timers_json() -> Value {
    json!({"kind": "internal", "id": "scheduler:svs_run_timers"})
}

fn expectation_target(signature: &str) -> (String, String) {
    (
        "svs_expectation".to_owned(),
        format!("{AUDIT_GUID}/windows/{signature}"),
    )
}

pub(crate) async fn set_svs_expectation_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-exp").await;
    let decide = async |state: &str, reason: Option<&str>| {
        f.service
            .set_svs_expectation(
                &f.admin,
                AUDIT_GUID,
                Some("windows"),
                AUDIT_SIGNATURE,
                state,
                reason,
                None,
                Precondition::None,
                t0(),
            )
            .await
            .expect("decides")
    };
    decide("expected", Some("the macro")).await;
    let row = last_audit(db).await;
    let expected = json!({
        "state": "expected", "reason": "the macro", "signature_family": null,
        "signature_name": null, "decided_from_run": null,
    });
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_svs_expectation".to_owned(),
            target: expectation_target(AUDIT_SIGNATURE),
            before: None,
            after: Some(expected.clone()),
            details: json!({}),
        }
    );
    decide("rejected", None).await;
    let changed = last_audit(db).await;
    assert_eq!(
        (changed.before, changed.after),
        (
            Some(expected),
            Some(json!({
                "state": "rejected", "reason": null, "signature_family": null,
                "signature_name": null, "decided_from_run": null,
            }))
        )
    );
    row.action
}

pub(crate) async fn remove_svs_expectation_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-unexp").await;
    let signature = "acacacac-3333-4333-8333-333333333333";
    f.expect(AUDIT_GUID, signature, "rejected", "windows").await;
    f.service
        .remove_svs_expectation(&f.admin, AUDIT_GUID, "windows", signature)
        .await
        .expect("removes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_svs_expectation".to_owned(),
            target: expectation_target(signature),
            before: Some(json!({
                "state": "rejected", "reason": null, "signature_family": null,
                "signature_name": null, "decided_from_run": null,
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn set_svs_ignore_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-ign").await;
    let signature = "acacacac-4444-4444-8444-444444444444";
    let ignore = async |reason: &str| {
        f.service
            .set_svs_ignore(
                &f.admin,
                signature,
                Some(AUDIT_GUID),
                Some(reason),
                Precondition::None,
                t0(),
            )
            .await
            .expect("ignores")
    };
    ignore("winrm").await;
    let row = last_audit(db).await;
    let added = json!({"scope": "test", "reason": "winrm", "signature_family": null,
                       "signature_name": null});
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_svs_ignore".to_owned(),
            target: ("svs_ignore".to_owned(), format!("{AUDIT_GUID}/{signature}")),
            before: None,
            after: Some(added.clone()),
            details: json!({}),
        }
    );
    ignore("the launcher").await;
    let changed = last_audit(db).await;
    assert_eq!(changed.before, Some(added));
    assert_eq!(
        changed.after.expect("an after")["reason"],
        json!("the launcher")
    );
    row.action
}

pub(crate) async fn remove_svs_ignore_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-unign").await;
    let signature = "acacacac-5555-4555-8555-555555555555";
    f.ignore(signature, Some(AUDIT_GUID)).await;
    f.service
        .remove_svs_ignore(&f.admin, signature, Some(AUDIT_GUID))
        .await
        .expect("removes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_svs_ignore".to_owned(),
            target: ("svs_ignore".to_owned(), format!("{AUDIT_GUID}/{signature}")),
            before: Some(
                json!({"scope": "test", "reason": null, "signature_family": null,
                                "signature_name": null})
            ),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn set_svs_test_settings_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-set").await;
    let guid = "acacacac-6666-4666-8666-666666666666";
    catalog_test(db, guid, "T1105", &["windows"]).await;
    f.service
        .set_svs_test_settings(&f.admin, guid, Some(90), true)
        .await
        .expect("sets");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_svs_test_settings".to_owned(),
            target: ("svs_test_settings".to_owned(), guid.to_owned()),
            before: None,
            after: Some(json!({"observation_minutes": 90, "holds_host": true})),
            details: json!({}),
        }
    );
    // setting what is set writes nothing; a change keeps both sides
    let audits = audit_rows(db).await.len();
    f.service
        .set_svs_test_settings(&f.admin, guid, Some(90), true)
        .await
        .expect("the same");
    assert_eq!(audit_rows(db).await.len(), audits);
    f.service
        .set_svs_test_settings(&f.admin, guid, None, false)
        .await
        .expect("changes");
    let changed = last_audit(db).await;
    assert_eq!(
        (changed.before, changed.after),
        (
            Some(json!({"observation_minutes": 90, "holds_host": true})),
            Some(json!({"observation_minutes": null, "holds_host": false}))
        )
    );
    row.action
}

pub(crate) async fn remove_svs_test_settings_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-unset").await;
    let guid = "acacacac-7777-4777-8777-777777777777";
    catalog_test(db, guid, "T1105", &["windows"]).await;
    f.service
        .set_svs_test_settings(&f.admin, guid, Some(15), false)
        .await
        .expect("sets");
    f.service
        .remove_svs_test_settings(&f.admin, guid)
        .await
        .expect("removes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_svs_test_settings".to_owned(),
            target: ("svs_test_settings".to_owned(), guid.to_owned()),
            before: Some(json!({"observation_minutes": 15, "holds_host": false})),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// test_expectations.py's `test_exclude_read_replace_and_bring_back`'s AUDIT records (batch 10): an
/// exclusion's row keeps its reason, and excluding again keeps both.
pub(crate) async fn set_svs_test_exclusion_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-excl").await;
    let guid = "acacacac-9999-4999-8999-999999999999";
    catalog_test(db, guid, "T1105", &["windows"]).await;
    f.service
        .set_svs_test_exclusion(&f.admin, guid, "  no PowerShell on our endpoints ", t0())
        .await
        .expect("excludes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_svs_test_exclusion".to_owned(),
            target: ("svs_test_exclusion".to_owned(), guid.to_owned()),
            before: None,
            after: Some(json!({"reason": "no PowerShell on our endpoints"})),
            details: json!({}),
        }
    );
    f.service
        .set_svs_test_exclusion(&f.admin, guid, "retired software", t0())
        .await
        .expect("excludes again");
    let changed = last_audit(db).await;
    assert_eq!(
        (changed.before, changed.after),
        (
            Some(json!({"reason": "no PowerShell on our endpoints"})),
            Some(json!({"reason": "retired software"}))
        )
    );
    row.action
}

pub(crate) async fn remove_svs_test_exclusion_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-incl").await;
    let guid = "acacacac-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    catalog_test(db, guid, "T1105", &["windows"]).await;
    f.service
        .set_svs_test_exclusion(&f.admin, guid, "retired software", t0())
        .await
        .expect("excludes");
    f.service
        .remove_svs_test_exclusion(&f.admin, guid)
        .await
        .expect("brings it back");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_svs_test_exclusion".to_owned(),
            target: ("svs_test_exclusion".to_owned(), guid.to_owned()),
            before: Some(json!({"reason": "retired software"})),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn compute_svs_result_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-res").await;
    let run = f.run(db, AUDIT_GUID).await;
    fires(db, &run, "acacacac-8888-4888-8888-888888888888").await;
    f.compute(&run).await;
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: timers_json(),
            action: "compute_svs_result".to_owned(),
            target: ("svs_run".to_owned(), run.uuid.to_string()),
            before: Some(json!({"result": {}})),
            after: Some(json!({"result": {"candidate": 1}})),
            details: json!({"call": "result", "rows_changed": 1}),
        }
    );
    // a computation that finds the result as it is writes nothing
    let audits = audit_rows(db).await.len();
    f.compute(&run).await;
    assert_eq!(audit_rows(db).await.len(), audits);
    row.action
}

pub(crate) async fn add_svs_run_comment_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-com").await;
    let run = f.registered(AUDIT_GUID, "windows", None, t0()).await;
    let added = f
        .service
        .add_svs_run_comment(&f.admin, run.uuid, "a secret someone pasted", t0())
        .await
        .expect("adds");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_svs_run_comment".to_owned(),
            target: ("svs_run_comment".to_owned(), added.id.to_string()),
            before: None,
            // its size, never its text
            after: Some(json!({"run": run.uuid, "chars": 23})),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn update_svs_run_comment_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-edit").await;
    let run = f.registered(AUDIT_GUID, "windows", None, t0()).await;
    let added = f
        .service
        .add_svs_run_comment(&f.admin, run.uuid, "first", t0())
        .await
        .expect("adds");
    f.service
        .update_svs_run_comment(&f.admin, run.uuid, added.id, "second, longer")
        .await
        .expect("changes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "update_svs_run_comment".to_owned(),
            target: ("svs_run_comment".to_owned(), added.id.to_string()),
            before: Some(json!({"run": run.uuid, "chars": 5})),
            after: Some(json!({"run": run.uuid, "chars": 14})),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn delete_svs_run_comment_records_its_row(db: &Db) -> String {
    let f = audit_fixture(db, "audit-del").await;
    let run = f.registered(AUDIT_GUID, "windows", None, t0()).await;
    let added = f
        .service
        .add_svs_run_comment(&f.admin, run.uuid, "gone", t0())
        .await
        .expect("adds");
    f.service
        .delete_svs_run_comment(&f.admin, run.uuid, added.id)
        .await
        .expect("deletes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_svs_run_comment".to_owned(),
            target: ("svs_run_comment".to_owned(), added.id.to_string()),
            before: Some(json!({"run": run.uuid, "chars": 4})),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// What `every_write_fails_when_its_audit_fails` sets up before the audit breaks: a decision, an
/// ignore and settings to change and remove, a comment of the actor's, and a run whose result has a
/// row to write.
pub(crate) struct BeforeTheAuditBreaks {
    f: Fx,
    run: Run,
    comment: i64,
}

const BROKEN_SIGNATURE: &str = "acacacac-9999-4999-8999-999999999999";
/// A test excluded before the audit breaks.
const EXCLUDED_GUID: &str = "acacacac-cccc-4ccc-8ccc-cccccccccccc";

pub(crate) async fn before_the_audit_breaks(db: &Db) -> BeforeTheAuditBreaks {
    let f = audit_fixture(db, "broken-res").await;
    let run = f.run(db, AUDIT_GUID).await;
    fires(db, &run, "acacacac-aaaa-4aaa-8aaa-aaaaaaaaaaaa").await;
    f.expect(AUDIT_GUID, BROKEN_SIGNATURE, "expected", "windows")
        .await;
    f.ignore(BROKEN_SIGNATURE, Some(AUDIT_GUID)).await;
    f.service
        .set_svs_test_settings(&f.admin, AUDIT_GUID, Some(30), false)
        .await
        .expect("sets");
    catalog_test(db, EXCLUDED_GUID, "T1105", &["windows"]).await;
    f.service
        .set_svs_test_exclusion(&f.admin, EXCLUDED_GUID, "before", t0())
        .await
        .expect("excludes");
    let comment = f
        .service
        .add_svs_run_comment(&f.admin, run.uuid, "before", t0())
        .await
        .expect("adds")
        .id;
    BeforeTheAuditBreaks { f, run, comment }
}

/// Each write here, with the audit broken: its name and the error it gave.
pub(crate) async fn attempts_with_the_audit_broken(
    before: &BeforeTheAuditBreaks,
    actor: &Actor,
) -> Vec<(&'static str, ServiceError)> {
    let s = &before.f.service;
    let other = "acacacac-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    vec![
        (
            "set_svs_expectation",
            s.set_svs_expectation(
                actor,
                AUDIT_GUID,
                Some("windows"),
                other,
                "expected",
                None,
                None,
                Precondition::None,
                t0(),
            )
            .await
            .map(|_| ())
            .expect_err("refused"),
        ),
        (
            "remove_svs_expectation",
            s.remove_svs_expectation(actor, AUDIT_GUID, "windows", BROKEN_SIGNATURE)
                .await
                .expect_err("refused"),
        ),
        (
            "set_svs_ignore",
            s.set_svs_ignore(
                actor,
                other,
                Some(AUDIT_GUID),
                None,
                Precondition::None,
                t0(),
            )
            .await
            .map(|_| ())
            .expect_err("refused"),
        ),
        (
            "remove_svs_ignore",
            s.remove_svs_ignore(actor, BROKEN_SIGNATURE, Some(AUDIT_GUID))
                .await
                .expect_err("refused"),
        ),
        (
            "set_svs_test_settings",
            s.set_svs_test_settings(actor, AUDIT_GUID, Some(45), true)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "remove_svs_test_settings",
            s.remove_svs_test_settings(actor, AUDIT_GUID)
                .await
                .expect_err("refused"),
        ),
        (
            "set_svs_test_exclusion",
            s.set_svs_test_exclusion(actor, AUDIT_GUID, "after", t0())
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "remove_svs_test_exclusion",
            s.remove_svs_test_exclusion(actor, EXCLUDED_GUID)
                .await
                .expect_err("refused"),
        ),
        (
            "compute_svs_result",
            s.compute_svs_result(&timers(), before.run.uuid, t0())
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_svs_run_comment",
            s.add_svs_run_comment(actor, before.run.uuid, "after", t0())
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "update_svs_run_comment",
            s.update_svs_run_comment(actor, before.run.uuid, before.comment, "changed")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_svs_run_comment",
            s.delete_svs_run_comment(actor, before.run.uuid, before.comment)
                .await
                .expect_err("refused"),
        ),
    ]
}

/// What the writes here would have changed, to compare before and after.
pub(crate) async fn decision_rows(db: &Db) -> Vec<String> {
    let mut rows = Vec::new();
    for query in [
        "SELECT 'expectation ' || signature_uuid || ' ' || state || ' ' || updated_at::text
         FROM svs.expectations ORDER BY id",
        "SELECT 'ignore ' || signature_uuid || ' ' || updated_at::text FROM svs.ignores ORDER BY id",
        "SELECT 'settings ' || test_guid::text || ' ' || updated_at::text
         FROM svs.test_settings ORDER BY id",
        "SELECT 'exclusion ' || test_guid::text || ' ' || reason || ' ' || updated_at::text
         FROM svs.test_exclusions ORDER BY id",
        "SELECT 'result ' || signature_uuid || ' ' || updated_at::text
         FROM svs.run_results ORDER BY id",
        "SELECT 'comment ' || comment || ' ' || updated_at::text FROM svs.run_comments ORDER BY id",
        "SELECT 'state ' || run_id::text || ' ' || generation::text || ' ' || stale::text
         FROM svs.run_result_state ORDER BY run_id",
    ] {
        rows.extend(
            sqlx::query_scalar::<_, String>(query)
                .fetch_all(db.pool())
                .await
                .expect("reads"),
        );
    }
    rows
}
pub(crate) mod coverage;
