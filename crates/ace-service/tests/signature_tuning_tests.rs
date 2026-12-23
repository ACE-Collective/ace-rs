//! The signature tuning queue (PLAN.md 5.17). ace3 `6f0db92e`'s cases in
//! `tests/saq/test_signature_tuning.py`, and where each is here:
//!
//! - `TestRequesting`: `test_one_request_per_signature_on_each_alert_and_one_item_per_signature` is
//!   `one_request_per_signature_on_each_alert_and_one_item_per_signature`;
//!   `test_a_request_records_the_signature_version_that_fired` and
//!   `test_a_signature_with_several_versions_on_an_alert_takes_the_newest` are
//!   `a_signature_is_requested_at_its_newest_detection_on_the_alert`;
//!   `test_a_second_request_joins_the_open_item_and_moves_it`,
//!   `test_dispositioning_the_same_alert_again_adds_nothing` and
//!   `test_a_request_after_the_item_closed_opens_a_new_one` are the tests of those names;
//!   `test_an_alert_without_detections_requests_nothing` is
//!   `an_alert_without_detections_requests_nothing`; `test_only_the_chosen_signatures_are_requested`,
//!   `test_a_chosen_signature_that_is_not_on_the_alert_is_ignored`,
//!   `test_no_chosen_signatures_request_nothing` and `test_no_alerts_request_nothing` are
//!   `only_the_chosen_signatures_on_the_alerts_are_requested`;
//!   `test_requests_are_audited_with_the_requester` is `request_signature_tuning_records_its_row` and
//!   `a_request_is_logged_with_its_ids`;
//!   `test_concurrent_requests_over_the_same_signatures_open_one_item_each` is
//!   `concurrent_requests_over_the_same_signatures_open_one_item_each`.
//! - `TestLiveness`'s one case is `a_request_goes_dead_when_its_alert_is_no_longer_fp`.
//! - `TestAlertStatus`: each case is the test of its name here, the withdraw matrix
//!   (`test_who_may_withdraw_the_alerts_request`) `who_may_withdraw_the_alerts_request`, and
//!   `test_the_statement_count_does_not_grow_with_the_signatures` counts the statements sqlx logs.
//!   `test_the_rows_read_do_not_grow_with_the_items_table` has none: it guards against a MySQL plan,
//!   an IN subquery with an aggregate that scans every item, which the join on each signature's
//!   largest id over `items_by_signature` doesn't have, and Postgres's per-table counters reach
//!   another connection only when that one flushes them, which a test would have to wait for.
//! - `TestStates`: `test_each_allowed_transition`, `test_every_other_transition_conflicts`,
//!   `test_tuning_records_the_version_and_comment` and `test_an_unknown_item` are
//!   `each_allowed_transition_and_every_other_conflicts`, `set_signature_tuning_state_records_its_row`
//!   and `an_unknown_item_or_request_is_not_found`;
//!   `test_a_comment_or_version_where_none_is_recorded_is_refused` is
//!   `a_comment_or_version_where_none_is_recorded_is_refused`, whose `unknown` state is a value
//!   `TuningState` can't hold, so it's `ace-api`'s `a_state_change_is_checked`.
//! - `TestWithdrawing`: each case is the test of its name, the requester's
//!   `withdraw_signature_tuning_request_records_its_row` too, and the INFO line ace3's two cases check
//!   is checked by the same two here; `test_an_unknown_request` is
//!   `an_unknown_item_or_request_is_not_found`. `test_a_request_on_an_alert_this_node_does_not_show`
//!   has none: ace-rs has no node scope (`ace_service`'s `signature_tuning` docs).
//! - `test_deleting_an_alert_deletes_its_requests` is `deleting_an_alert_deletes_its_requests`.
//!
//! And from `tests/aceapi_v2/signature_tuning/test_router.py`, the cases that are the service's: the
//! filters, keyset pages and `changed_since` are `the_queue_lists_the_active_items_with_a_live_request`,
//! `the_filters_select_items`, `items_page_by_keyset` and `a_changed_since_pull_pages_by_update_and_settles`;
//! the requests' `live` and `can_withdraw` are `an_items_requests_say_who_may_withdraw_them`.
use crate::common::*;
use ace_service::filters::{FilterEntry, FilterScreen};
use ace_service::{ALL_REQUESTS_WITHDRAWN, AlertSignature, TuningItem, TuningQuery, TuningState};

const SIG_A: &str = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const SIG_B: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
const SIG_C: &str = "cccccccc-3333-4333-8333-cccccccccccc";

/// An alert dispositioned FALSE_POSITIVE with a detection of each signature, at version `v1`.
async fn flagged(db: &Db, signatures: &[&str]) -> Uuid {
    let root = an_alert(db).await;
    disposition(db, root, "FALSE_POSITIVE").await;
    for signature in signatures {
        detect(db, root, signature, "v1", None, 0).await;
    }
    root
}

/// A detection of `signature` on `root`, made `hours` from now.
async fn detect(
    db: &Db,
    root: Uuid,
    signature: &str,
    version: &str,
    family: Option<&str>,
    hours: i32,
) {
    sqlx::query(
        "INSERT INTO analysis.detections
             (root_id, description, signature_uuid, signature_version, signature_family, created_at)
         VALUES ($1, 'rule ' || $2 || ' at ' || $3, $2, $3, $4, now() + make_interval(hours => $5))",
    )
    .bind(root)
    .bind(signature)
    .bind(version)
    .bind(family)
    .bind(hours)
    .execute(db.pool())
    .await
    .expect("detects");
}

async fn disposition(db: &Db, root: Uuid, disposition: &str) {
    sqlx::query(
        "UPDATE analysis.roots
         SET disposition = $2, dispositioned_at = now(),
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
         WHERE id = $1",
    )
    .bind(root)
    .bind(disposition)
    .execute(db.pool())
    .await
    .expect("dispositions it");
}

/// An analyst who reads and writes alerts and holds `more`.
async fn analyst(service: &Service, db: &Db, name: &str, more: &[(&str, &str)]) -> Actor {
    let mut grants = vec![("alert", "read"), ("alert", "write")];
    grants.extend_from_slice(more);
    holding(service, db, name, &grants).await
}

/// Each item of `signature`, oldest first, as (id, state, family, closed_by_user_id).
async fn items_of(db: &Db, signature: &str) -> Vec<(i64, String, Option<String>, Option<Uuid>)> {
    sqlx::query_as(
        "SELECT id, state, signature_family, closed_by_user_id FROM tuning.items
         WHERE signature_uuid = $1 ORDER BY id",
    )
    .bind(signature)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// The one item of `signature`.
async fn item_of(db: &Db, signature: &str) -> i64 {
    let items = items_of(db, signature).await;
    assert_eq!(items.len(), 1, "{items:?}");
    items[0].0
}

/// An item's requests as (alert, version, user, comment), by id.
async fn requests_of(
    db: &Db,
    item: i64,
) -> Vec<(Uuid, Option<String>, Option<Uuid>, Option<String>)> {
    sqlx::query_as(
        "SELECT root_id, signature_version, user_id, comment FROM tuning.requests
         WHERE item_id = $1 ORDER BY id",
    )
    .bind(item)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

async fn request_id(db: &Db, item: i64, root: Uuid) -> i64 {
    sqlx::query_scalar("SELECT id FROM tuning.requests WHERE item_id = $1 AND root_id = $2")
        .bind(item)
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("a request")
}

/// (last_requested_at, updated_at) of an item.
async fn times_of(db: &Db, item: i64) -> (DateTime<Utc>, DateTime<Utc>) {
    sqlx::query_as("SELECT last_requested_at, updated_at FROM tuning.items WHERE id = $1")
        .bind(item)
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

async fn request(
    service: &Service,
    actor: &Actor,
    alerts: &[Uuid],
) -> ace_service::TuningRequested {
    service
        .request_signature_tuning(actor, alerts, None, None)
        .await
        .expect("requests")
}

async fn set_state(service: &Service, actor: &Actor, item: i64, state: TuningState) -> TuningItem {
    service
        .set_signature_tuning_state(actor, item, state, None, None)
        .await
        .expect("changes the state")
}

use chrono::{DateTime, Utc};

#[tokio::test]
async fn one_request_per_signature_on_each_alert_and_one_item_per_signature() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let (first, second) = (
        flagged(db, &[SIG_A, SIG_B]).await,
        flagged(db, &[SIG_B]).await,
    );

    let requested = service
        .request_signature_tuning(&me, &[first, second], Some("noisy rule\r\nagain  "), None)
        .await
        .expect("requests");

    assert_eq!(
        (
            requested.signatures.clone(),
            requested.created,
            requested.alerts_without_detections.clone()
        ),
        (vec![SIG_A.to_owned(), SIG_B.to_owned()], 3, vec![])
    );
    let (item_a, item_b) = (item_of(db, SIG_A).await, item_of(db, SIG_B).await);
    assert_eq!(requested.items, [item_a, item_b]);
    assert_eq!(items_of(db, SIG_A).await[0].1, "open");
    assert_eq!(items_of(db, SIG_A).await[0].2, None);
    assert_eq!(
        requests_of(db, item_a).await,
        [(
            first,
            Some("v1".to_owned()),
            Some(actor_id(&me).0),
            Some("noisy rule\nagain".to_owned())
        )]
    );
    let mut on_b: Vec<Uuid> = requests_of(db, item_b).await.iter().map(|r| r.0).collect();
    on_b.sort();
    let mut want = vec![first, second];
    want.sort();
    assert_eq!(on_b, want);
}

#[tokio::test]
async fn a_signature_is_requested_at_its_newest_detection_on_the_alert() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    detect(db, alert, SIG_A, "v-new", Some("yara"), 1).await;
    detect(db, alert, SIG_A, "v-old", Some("hunt"), -1).await;

    request(&service, &me, &[alert]).await;

    let item = item_of(db, SIG_A).await;
    assert_eq!(requests_of(db, item).await[0].1.as_deref(), Some("v-new"));
    // the family of the newest detection
    assert_eq!(items_of(db, SIG_A).await[0].2.as_deref(), Some("yara"));
}

#[tokio::test]
async fn a_second_request_joins_the_open_item_and_moves_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let (first, second) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(&service, &me, &[first]).await;
    let item = item_of(db, SIG_A).await;
    let (requested_at, updated_at) = times_of(db, item).await;

    request(&service, &me, &[second]).await;

    assert_eq!(item_of(db, SIG_A).await, item);
    assert_eq!(requests_of(db, item).await.len(), 2);
    let (requested_after, updated_after) = times_of(db, item).await;
    assert!(requested_after > requested_at);
    assert!(updated_after > updated_at);
}

#[tokio::test]
async fn dispositioning_the_same_alert_again_adds_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;
    let times = times_of(db, item).await;
    let audits = audit_rows(db).await.len();

    let again = request(&service, &me, &[alert]).await;

    assert_eq!(again.created, 0);
    assert_eq!(requests_of(db, item).await.len(), 1);
    assert_eq!(times_of(db, item).await, times);
    // a write that changed nothing has no row
    assert_eq!(audit_rows(db).await.len(), audits);
}

#[tokio::test]
async fn a_request_after_the_item_closed_opens_a_new_one() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let closed = item_of(db, SIG_A).await;
    service
        .set_signature_tuning_state(&me, closed, TuningState::Tuned, None, Some("abc123"))
        .await
        .expect("tunes");

    request(&service, &me, &[alert]).await;

    let items = items_of(db, SIG_A).await;
    assert_eq!(items.len(), 2);
    assert_eq!((items[0].0, items[0].1.as_str()), (closed, "tuned"));
    assert_eq!(items[1].1, "open");
    assert_eq!(requests_of(db, closed).await.len(), 1);
    assert_eq!(requests_of(db, items[1].0).await.len(), 1);
}

#[tokio::test]
async fn an_alert_without_detections_requests_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let (bare, flagged) = (flagged(db, &[]).await, flagged(db, &[SIG_A]).await);
    // a detection without a signature is no signature to tune
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, description) VALUES ($1, 'no signature')",
    )
    .bind(bare)
    .execute(db.pool())
    .await
    .expect("detects");

    let requested = request(&service, &me, &[bare, flagged]).await;

    assert_eq!(requested.signatures, [SIG_A]);
    assert_eq!(requested.alerts_without_detections, [bare]);
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM tuning.items")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(all, 1);
}

/// A signature uuid longer than ace3's 36 characters, which a detection here may carry, is neither
/// listed nor requested, and the alert's other signature still is; an alert whose only one is that
/// long has none to tune.
#[tokio::test]
async fn a_signature_uuid_over_36_characters_is_left_out() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let long = "l".repeat(37);
    let (both, only_long) = (
        flagged(db, &[SIG_A, &long]).await,
        flagged(db, &[&long]).await,
    );

    let listed = service
        .alert_signature_tuning(&me, both)
        .await
        .expect("lists them");
    assert_eq!(
        listed
            .iter()
            .map(|s| s.signature_uuid.as_str())
            .collect::<Vec<_>>(),
        [SIG_A]
    );
    let requested = request(&service, &me, &[both, only_long]).await;

    assert_eq!(
        (
            requested.signatures,
            requested.created,
            requested.alerts_without_detections
        ),
        (vec![SIG_A.to_owned()], 1, vec![only_long])
    );
    assert_eq!(requests_of(db, item_of(db, SIG_A).await).await.len(), 1);
    assert!(items_of(db, &long).await.is_empty());
}

/// At most 1000 alerts at once, and a comment of at most 65535 characters on a request or a closed
/// item: past either is `InvalidRequest`, and nothing is written.
#[tokio::test]
async fn the_alert_cap_and_the_comment_lengths_are_refused() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    let invalid = |result: Result<(), ServiceError>, case: &str| {
        assert!(
            matches!(result, Err(ServiceError::InvalidRequest(_))),
            "{case}: {result:?}"
        );
    };

    // the alert named and 1000 more, none of them existing
    let mut alerts = vec![alert];
    alerts.extend((1..=1000u128).map(Uuid::from_u128));
    invalid(
        service
            .request_signature_tuning(&me, &alerts, None, None)
            .await
            .map(|_| ()),
        "1001 alerts",
    );
    assert!(items_of(db, SIG_A).await.is_empty());
    // 1000 are taken
    alerts.pop();
    assert_eq!(request(&service, &me, &alerts).await.created, 1);
    let item = item_of(db, SIG_A).await;
    sqlx::query("DELETE FROM tuning.requests")
        .execute(db.pool())
        .await
        .expect("clears them");

    let long = "x".repeat(65536);
    invalid(
        service
            .request_signature_tuning(&me, &[alert], Some(&long), None)
            .await
            .map(|_| ()),
        "a request's comment",
    );
    assert!(requests_of(db, item).await.is_empty());
    invalid(
        service
            .set_signature_tuning_state(&me, item, TuningState::Declined, Some(&long), None)
            .await
            .map(|_| ()),
        "a resolution comment",
    );
    assert_eq!(items_of(db, SIG_A).await[0].1, "open");
}

#[tokio::test]
async fn only_the_chosen_signatures_on_the_alerts_are_requested() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let (first, second) = (
        flagged(db, &[SIG_A, SIG_B]).await,
        flagged(db, &[SIG_B, SIG_C]).await,
    );
    let chosen = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    // only the chosen ones
    let requested = service
        .request_signature_tuning(&me, &[first, second], None, Some(&chosen(&[SIG_B])))
        .await
        .expect("requests");
    assert_eq!(
        (requested.signatures, requested.created),
        (vec![SIG_B.to_owned()], 2)
    );
    assert!(items_of(db, SIG_A).await.is_empty() && items_of(db, SIG_C).await.is_empty());

    // a chosen signature that isn't on the alert is ignored
    let requested = service
        .request_signature_tuning(&me, &[first], None, Some(&chosen(&[SIG_A, SIG_C])))
        .await
        .expect("requests");
    assert_eq!(
        (requested.signatures, requested.created),
        (vec![SIG_A.to_owned()], 1)
    );
    assert!(items_of(db, SIG_C).await.is_empty());

    // none chosen, or no alerts, request nothing; the alert isn't one with nothing to tune
    let audits = audit_rows(db).await.len();
    let requested = service
        .request_signature_tuning(&me, &[second], None, Some(&[]))
        .await
        .expect("requests nothing");
    assert_eq!(requested, ace_service::TuningRequested::default());
    assert_eq!(
        request(&service, &me, &[]).await,
        ace_service::TuningRequested::default()
    );
    assert!(items_of(db, SIG_C).await.is_empty());
    assert_eq!(audit_rows(db).await.len(), audits);
}

pub(crate) async fn request_signature_tuning_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    let alert = flagged(db, &[SIG_A, SIG_B]).await;
    let requested = service
        .request_signature_tuning(&actor, &[alert], Some("noisy"), None)
        .await
        .expect("requests");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "request_signature_tuning".to_owned(),
            target: (
                "tuning_items".to_owned(),
                format!("{},{}", requested.items[0], requested.items[1])
            ),
            before: None,
            after: Some(json!({
                "alerts": [alert],
                "signatures": [SIG_A, SIG_B],
                "created": 2,
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn request_monitor_tuning_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    let (item, created) = service
        .request_monitor_tuning(
            &actor,
            SIG_C,
            Some("hunt"),
            None,
            "data_health",
            "finding:audit",
            None,
        )
        .await
        .expect("requests");
    assert!(created);
    let row = last_audit(db).await;
    assert_eq!(row.target, ("tuning_items".to_owned(), item.to_string()));
    assert_eq!(
        row.after,
        Some(serde_json::json!({
            "signature_uuid": SIG_C, "monitor": "data_health", "reference": "finding:audit",
        }))
    );
    row.action
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_is_logged_with_its_ids() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A, SIG_B]).await;

    let logs = LogCapture::this_thread();
    let requested = request(&service, &me, &[alert]).await;
    let text = logs.text();
    drop(logs);

    let line = text
        .lines()
        .find(|line| line.contains("requested signature tuning"))
        .unwrap_or_else(|| panic!("no line in {text}"));
    assert!(line.contains(" INFO "), "{line}");
    for id in [
        alert.to_string(),
        SIG_A.to_owned(),
        SIG_B.to_owned(),
        requested.items[0].to_string(),
    ] {
        assert!(line.contains(&id), "{id} in {line}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_over_the_same_signatures_open_one_item_each() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let mut alerts = Vec::new();
    for _ in 0..6 {
        alerts.push(flagged(db, &[SIG_A, SIG_B, SIG_C]).await);
    }
    let first: Vec<Uuid> = alerts[..4].to_vec();
    let second: Vec<Uuid> = alerts[2..].iter().rev().copied().collect();

    let (one, two) = tokio::join!(
        service.request_signature_tuning(&me, &first, None, None),
        service.request_signature_tuning(&me, &second, None, None),
    );

    one.expect("the first requests");
    two.expect("the second requests");
    for signature in [SIG_A, SIG_B, SIG_C] {
        let item = item_of(db, signature).await;
        assert_eq!(requests_of(db, item).await.len(), 6, "{signature}");
    }
}

#[tokio::test]
async fn a_request_goes_dead_when_its_alert_is_no_longer_fp() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "read")]).await;
    let (alert, other) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(&service, &me, &[alert, other]).await;
    let item = item_of(db, SIG_A).await;
    let counts = async || {
        let item = service
            .signature_tuning_item(&me, item)
            .await
            .expect("reads");
        (item.live_requests, item.total_requests)
    };

    disposition(db, alert, "DELIVERY").await;
    assert_eq!(counts().await, (1, 2));

    // and live again when it goes back to FP
    disposition(db, alert, "FALSE_POSITIVE").await;
    assert_eq!(counts().await, (2, 2));
}

/// The alert's signatures' statuses as the reader sees them, by signature.
async fn statuses(
    service: &Service,
    actor: &Actor,
    alert: Uuid,
) -> BTreeMap<String, Option<ace_service::AlertTuningStatus>> {
    service
        .alert_signature_tuning(actor, alert)
        .await
        .expect("reads")
        .into_iter()
        .map(|s: AlertSignature| (s.signature_uuid, s.status))
        .collect()
}

async fn status(
    service: &Service,
    actor: &Actor,
    alert: Uuid,
    signature: &str,
) -> ace_service::AlertTuningStatus {
    statuses(service, actor, alert)
        .await
        .remove(signature)
        .flatten()
        .unwrap_or_else(|| panic!("no status of {signature}"))
}

#[tokio::test]
async fn an_open_item_has_its_state_live_count_and_opening_time() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let (alert, second, third) = (
        flagged(db, &[SIG_A]).await,
        flagged(db, &[SIG_A]).await,
        flagged(db, &[SIG_A]).await,
    );
    request(&service, &me, &[alert, second, third]).await;
    disposition(db, third, "DELIVERY").await;
    let item = item_of(db, SIG_A).await;
    let opened: DateTime<Utc> =
        sqlx::query_scalar("SELECT opened_at FROM tuning.items WHERE id = $1")
            .bind(item)
            .fetch_one(db.pool())
            .await
            .expect("reads");

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (status.state, status.live_requests, status.opened_at),
        (TuningState::Open, 2, opened)
    );
    assert_eq!(
        (status.closed_at, status.resolution_comment.clone()),
        (None, None)
    );
    assert_eq!(
        status.text(),
        format!(
            "open · 2 live requests · opened {}",
            opened.format("%Y-%m-%d %H:%M:%S UTC")
        )
    );
}

#[tokio::test]
async fn an_item_in_progress_is_still_the_signatures_status() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    set_state(
        &service,
        &me,
        item_of(db, SIG_A).await,
        TuningState::InProgress,
    )
    .await;

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (status.state, status.live_requests),
        (TuningState::InProgress, 1)
    );
    assert!(
        status
            .text()
            .starts_with("in progress · 1 live request · opened "),
        "{}",
        status.text()
    );
}

#[tokio::test]
async fn the_latest_closed_item_when_none_is_open() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    service
        .set_signature_tuning_state(
            &me,
            item_of(db, SIG_A).await,
            TuningState::Declined,
            Some("working as intended"),
            None,
        )
        .await
        .expect("declines");
    request(&service, &me, &[alert]).await;
    let latest = items_of(db, SIG_A).await[1].0;
    let tuned = service
        .set_signature_tuning_state(
            &me,
            latest,
            TuningState::Tuned,
            Some("narrowed the string"),
            None,
        )
        .await
        .expect("tunes");

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (
            status.state,
            status.resolution_comment.as_deref(),
            status.closed_at
        ),
        (
            TuningState::Tuned,
            Some("narrowed the string"),
            tuned.closed_at
        )
    );
    // a closed item's requests are its history: none to count as live, none to withdraw
    assert_eq!(
        (status.live_requests, status.request, status.can_withdraw),
        (0, None, false)
    );
    assert_eq!(
        status.text(),
        format!(
            "tuned {}",
            tuned
                .closed_at
                .expect("closed")
                .format("%Y-%m-%d %H:%M:%S UTC")
        )
    );
}

#[tokio::test]
async fn an_open_item_comes_before_an_earlier_closed_one() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    service
        .set_signature_tuning_state(
            &me,
            item_of(db, SIG_A).await,
            TuningState::Tuned,
            Some("narrowed"),
            None,
        )
        .await
        .expect("tunes");
    request(&service, &me, &[alert]).await;

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (
            status.state,
            status.live_requests,
            status.closed_at,
            status.resolution_comment
        ),
        (TuningState::Open, 1, None, None)
    );
}

#[tokio::test]
async fn a_signature_never_queued_has_no_status() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A, SIG_B]).await;
    service
        .request_signature_tuning(&me, &[alert], None, Some(&[SIG_A.to_owned()]))
        .await
        .expect("requests");

    let all = statuses(&service, &me, alert).await;

    assert_eq!(all.keys().collect::<Vec<_>>(), [SIG_A, SIG_B]);
    assert!(all[SIG_A].is_some());
    assert_eq!(all[SIG_B], None);
    // an alert with no signature lists none
    assert!(
        statuses(&service, &me, flagged(db, &[]).await)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn each_signature_is_described_by_its_first_detection() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_B, SIG_A]).await;
    detect(db, alert, SIG_B, "v2", Some("yara"), 0).await;

    let listed = service
        .alert_signature_tuning(&me, alert)
        .await
        .expect("reads");

    // in the order they were detected, one row a signature
    assert_eq!(
        listed
            .iter()
            .map(|s| (
                s.signature_uuid.as_str(),
                s.description.as_str(),
                s.family.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (SIG_B, format!("rule {SIG_B} at v1").as_str(), None),
            (SIG_A, format!("rule {SIG_A} at v1").as_str(), None),
        ]
    );
}

/// The statements sqlx logged that read the queue.
fn queue_statements(logs: &str) -> usize {
    logs.lines()
        .filter(|line| line.contains("db.statement") && line.contains("tuning."))
        .count()
}

#[tokio::test(flavor = "current_thread")]
async fn the_statement_count_does_not_grow_with_the_signatures() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let many: Vec<String> = (0..20)
        .map(|n| format!("{n:08}-4444-4444-8444-444444444444"))
        .collect();
    let many_refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let (one, twenty) = (flagged(db, &[SIG_A]).await, flagged(db, &many_refs).await);
    request(&service, &me, &[one, twenty]).await;

    let logs = LogCapture::this_thread();
    assert_eq!(statuses(&service, &me, one).await.len(), 1);
    let for_one = queue_statements(&logs.text());
    logs.clear();
    assert_eq!(statuses(&service, &me, twenty).await.len(), 20);
    let for_twenty = queue_statements(&logs.text());
    drop(logs);

    assert_eq!(for_one, 2, "the newest items, then their requests");
    assert_eq!(for_twenty, for_one);
}

#[tokio::test]
async fn who_may_withdraw_the_alerts_request() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let tuner = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let reading_tuner = holding(
        &service,
        db,
        "reading_tuner",
        &[("alert", "read"), ("signature", "tune")],
    )
    .await;
    let (mine, theirs) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(&service, &me, &[mine]).await;
    request(&service, &other, &[theirs]).await;
    let item = item_of(db, SIG_A).await;
    let (my_request, their_request) = (
        request_id(db, item, mine).await,
        request_id(db, item, theirs).await,
    );

    for (reader, alert, request, may) in [
        // the requester, not another analyst, unless they hold signature:tune
        (&me, mine, my_request, true),
        (&me, theirs, their_request, false),
        (&tuner, theirs, their_request, true),
        // withdrawing needs alert:write, whoever asks
        (&reader, mine, my_request, false),
        (&reading_tuner, theirs, their_request, false),
    ] {
        let status = status(&service, reader, alert, SIG_A).await;
        // each alert's request is judged by its own requester
        assert_eq!(
            (status.request, status.can_withdraw),
            (Some(request), may),
            "{reader} on {alert}"
        );
    }
}

#[tokio::test]
async fn another_alerts_request_is_not_this_alerts_to_withdraw() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let (alert, other) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(&service, &me, &[other]).await;

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (
            status.state,
            status.live_requests,
            status.request,
            status.can_withdraw
        ),
        (TuningState::Open, 1, None, false)
    );
}

#[tokio::test]
async fn an_open_item_whose_requests_went_with_their_alerts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let (alert, other) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(&service, &me, &[other]).await;
    delete_root(db, other).await;

    let status = status(&service, &me, alert, SIG_A).await;

    assert_eq!(
        (
            status.state,
            status.live_requests,
            status.request,
            status.can_withdraw
        ),
        (TuningState::Open, 0, None, false)
    );
}

async fn delete_root(db: &Db, root: Uuid) {
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("deletes the alert");
}

#[tokio::test]
async fn deleting_an_alert_deletes_its_requests() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;

    delete_root(db, alert).await;

    assert!(requests_of(db, item).await.is_empty());
}

#[tokio::test]
async fn each_allowed_transition_and_every_other_conflicts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let me_id = actor_id(&me).0;
    use TuningState::{Declined, InProgress, Open, Tuned};
    for start in TuningState::ALL {
        for target in TuningState::ALL {
            sqlx::raw_sql("DELETE FROM tuning.items")
                .execute(db.pool())
                .await
                .expect("empties the queue");
            let alert = flagged(db, &[SIG_A]).await;
            request(&service, &me, &[alert]).await;
            let item = item_of(db, SIG_A).await;
            if start != Open {
                set_state(&service, &me, item, start).await;
            }
            let allowed = matches!(
                (start, target),
                (Open, InProgress | Tuned | Declined) | (InProgress, Open | Tuned | Declined)
            );
            let changed = service
                .set_signature_tuning_state(&me, item, target, None, None)
                .await;
            let (_, state, _, closed_by) = items_of(db, SIG_A).await.remove(0);
            if allowed {
                let changed = changed.expect("allowed");
                let closed = matches!(target, Tuned | Declined);
                assert_eq!(
                    (changed.state, changed.closed_at.is_some(), closed_by),
                    (target, closed, closed.then_some(me_id)),
                    "{start} -> {target}"
                );
                assert_eq!(state, target.as_str());
            } else {
                assert!(
                    matches!(changed, Err(ServiceError::Conflict(_))),
                    "{start} -> {target}: {changed:?}"
                );
                assert_eq!(state, start.as_str(), "{start} -> {target}");
            }
        }
    }
}

pub(crate) async fn set_signature_tuning_state_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    let alert = flagged(db, &[SIG_C]).await;
    request(&service, &actor, &[alert]).await;
    let item = item_of(db, SIG_C).await;

    let tuned = service
        .set_signature_tuning_state(
            &actor,
            item,
            TuningState::Tuned,
            Some(" narrowed the string "),
            Some("0123abcd"),
        )
        .await
        .expect("tunes");

    assert_eq!(
        (
            tuned.resolution_version.as_deref(),
            tuned.resolution_comment.as_deref()
        ),
        (Some("0123abcd"), Some("narrowed the string"))
    );
    assert_eq!(
        tuned.closed_by.as_deref(),
        Some("u000000000000000000000000000000ad")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_signature_tuning_state".to_owned(),
            target: ("tuning_item".to_owned(), item.to_string()),
            before: Some(json!({"state": "open"})),
            after: Some(json!({
                "state": "tuned",
                "resolution_version": "0123abcd",
                "resolution_comment": "narrowed the string",
            })),
            details: json!({"signature_uuid": SIG_C}),
        }
    );
    row.action
}

#[tokio::test(flavor = "current_thread")]
async fn a_state_change_is_logged_with_its_ids() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;

    let logs = LogCapture::this_thread();
    set_state(&service, &me, item, TuningState::InProgress).await;
    let text = logs.text();
    drop(logs);

    let line = text
        .lines()
        .find(|line| line.contains("changed a signature tuning item's state"))
        .unwrap_or_else(|| panic!("no line in {text}"));
    assert!(line.contains(" INFO "), "{line}");
    for field in [
        format!("tuning_item_id={item}"),
        format!("signature_uuid={SIG_A}"),
        "old_state=open".to_owned(),
        "new_state=in_progress".to_owned(),
    ] {
        assert!(line.contains(&field), "{field} in {line}");
    }
}

#[tokio::test]
async fn a_comment_or_version_where_none_is_recorded_is_refused() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;

    for (state, comment, version) in [
        (TuningState::InProgress, Some("starting"), None),
        (TuningState::Open, Some("giving it back"), None),
        (TuningState::Declined, None, Some("0123abcd")),
    ] {
        let refused = service
            .set_signature_tuning_state(&me, item, state, comment, version)
            .await;
        assert!(
            matches!(refused, Err(ServiceError::InvalidRequest(_))),
            "{state}: {refused:?}"
        );
    }
    assert_eq!(items_of(db, SIG_A).await[0].1, "open");
}

#[tokio::test]
async fn an_unknown_item_or_request_is_not_found() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(
        &service,
        db,
        "tuner",
        &[("signature", "tune"), ("signature", "read")],
    )
    .await;
    assert!(matches!(
        service
            .set_signature_tuning_state(&me, 987_654, TuningState::Tuned, None, None)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .withdraw_signature_tuning_request(&me, 987_654)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service.signature_tuning_item(&me, 987_654).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .signature_tuning_requests(&me, 987_654, None, None)
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

#[tokio::test]
async fn each_call_needs_its_permission() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let signature_reader = holding(&service, db, "sigs", &[("signature", "read")]).await;
    let denied = |result: Result<(), ServiceError>, permission: &str| match result {
        Err(ServiceError::PermissionDenied { permission: p, .. }) => {
            assert_eq!(p.to_string(), permission);
        }
        other => panic!("{permission}: {other:?}"),
    };

    denied(
        service
            .request_signature_tuning(&reader, &[alert], None, None)
            .await
            .map(|_| ()),
        "alert:write",
    );
    denied(
        service
            .set_signature_tuning_state(&me, item, TuningState::Tuned, None, None)
            .await
            .map(|_| ()),
        "signature:tune",
    );
    denied(
        service
            .withdraw_signature_tuning_request(&reader, request_id(db, item, alert).await)
            .await
            .map(|_| ()),
        "alert:write",
    );
    denied(
        service
            .signature_tuning_items(&me, &TuningQuery::default(), None, None)
            .await
            .map(|_| ()),
        "signature:read",
    );
    denied(
        service.signature_tuning_item(&me, item).await.map(|_| ()),
        "signature:read",
    );
    // an item's requests are alerts', so they need alert:read too
    denied(
        service
            .signature_tuning_requests(&signature_reader, item, None, None)
            .await
            .map(|_| ()),
        "alert:read",
    );
    denied(
        service
            .alert_signature_tuning(&signature_reader, alert)
            .await
            .map(|_| ()),
        "alert:read",
    );
}

/// The requests' own check of alert:read logs the refusal as the gate does, field for field.
#[tokio::test(flavor = "current_thread")]
async fn refusing_an_items_requests_logs_the_gates_warn() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &me, &[alert]).await;
    let item = item_of(db, SIG_A).await;
    let signature_reader = holding(&service, db, "sigs", &[("signature", "read")]).await;

    let logs = LogCapture::this_thread();
    let own = service
        .signature_tuning_requests(&signature_reader, item, None, None)
        .await;
    let gates = service
        .alert_signature_tuning(&signature_reader, alert)
        .await;
    let text = logs.text();
    drop(logs);

    assert!(own.is_err() && gates.is_err(), "{own:?} {gates:?}");
    let denials: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("permission denied"))
        .collect();
    assert_eq!(denials.len(), 2, "{text}");
    // both WARN, and from the message on, the lines differ only in the action
    let fields = |line: &str| {
        assert!(line.contains(" WARN "), "{line}");
        line[line.find("permission denied").expect("the message")..].to_owned()
    };
    assert_eq!(
        fields(denials[0]),
        fields(denials[1]).replace("alert_signature_tuning", "signature_tuning_requests"),
        "{text}"
    );
    assert!(
        denials[0].contains("permission=alert:read")
            && denials[0].contains("signature_tuning_requests"),
        "{}",
        denials[0]
    );
}

/// An open item with a request by `me` and one by `other`: (item, mine, theirs).
async fn two_requesters(
    service: &Service,
    db: &Db,
    me: &Actor,
    other: &Actor,
) -> (i64, Uuid, Uuid) {
    let (mine, theirs) = (flagged(db, &[SIG_A]).await, flagged(db, &[SIG_A]).await);
    request(service, me, &[mine]).await;
    request(service, other, &[theirs]).await;
    (item_of(db, SIG_A).await, mine, theirs)
}

#[tokio::test]
async fn the_requester_withdraws_their_own_request() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let (item, mine, theirs) = two_requesters(&service, db, &me, &other).await;
    let (_, updated_at) = times_of(db, item).await;
    let request = request_id(db, item, mine).await;

    let logs = LogCapture::this_thread();
    let (after, withdrawal) = service
        .withdraw_signature_tuning_request(&me, request)
        .await
        .expect("withdraws");
    let text = logs.text();
    drop(logs);

    assert_eq!(
        requests_of(db, item)
            .await
            .iter()
            .map(|r| r.0)
            .collect::<Vec<_>>(),
        [theirs]
    );
    assert_eq!((after.state, withdrawal.closed), (TuningState::Open, false));
    assert_eq!(
        (withdrawal.alert, withdrawal.requester),
        (Some(mine), Some(actor_id(&me).0))
    );
    assert!(times_of(db, item).await.1 > updated_at);
    assert_eq!(after.total_requests, 1);
    let line = withdrawal_line(&text);
    for field in [
        format!("tuning_request_id={request}"),
        format!("tuning_item_id={item}"),
        format!("alert_uuid={mine}"),
        format!("signature_uuid={SIG_A}"),
        format!("requester_user_id=Some({})", actor_id(&me).0),
        format!("actor={me}"),
        "item_closed=false".to_owned(),
    ] {
        assert!(line.contains(&field), "{field} in {line}");
    }
}

/// The INFO line of the one withdrawal in `text`.
fn withdrawal_line(text: &str) -> &str {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("withdrew a signature tuning request"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains(" INFO "), "{}", lines[0]);
    lines[0]
}

#[tokio::test]
async fn another_analysts_request_is_refused() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let (item, _, theirs) = two_requesters(&service, db, &me, &other).await;

    let refused = service
        .withdraw_signature_tuning_request(&me, request_id(db, item, theirs).await)
        .await;

    assert!(
        matches!(refused, Err(ServiceError::Forbidden(_))),
        "{refused:?}"
    );
    assert_eq!(requests_of(db, item).await.len(), 2);
}

#[tokio::test]
async fn a_holder_of_signature_tune_withdraws_anyones() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[("signature", "tune")]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let (item, _, theirs) = two_requesters(&service, db, &me, &other).await;
    let request = request_id(db, item, theirs).await;

    let logs = LogCapture::this_thread();
    let (_, withdrawal) = service
        .withdraw_signature_tuning_request(&me, request)
        .await
        .expect("withdraws");
    let text = logs.text();
    drop(logs);

    assert_eq!(requests_of(db, item).await.len(), 1);
    assert_eq!(withdrawal.requester, Some(actor_id(&other).0));
    // the requester and who withdrew it, as ace3's record has them
    let line = withdrawal_line(&text);
    for field in [
        format!("tuning_request_id={request}"),
        format!("requester_user_id=Some({})", actor_id(&other).0),
        format!("actor={me}"),
    ] {
        assert!(line.contains(&field), "{field} in {line}");
    }
}

#[tokio::test]
async fn a_request_whose_user_was_deleted_needs_signature_tune() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[]).await;
    let tuner = analyst(&service, db, "tuner", &[("signature", "tune")]).await;
    let ghost = analyst(&service, db, "ghost", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &ghost, &[alert]).await;
    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(actor_id(&ghost).0)
        .execute(db.pool())
        .await
        .expect("deletes the user");
    let item = item_of(db, SIG_A).await;
    let request = request_id(db, item, alert).await;
    assert_eq!(requests_of(db, item).await[0].2, None);

    assert!(matches!(
        service
            .withdraw_signature_tuning_request(&me, request)
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    service
        .withdraw_signature_tuning_request(&tuner, request)
        .await
        .expect("withdraws");
}

/// A request with no requester isn't the request of a caller with no user: an API key with no owner,
/// holding alert:write, can't withdraw a deleted user's, nor is it offered.
#[tokio::test]
async fn an_ownerless_key_can_t_withdraw_a_request_with_no_requester() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let ghost = analyst(&service, db, "ghost", &[]).await;
    let alert = flagged(db, &[SIG_A]).await;
    request(&service, &ghost, &[alert]).await;
    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(actor_id(&ghost).0)
        .execute(db.pool())
        .await
        .expect("deletes the user");
    let item = item_of(db, SIG_A).await;
    let request = request_id(db, item, alert).await;
    let ownerless = ApiKeyId(Uuid::from_u128(0x7E57));
    for (major, minor) in [("alert", "read"), ("alert", "write"), ("signature", "read")] {
        grant(db, &Holder::ApiKey(ownerless), major, minor, Effect::Allow).await;
    }
    let key = key(ownerless, None);

    let page = service
        .signature_tuning_requests(&key, item, None, None)
        .await
        .expect("lists them");
    assert_eq!(page.requests.len(), 1);
    assert!(!page.requests[0].can_withdraw, "{page:?}");
    let signatures = service
        .alert_signature_tuning(&key, alert)
        .await
        .expect("lists them");
    let status = signatures[0].status.as_ref().expect("queued");
    assert_eq!(status.request, Some(request));
    assert!(!status.can_withdraw, "{status:?}");
    let refused = service
        .withdraw_signature_tuning_request(&key, request)
        .await;
    assert!(
        matches!(refused, Err(ServiceError::Forbidden(_))),
        "{refused:?}"
    );
    assert_eq!(requests_of(db, item).await.len(), 1);
}

#[tokio::test]
async fn withdrawing_the_last_request_declines_the_item() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[("signature", "tune")]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let (item, mine, theirs) = two_requesters(&service, db, &me, &other).await;
    service
        .withdraw_signature_tuning_request(&me, request_id(db, item, mine).await)
        .await
        .expect("withdraws");

    let (after, withdrawal) = service
        .withdraw_signature_tuning_request(&me, request_id(db, item, theirs).await)
        .await
        .expect("withdraws");

    assert!(withdrawal.closed);
    assert_eq!(
        (
            after.state,
            after.resolution_comment.as_deref(),
            after.closed_by.as_deref()
        ),
        (
            TuningState::Declined,
            Some(ALL_REQUESTS_WITHDRAWN),
            Some("me")
        )
    );
    assert!(after.closed_at.is_some());
}

#[tokio::test]
async fn a_closed_items_requests_are_its_history() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[("signature", "tune")]).await;
    let other = analyst(&service, db, "other", &[]).await;
    let (item, mine, _) = two_requesters(&service, db, &me, &other).await;
    set_state(&service, &me, item, TuningState::Tuned).await;

    let refused = service
        .withdraw_signature_tuning_request(&me, request_id(db, item, mine).await)
        .await;

    assert!(
        matches!(refused, Err(ServiceError::Conflict(_))),
        "{refused:?}"
    );
    assert_eq!(requests_of(db, item).await.len(), 2);
}

pub(crate) async fn withdraw_signature_tuning_request_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    // a signature of its own, since the other functions' rows share the database
    let signature = "eeeeeeee-5555-4555-8555-eeeeeeeeeeee";
    let alert = flagged(db, &[signature]).await;
    service
        .request_signature_tuning(&actor, &[alert], Some("noisy"), None)
        .await
        .expect("requests");
    let item = item_of(db, signature).await;
    let request = request_id(db, item, alert).await;
    let requested_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT requested_at FROM tuning.requests WHERE id = $1")
            .bind(request)
            .fetch_one(db.pool())
            .await
            .expect("reads");

    service
        .withdraw_signature_tuning_request(&actor, request)
        .await
        .expect("withdraws");

    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "withdraw_signature_tuning_request".to_owned(),
            target: ("tuning_request".to_owned(), request.to_string()),
            before: Some(json!({
                "item": item,
                "alert": alert,
                "signature_uuid": signature,
                "signature_version": "v1",
                "requester": Uuid::from_u128(0xAD),
                "requested_at": requested_at,
                "comment": "noisy",
                "item_declined": true,
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// The writes `every_write_fails_when_its_audit_fails` breaks: an alert with a signature, and an item
/// with a request on it.
pub(crate) async fn before_the_audit_breaks(
    service: &Service,
    actor: &Actor,
    db: &Db,
) -> (Uuid, i64, i64) {
    let alert = flagged(db, &["aaaa0000-0000-4000-8000-0000000000ad"]).await;
    let other = flagged(db, &["aaaa0000-0000-4000-8000-0000000000ad"]).await;
    request(service, actor, &[alert]).await;
    let item = item_of(db, "aaaa0000-0000-4000-8000-0000000000ad").await;
    (other, item, request_id(db, item, alert).await)
}

pub(crate) async fn attempts_with_the_audit_broken(
    service: &Service,
    actor: &Actor,
    (other, item, request): (Uuid, i64, i64),
) -> Vec<(&'static str, ServiceError)> {
    vec![
        (
            "request_signature_tuning",
            service
                .request_signature_tuning(actor, &[other], None, None)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_signature_tuning_state",
            service
                .set_signature_tuning_state(actor, item, TuningState::Tuned, None, None)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "withdraw_signature_tuning_request",
            service
                .withdraw_signature_tuning_request(actor, request)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "request_monitor_tuning",
            service
                .request_monitor_tuning(
                    actor,
                    SIG_C,
                    None,
                    None,
                    "data_health",
                    "finding:broken",
                    None,
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
    ]
}

/// The queue's rows, whole, for `every_write_fails_when_its_audit_fails` to compare.
pub(crate) async fn queue_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT row_to_json(x)::text FROM (
             SELECT 'item' AS kind, to_jsonb(i) AS row FROM tuning.items i
             UNION ALL SELECT 'request', to_jsonb(q) FROM tuning.requests q) x
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

fn query(filters: Vec<FilterEntry>) -> TuningQuery {
    TuningQuery {
        filters,
        ..TuningQuery::default()
    }
}

/// Every item `query` lists, by signature, a page at a time.
async fn listed(service: &Service, actor: &Actor, query: &TuningQuery) -> Vec<String> {
    let mut signatures = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = service
            .signature_tuning_items(actor, query, cursor.as_deref(), Some(1))
            .await
            .expect("lists");
        signatures.extend(page.items.into_iter().map(|item| item.signature_uuid));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return signatures,
        }
    }
}

/// SIG_A open with a live request and family yara, SIG_B in progress with only a dead request and
/// family hunt, SIG_C tuned with a live request and no family.
async fn a_queue(service: &Service, db: &Db, me: &Actor) -> (Uuid, Uuid) {
    let live = flagged(db, &[]).await;
    detect(db, live, SIG_A, "v1", Some("yara"), 0).await;
    let dead = flagged(db, &[]).await;
    detect(db, dead, SIG_B, "v1", Some("hunt"), 0).await;
    let tuned = flagged(db, &[SIG_C]).await;
    request(service, me, &[live, dead, tuned]).await;
    disposition(db, dead, "DELIVERY").await;
    set_state(
        service,
        me,
        item_of(db, SIG_B).await,
        TuningState::InProgress,
    )
    .await;
    set_state(service, me, item_of(db, SIG_C).await, TuningState::Tuned).await;
    (live, dead)
}

#[tokio::test]
async fn the_queue_lists_the_active_items_with_a_live_request() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(
        &service,
        db,
        "tuner",
        &[("signature", "tune"), ("signature", "read")],
    )
    .await;
    a_queue(&service, db, &me).await;

    assert_eq!(
        listed(&service, &me, &TuningQuery::default()).await,
        [SIG_A]
    );
    let page = service
        .signature_tuning_items(&me, &TuningQuery::default(), None, None)
        .await
        .expect("lists");
    let item = &page.items[0];
    assert_eq!(
        (
            item.state,
            item.signature_family.as_deref(),
            item.live_requests,
            item.total_requests,
            item.versions.clone()
        ),
        (TuningState::Open, Some("yara"), 1, 1, vec!["v1".to_owned()])
    );
    assert_eq!(page.next_cursor, None);
}

#[tokio::test]
async fn the_filters_select_items() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(
        &service,
        db,
        "tuner",
        &[("signature", "tune"), ("signature", "read")],
    )
    .await;
    a_queue(&service, db, &me).await;
    let t = |name: &str, inverted: bool, values: &[&str]| FilterEntry::text(name, inverted, values);

    for (filters, want) in [
        (vec![t("State", false, &["tuned", "declined"])], vec![SIG_C]),
        (
            vec![t(
                "State",
                false,
                &TuningState::ALL.map(TuningState::as_str),
            )],
            vec![SIG_A, SIG_B, SIG_C],
        ),
        // repeats of one filter with the same polarity are merged: either state
        (
            vec![t("State", false, &["open"]), t("State", false, &["tuned"])],
            vec![SIG_A, SIG_C],
        ),
        // a tuned item's requests are still live while their alerts are FP
        (vec![t("Has Live Requests", false, &["false"])], vec![SIG_B]),
        (
            vec![t("Has Live Requests", false, &["true", "false"])],
            vec![SIG_A, SIG_B, SIG_C],
        ),
        (vec![t("Has Live Requests", true, &["true"])], vec![SIG_B]),
        (vec![t("Family", false, &["yara"])], vec![SIG_A]),
        // an inverted Family finds an item with no family too
        (vec![t("Family", true, &["yara"])], vec![SIG_B, SIG_C]),
        (
            vec![t("Signature", false, &[&format!(" {SIG_B} ")])],
            vec![SIG_B],
        ),
        (vec![t("Signature", true, &[SIG_B])], vec![SIG_A, SIG_C]),
        (vec![t("Closed", false, &["-1d"])], vec![SIG_C]),
        (vec![t("Closed", true, &["-1d"])], vec![SIG_A, SIG_B]),
        (
            vec![t("Last Requested", false, &["-1d"])],
            vec![SIG_A, SIG_B, SIG_C],
        ),
        (vec![t("Last Requested", true, &["-1d"])], vec![]),
    ] {
        assert_eq!(
            listed(&service, &me, &query(filters.clone())).await,
            want,
            "{filters:?}"
        );
    }

    // a filter the screen doesn't have, or a value it doesn't take, is refused
    for filters in [
        vec![t("Owner", false, &["me"])],
        vec![t("State", false, &["reopened"])],
        vec![t("Signature", false, &["not a uuid!"])],
        vec![t("Closed", false, &["yesterday-ish"])],
    ] {
        assert!(
            matches!(
                service
                    .signature_tuning_items(&me, &query(filters.clone()), None, None)
                    .await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{filters:?}"
        );
    }
    // the screen is the filters', read with signature:read
    assert_eq!(FilterScreen::SignatureTuning.name(), "signature_tuning");
    assert_eq!(
        FilterScreen::SignatureTuning.permission().to_string(),
        "signature:read"
    );
}

/// ace3's `test_the_signature_tuning_screen`, `test_the_signature_tuning_slugs_are_a_permanent_contract`,
/// `test_signature_tuning_values_are_normalized` and `test_signature_tuning_rejects_bad_entries`.
#[test]
fn the_signature_tuning_screen_s_slugs_and_values() {
    let screen = FilterScreen::SignatureTuning;
    assert_eq!(FilterScreen::named("signature_tuning"), Some(screen));
    assert_eq!(screen.permission().to_string(), "signature:read");
    // share links and saved filters carry these; never rename or remove one
    assert_eq!(
        screen
            .filters()
            .iter()
            .map(|f| (f.name, f.slug, f.kind.as_str(), f.options))
            .collect::<Vec<_>>(),
        [
            ("Signature", "signature", "text", &[][..]),
            (
                "Family",
                "family",
                "multi",
                &["yara", "hunt", "observable_modifier", "builtin"][..]
            ),
            (
                "State",
                "state",
                "multi",
                &["open", "in_progress", "tuned", "declined"][..]
            ),
            (
                "Has Live Requests",
                "has_live_requests",
                "multi",
                &["true", "false"][..]
            ),
            ("Last Requested", "last_requested", "date_range", &[][..]),
            ("Closed", "closed", "date_range", &[][..]),
        ]
    );
    for (name, values, expected) in [
        (
            "Signature",
            vec![" aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa "],
            vec!["aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"],
        ),
        ("Family", vec!["YARA"], vec!["yara"]),
        (
            "State",
            vec!["In_Progress", "tuned"],
            vec!["in_progress", "tuned"],
        ),
        ("Has Live Requests", vec!["True"], vec!["true"]),
        ("Last Requested", vec!["-7d"], vec!["-7d"]),
        ("Closed", vec!["-30d"], vec!["-30d"]),
    ] {
        let checked =
            ace_service::filters::check(screen, &[FilterEntry::text(name, false, &values)])
                .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            checked,
            [FilterEntry::text(name, false, &expected)],
            "{name}"
        );
    }
    for (name, values) in [
        ("Signature", "not a uuid!"),
        ("Family", "sigma"),
        ("State", "closed"),
        ("Has Live Requests", "maybe"),
        ("Last Requested", "not a date"),
        ("Closed", "not a date"),
        ("Queue", "default"),
    ] {
        assert!(
            ace_service::filters::check(screen, &[FilterEntry::text(name, false, &[values])])
                .is_err(),
            "{name}: {values}"
        );
    }
}

#[tokio::test]
async fn items_page_by_keyset() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "tuner", &[("signature", "read")]).await;
    let alert = flagged(db, &[SIG_A, SIG_B, SIG_C]).await;
    request(&service, &me, &[alert]).await;

    let first = service
        .signature_tuning_items(&me, &TuningQuery::default(), None, Some(2))
        .await
        .expect("lists");
    assert_eq!(
        first
            .items
            .iter()
            .map(|i| i.signature_uuid.as_str())
            .collect::<Vec<_>>(),
        [SIG_A, SIG_B]
    );
    let next = first.next_cursor.expect("another page");
    // an item that joins while the reader pages comes once, at its place by id
    let late = flagged(db, &["dddddddd-4444-4444-8444-dddddddddddd"]).await;
    request(&service, &me, &[late]).await;
    let second = service
        .signature_tuning_items(&me, &TuningQuery::default(), Some(&next), Some(2))
        .await
        .expect("lists");
    assert_eq!(
        second
            .items
            .iter()
            .map(|i| i.signature_uuid.as_str())
            .collect::<Vec<_>>(),
        [SIG_C, "dddddddd-4444-4444-8444-dddddddddddd"]
    );
    // a cursor of the id order is no cursor of the changed_since order, and junk is none
    for (cursor, changed_since) in [
        (next.as_str(), Some(Utc::now() - chrono::Duration::days(1))),
        ("not hex", None),
    ] {
        let q = TuningQuery {
            changed_since,
            ..TuningQuery::default()
        };
        assert!(matches!(
            service
                .signature_tuning_items(&me, &q, Some(cursor), None)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    // the page size is bounded
    assert!(matches!(
        service
            .signature_tuning_items(&me, &TuningQuery::default(), None, Some(1001))
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(
        service
            .signature_tuning_item_count(&me, &TuningQuery::default(), 10)
            .await
            .expect("counts"),
        4
    );
}

#[tokio::test]
async fn a_changed_since_pull_pages_by_update_and_settles() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let me = analyst(
        &service(db),
        db,
        "tuner",
        &[("signature", "read"), ("signature", "tune")],
    )
    .await;
    let settled = service(db).with_feed_settle(chrono::TimeDelta::zero());
    let alert = flagged(db, &[SIG_A, SIG_B, SIG_C]).await;
    request(&settled, &me, &[alert]).await;
    // the triggers set updated_at on every change, so the items are aged with theirs off, SIG_A last
    sqlx::raw_sql(
        "ALTER TABLE tuning.items DISABLE TRIGGER items_touch;
         UPDATE tuning.items SET updated_at = '2020-01-01' WHERE signature_uuid <> 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa';
         UPDATE tuning.items SET updated_at = '2020-01-02' WHERE signature_uuid = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa';
         ALTER TABLE tuning.items ENABLE TRIGGER items_touch;",
    )
    .execute(db.pool())
    .await
    .expect("ages them");
    let since = |text: &str| TuningQuery {
        filters: vec![FilterEntry::text(
            "State",
            false,
            &TuningState::ALL.map(TuningState::as_str),
        )],
        changed_since: Some(text.parse().expect("a time")),
        ..TuningQuery::default()
    };

    // by (updated_at, id): SIG_A last, though its id is first
    assert_eq!(
        listed(&settled, &me, &since("2019-12-31T00:00:00Z")).await,
        [SIG_B, SIG_C, SIG_A]
    );
    assert_eq!(
        listed(&settled, &me, &since("2020-01-02T00:00:00Z")).await,
        [SIG_A]
    );

    // a change younger than the settle window waits for it
    set_state(
        &settled,
        &me,
        item_of(db, SIG_B).await,
        TuningState::InProgress,
    )
    .await;
    let pull = since("2020-01-03T00:00:00Z");
    assert_eq!(listed(&settled, &me, &pull).await, [SIG_B]);
    let unsettled = service(db).with_feed_settle(chrono::TimeDelta::hours(1));
    assert!(listed(&unsettled, &me, &pull).await.is_empty());
}

#[tokio::test]
async fn an_items_requests_say_who_may_withdraw_them() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[("signature", "read")]).await;
    let other = analyst(&service, db, "other", &[("signature", "read")]).await;
    let tuner = analyst(
        &service,
        db,
        "tuner",
        &[("signature", "read"), ("signature", "tune")],
    )
    .await;
    let reader = holding(
        &service,
        db,
        "reader",
        &[("alert", "read"), ("signature", "read")],
    )
    .await;
    let (item, mine, theirs) = two_requesters(&service, db, &me, &other).await;
    disposition(db, theirs, "DELIVERY").await;
    let rows = async |actor: &Actor| {
        service
            .signature_tuning_requests(actor, item, None, None)
            .await
            .expect("lists")
            .requests
            .into_iter()
            .map(|r| (r.alert, r.requested_by, r.live, r.can_withdraw))
            .collect::<Vec<_>>()
    };
    let row = |alert, by: &str, live, may| (Some(alert), Some(by.to_owned()), live, may);

    assert_eq!(
        rows(&me).await,
        [
            row(mine, "me", true, true),
            row(theirs, "other", false, false)
        ]
    );
    assert_eq!(
        rows(&tuner).await,
        [
            row(mine, "me", true, true),
            row(theirs, "other", false, true)
        ]
    );
    // without alert:write, nothing to withdraw
    assert_eq!(
        rows(&reader).await,
        [
            row(mine, "me", true, false),
            row(theirs, "other", false, false)
        ]
    );

    // pages by id
    let first = service
        .signature_tuning_requests(&me, item, None, Some(1))
        .await
        .expect("lists");
    let second = service
        .signature_tuning_requests(&me, item, first.next_cursor.as_deref(), Some(1))
        .await
        .expect("lists");
    assert_eq!(
        (
            first.requests[0].alert,
            second.requests[0].alert,
            second.next_cursor
        ),
        (Some(mine), Some(theirs), None)
    );

    // a closed item's requests are its history
    set_state(&service, &tuner, item, TuningState::Declined).await;
    assert_eq!(
        rows(&tuner).await,
        [
            row(mine, "me", true, false),
            row(theirs, "other", false, false)
        ]
    );
}

#[tokio::test]
async fn a_monitors_request_is_live_and_joins_once_per_reference() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = analyst(&service, db, "me", &[("signature", "read")]).await;
    let request = async |reference: &str| {
        service
            .request_monitor_tuning(
                &me,
                "sig-monitor",
                Some("hunt"),
                Some("abc123"),
                "data_health",
                reference,
                Some("field gone"),
            )
            .await
            .expect("requests")
    };
    let (item, created) = request("finding:1").await;
    assert!(created);
    assert_eq!(request("finding:1").await, (item, false));
    assert_eq!(request("finding:2").await, (item, true));

    let requests = service
        .signature_tuning_requests(&me, item, None, None)
        .await
        .expect("lists")
        .requests;
    assert_eq!(
        requests
            .iter()
            .map(|r| (r.alert, r.monitor_reference.as_deref(), r.live))
            .collect::<Vec<_>>(),
        [
            (None, Some("finding:1"), true),
            (None, Some("finding:2"), true)
        ]
    );
    // no alert to be dispositioned, so the item stays in the queue
    let found = service
        .signature_tuning_item(&me, item)
        .await
        .expect("reads");
    assert_eq!((found.live_requests, found.total_requests), (2, 2));
}
