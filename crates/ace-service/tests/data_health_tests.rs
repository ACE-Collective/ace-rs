//! Data health's writes (ace-data-health): their audit rows, and a finding's path from a run's
//! report to the dashboard and the tuning queue.

use std::collections::BTreeMap;

use ace_core::db::Db;
use ace_data_health::lifecycle::{Scope, Tracking};
use ace_data_health::report::{Finding, HuntRef, Report, Severity, SourceHealth, Status};
use ace_service::data_health::{TuningKind, VerificationKind};
use ace_service::{Actor, Service, ServiceError};
use chrono::TimeDelta;
use serde_json::json;

use crate::common::{TestDb, admin, bucket, last_audit, service};

const SOURCE: &str = "a:index:type";
const HUNT: &str = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";

fn missing_field() -> Report {
    let health = SourceHealth {
        source_id: SOURCE.to_owned(),
        backend: "a".to_owned(),
        status: Status::FieldMissing,
        severity: Some(Severity::Warning),
        score: 50,
        query_scope: String::new(),
        query: String::new(),
        lookback_minutes: 60,
        sample_count: 100,
        min_sample: 20,
        missing_fields: vec!["user".to_owned()],
        dependent_hunts: vec!["Hunt".to_owned()],
        unverified_fields: Vec::new(),
        findings: vec![Finding {
            id: "f1".to_owned(),
            rule: "hunt_field_missing".to_owned(),
            severity: Severity::Warning,
            score: 50,
            score_breakdown: None,
            message: "hunt field(s) absent: user".to_owned(),
            fields: vec!["user".to_owned()],
        }],
        errors: Vec::new(),
        dependent_hunt_refs: vec![HuntRef {
            name: "Hunt".to_owned(),
            uuid: Some(HUNT.to_owned()),
            path: Some("hunts/h.yaml".to_owned()),
        }],
        last_seen: None,
        per_hour: None,
        last_received: None,
        event_lag_minutes: None,
        kind: "event".to_owned(),
        pipe: None,
        pipe_alive: None,
        checked_at: None,
    };
    Report {
        sources: vec![health],
        summary: BTreeMap::new(),
        ..Report::default()
    }
}

/// A health report the verification can name a source of.
pub(crate) async fn a_report(service: &Service) {
    let report = serde_json::to_value(missing_field()).expect("encodes");
    service
        .data_health_store()
        .put_document("health_report", &report)
        .await
        .expect("stores");
}

pub(crate) async fn data_health_request_verification_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    a_report(&service).await;
    let record = service
        .data_health_request_verification(&actor, VerificationKind::Source, SOURCE)
        .await
        .expect("asks");
    assert_eq!(record["status"], "queued");
    let row = last_audit(db).await;
    assert_eq!(row.target.0, "data_health_verification");
    assert_eq!(row.after, Some(json!({"kind": "source", "target": SOURCE})));
    row.action
}

pub(crate) async fn data_health_submit_alert_records_its_row(db: &Db) -> String {
    let service = service(db);
    let actor = admin(db).await;
    let (bucket, _cache) = bucket(db).await;
    let alert = service
        .data_health_submit_alert(
            &actor,
            &bucket,
            "data_health",
            "Data health: no data",
            json!({}),
        )
        .await
        .expect("submits");
    let row = last_audit(db).await;
    assert_eq!(row.target, ("root".to_owned(), alert.to_string()));
    row.action
}

pub(crate) async fn attempts_with_the_audit_broken(
    service: &Service,
    actor: &Actor,
    bucket: &ace_core::bucket::Bucket,
) -> Vec<(&'static str, ServiceError)> {
    vec![
        (
            "data_health_request_verification",
            service
                .data_health_request_verification(actor, VerificationKind::Source, SOURCE)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "data_health_submit_alert",
            service
                .data_health_submit_alert(actor, bucket, "data_health", "audit fails", json!({}))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
    ]
}

#[tokio::test]
async fn a_finding_reaches_the_dashboard_and_its_hunt_the_tuning_queue_once() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let store = service.data_health_store();
    let tracking = Tracking {
        threshold: Severity::Warning,
        reminder: TimeDelta::hours(24),
    };
    let report = missing_field();
    let (_, transitions) = store
        .apply_report(&report, tracking, Scope::Full)
        .await
        .expect("applies");
    assert_eq!(transitions.opened.len(), 1);
    store
        .put_document(
            "health_report",
            &serde_json::to_value(&report).expect("encodes"),
        )
        .await
        .expect("stores");

    let dashboard = service.data_health_dashboard(&actor).await.expect("reads");
    assert_eq!(dashboard["findings"]["open"][0]["id"], "f1");

    let sent = async || {
        service
            .data_health_send_to_tuning(&actor, TuningKind::Finding, "f1", HUNT)
            .await
            .expect("sends")
    };
    let first = sent().await;
    let second = sent().await;
    assert_eq!(
        (first["created"].clone(), second["created"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(first["item_id"], second["item_id"]);
    let dashboard = service.data_health_dashboard(&actor).await.expect("reads");
    assert!(
        dashboard["tuning_sent"]
            .get(format!("finding:f1:{HUNT}"))
            .is_some()
    );

    let other = service
        .data_health_send_to_tuning(&actor, TuningKind::Finding, "f1", "not-a-hunt")
        .await;
    assert!(matches!(other, Err(ServiceError::NotFound(_))), "{other:?}");

    let keys = [
        "alert:finding:f1".to_owned(),
        format!("tuning:finding:f1:{HUNT}"),
    ];
    for key in &keys {
        store.record_sent(key, &json!({})).await.expect("records");
    }
    store
        .record_sent("alert:finding:f10", &json!({}))
        .await
        .expect("records");

    // two clean runs resolve it
    let clean = Report {
        sources: vec![SourceHealth {
            findings: Vec::new(),
            status: Status::Healthy,
            ..missing_field().sources.remove(0)
        }],
        ..Report::default()
    };
    store
        .apply_report(&clean, tracking, Scope::Full)
        .await
        .expect("applies");
    store
        .apply_report(&clean, tracking, Scope::Full)
        .await
        .expect("applies");
    assert!(store.findings().await.expect("reads").is_empty());
    // forgotten, so the finding is sent again should it come back
    for key in &keys {
        assert_eq!(store.sent_at(key).await.expect("reads"), None, "{key}");
    }
    assert!(
        store
            .sent_at("alert:finding:f10")
            .await
            .expect("reads")
            .is_some()
    );
}
