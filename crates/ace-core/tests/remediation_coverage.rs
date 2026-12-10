//! Persisted per-alert remediation coverage and per-source filter states (issue #64).

use std::time::Duration;

use ace_core::actions::{
    ActionCatalog, ActionWorker, NewCheck, NewRemediation, cancel_in, delete_in, queue_remediation,
    record_outcome, request_check, retry_in,
};
use ace_core::testing::TestDb;
use ace_core::tree::{self, NewRoot};
use ace_results::{NewObservable, ObservableAdditions, ObservableKind};
use ace_sdk::actions::{
    ActionEnd, ActionKind, ActionSpec, ProbeOutcome, RemediationAction, RemediationEvent,
    RemediatorResult, RemediatorStatus,
};
use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

static EMAIL_REMEDIATOR: ActionSpec = ActionSpec::new(
    ActionKind::Remediation,
    "email_remediator",
    "Email Remediator",
    "test email remediator",
    "email_delivery",
);

static OTHER_REMEDIATOR: ActionSpec = ActionSpec::new(
    ActionKind::Remediation,
    "other_remediator",
    "Other Remediator",
    "other email remediator",
    "email_delivery",
);

static FAKE_PROBE: ActionSpec = ActionSpec::new(
    ActionKind::RemediationCheck,
    "fake_probe",
    "Fake Probe",
    "test probe",
    "email_delivery",
)
.supersede_grace_seconds(0);

static OTHER_PROBE: ActionSpec = ActionSpec::new(
    ActionKind::RemediationCheck,
    "other_probe",
    "Other Probe",
    "other probe",
    "email_delivery",
)
.supersede_grace_seconds(0);

fn catalog() -> ActionCatalog {
    ActionCatalog::new(&[
        &EMAIL_REMEDIATOR,
        &OTHER_REMEDIATOR,
        &FAKE_PROBE,
        &OTHER_PROBE,
    ])
    .expect("valid catalog")
}

async fn make_alert_with_deliveries(db: &ace_core::Db, deliveries: &[(&str, &[&str])]) -> Uuid {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    for (value, tags) in deliveries {
        let mut obs = NewObservable::new(ObservableKind::EmailDelivery, *value);
        for tag in *tags {
            obs.tags.push((*tag).to_owned());
        }
        tree::upsert_observable(&mut tx, root.id, &obs)
            .await
            .expect("upserts email_delivery");
    }
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("alerts root");
    root.id
}

async fn stored_states(db: &ace_core::Db, root: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT source, state FROM queue.remediation_coverage_states
         WHERE root_id = $1 ORDER BY source",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads persisted coverage states")
}

#[tokio::test]
async fn remediation_lifecycle_persists_coverage_and_states_in_same_tx() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());

    let alice = "<m1@example.com>|alice@example.com";
    let bob = "<m1@example.com>|bob@example.com";
    let root = make_alert_with_deliveries(db, &[(alice, &[]), (bob, &[])]).await;

    // Before any remediation activity, no state rows are stored, and the old SQL functions are gone.
    let old_fns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'analysis'
           AND p.proname IN ('remediation_states', 'remediation_matches')",
    )
    .fetch_one(db.pool())
    .await
    .expect("checks pg_proc");
    assert_eq!(old_fns, 0, "migration 0100 functions should be dropped");
    assert!(stored_states(db, root).await.is_empty());

    // Queueing a removal persists remediating state for Any and email_remediator.
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});
    let mut tx = db.begin().await.expect("begins");
    let rem_id = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: alice,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues removal");
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediating".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
        ]
    );

    // Completing the removal with SUCCESS moves coverage to partial (1 of 2 recipients).
    let leased = worker
        .claim(&[(ActionKind::Remediation, "email_remediator".to_owned())])
        .await
        .expect("claims")
        .expect("leased");
    assert_eq!(leased.id, rem_id);
    worker
        .end(
            rem_id,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
            },
        )
        .await
        .expect("ends");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
        ]
    );

    // Requesting a remediation check on bob adds fake_probe=watching while Any stays partial.
    let mut tx = db.begin().await.expect("begins");
    let (check_id, created) = request_check(
        &mut tx,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            root,
            context: None,
        },
    )
    .await
    .expect("requests check");
    assert!(created);
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );

    // Recording a confirmed outcome on bob moves Any to remediated and fake_probe to partial.
    let mut tx = db.begin().await.expect("begins");
    let recorded = record_outcome(
        &mut tx,
        &cat,
        check_id,
        &ProbeOutcome::FoundEvents {
            events: vec![RemediationEvent {
                source: "Vendor".to_owned(),
                event_type: "removed".to_owned(),
                timestamp: Utc::now(),
                description: "removed".to_owned(),
                event_time: None,
                actor: None,
                target: Some("bob@example.com".to_owned()),
                folder: None,
                portal_url: None,
                metadata: serde_json::Map::new(),
            }],
            message: None,
        },
    )
    .await
    .expect("records outcome");
    assert!(recorded);
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
            ("fake_probe".to_owned(), "partial".to_owned()),
        ]
    );

    // Retrying the remediation moves it back to NEW -> Any becomes partial, email_remediator remediating.
    let mut tx = db.begin().await.expect("begins");
    assert!(retry_in(&mut tx, &cat, rem_id).await.expect("retries"));
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
            ("fake_probe".to_owned(), "partial".to_owned()),
        ]
    );

    // Cancelling the remediation moves email_remediator to not_remediated.
    let mut tx = db.begin().await.expect("begins");
    assert!(
        cancel_in(&mut tx, rem_id, "cancelled")
            .await
            .expect("cancels")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("email_remediator".to_owned(), "not_remediated".to_owned()),
            ("fake_probe".to_owned(), "partial".to_owned()),
        ]
    );

    // Deleting the remediation removes email_remediator's row completely.
    let mut tx = db.begin().await.expect("begins");
    assert!(delete_in(&mut tx, rem_id).await.expect("deletes").is_some());
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("fake_probe".to_owned(), "partial".to_owned()),
        ]
    );

    // Deleting the check removes all state rows.
    let mut tx = db.begin().await.expect("begins");
    assert!(
        delete_in(&mut tx, check_id)
            .await
            .expect("deletes")
            .is_some()
    );
    tx.commit().await.expect("commits");
    assert!(stored_states(db, root).await.is_empty());
}

#[tokio::test]
async fn claim_expiry_and_superseding_update_persisted_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());

    let alice = "<m2@example.com>|alice@example.com";
    let bob = "<m2@example.com>|bob@example.com";
    let root_exp = make_alert_with_deliveries(db, &[(alice, &[])]).await;
    let root_sup = make_alert_with_deliveries(db, &[(bob, &[])]).await;

    // Queue a check and push its deadline into the past so claim finalizes it as EXPIRED.
    let mut tx = db.begin().await.expect("begins");
    let (exp_id, _) = request_check(
        &mut tx,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: alice,
            root: root_exp,
            context: None,
        },
    )
    .await
    .expect("requests check");
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root_exp).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(exp_id)
        .execute(db.pool())
        .await
        .expect("expires deadline");
    let claimed = worker
        .claim(&[(ActionKind::RemediationCheck, "fake_probe".to_owned())])
        .await
        .expect("claims");
    assert!(claimed.is_none());
    assert_eq!(
        stored_states(db, root_exp).await,
        vec![
            ("Any".to_owned(), "not_remediated".to_owned()),
            ("fake_probe".to_owned(), "not_remediated".to_owned()),
        ]
    );

    // Queue two probes for bob; confirm the first, then claim_by_id on the second so it ends
    // SUPERSEDED and drops its own source row while Any remains remediated.
    let mut tx = db.begin().await.expect("begins");
    let (c1, _) = request_check(
        &mut tx,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            root: root_sup,
            context: None,
        },
    )
    .await
    .expect("requests c1");
    let (c2, _) = request_check(
        &mut tx,
        &cat,
        &NewCheck {
            handler: "other_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            root: root_sup,
            context: None,
        },
    )
    .await
    .expect("requests c2");
    assert!(
        record_outcome(
            &mut tx,
            &cat,
            c1,
            &ProbeOutcome::FoundEvents {
                events: vec![RemediationEvent {
                    source: "Vendor".to_owned(),
                    event_type: "removed".to_owned(),
                    timestamp: Utc::now(),
                    description: "removed".to_owned(),
                    event_time: None,
                    actor: None,
                    target: Some("bob@example.com".to_owned()),
                    folder: None,
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: None,
            },
        )
        .await
        .expect("confirms c1")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root_sup).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
            ("other_probe".to_owned(), "watching".to_owned()),
        ]
    );
    let sup_claimed = worker
        .claim_by_id(
            c2,
            &[(ActionKind::RemediationCheck, "other_probe".to_owned())],
        )
        .await
        .expect("claim_by_id");
    assert!(sup_claimed.is_none());
    assert_eq!(
        stored_states(db, root_sup).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
        ]
    );
}

#[tokio::test]
async fn observable_writes_and_delivery_tags_update_persisted_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());

    let alice = "<m3@example.com>|alice@example.com";
    let dl = "<m3@example.com>|dl@example.com";
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    // Remediate alice (SUCCESS) and dl (FAILED) BEFORE any alert has those observables.
    let mut tx = db.begin().await.expect("begins");
    let rem_alice = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: alice,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues alice");
    let rem_dl = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "other_remediator",
            observable_type: "email_delivery",
            observable_value: dl,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues dl");
    tx.commit().await.expect("commits");

    let _ = worker
        .claim_by_id(
            rem_alice,
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims alice")
        .expect("leased alice");
    worker
        .end(
            rem_alice,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
            },
        )
        .await
        .expect("ends alice");
    let _ = worker
        .claim_by_id(
            rem_dl,
            &[(ActionKind::Remediation, "other_remediator".to_owned())],
        )
        .await
        .expect("claims dl")
        .expect("leased dl");
    worker
        .end(
            rem_dl,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Failed, "mailbox not found"),
            },
        )
        .await
        .expect("ends dl");

    // Alert arriving later with alice via upsert_observable immediately sees remediated.
    let root1 = make_alert_with_deliveries(db, &[(alice, &[])]).await;
    assert_eq!(
        stored_states(db, root1).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "remediated".to_owned()),
        ]
    );

    // Alert adding both alice and dl sees failed until delivery_expanded is added via
    // add_to_observable, which turns Any to remediated and drops other_remediator's row.
    let root2 = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root2).await.expect("creates");
    tree::upsert_observable(
        &mut tx,
        root2.id,
        &NewObservable::new(ObservableKind::EmailDelivery, alice),
    )
    .await
    .expect("adds alice");
    let dl_obs = tree::upsert_observable(
        &mut tx,
        root2.id,
        &NewObservable::new(ObservableKind::EmailDelivery, dl),
    )
    .await
    .expect("adds dl");
    tx.commit().await.expect("commits");
    assert_eq!(
        stored_states(db, root2.id).await,
        vec![
            ("Any".to_owned(), "failed".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
            ("other_remediator".to_owned(), "failed".to_owned()),
        ]
    );

    let mut tx = db.begin().await.expect("begins");
    let mut additions = ObservableAdditions::default();
    additions.tags.push("delivery_expanded".to_owned());
    tree::add_to_observable(&mut tx, root2.id, dl_obs.id, &additions)
        .await
        .expect("tags dl as delivery_expanded");
    tx.commit().await.expect("commits");
    // For Any, other_remediator's FAILED removal of dl is now explained by delivery_expanded,
    // leaving 1/1 remediated (and dropping other_remediator's row). For email_remediator alone,
    // it never attempted dl so dl stays counted (1/2 -> partial).
    assert_eq!(
        stored_states(db, root2.id).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_updates_to_same_alert_lose_neither_target() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    // Run 8 concurrent pairs targeting different recipients of the same alert so any missing
    // per-root refresh serialization drops one side's update.
    for round in 0..8 {
        let alice = format!("<conc-{round}@example.com>|alice@example.com");
        let bob = format!("<conc-{round}@example.com>|bob@example.com");
        let root = make_alert_with_deliveries(db, &[(&alice, &[]), (&bob, &[])]).await;

        let mut tx = db.begin().await.expect("begins");
        let rem_id = queue_remediation(
            &mut tx,
            &cat,
            &NewRemediation {
                handler: "email_remediator",
                observable_type: "email_delivery",
                observable_value: &alice,
                action: RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor,
                user: None,
            },
        )
        .await
        .expect("queues rem");
        let (check_id, _) = request_check(
            &mut tx,
            &cat,
            &NewCheck {
                handler: "fake_probe",
                observable_type: "email_delivery",
                observable_value: &bob,
                root,
                context: None,
            },
        )
        .await
        .expect("requests check");
        tx.commit().await.expect("commits");

        let w1 = ActionWorker::new(db.clone(), "w1", Duration::from_secs(60), cat.clone());
        let w2 = ActionWorker::new(db.clone(), "w2", Duration::from_secs(60), cat.clone());
        let _ = w1
            .claim_by_id(
                rem_id,
                &[(ActionKind::Remediation, "email_remediator".to_owned())],
            )
            .await
            .expect("claims rem")
            .expect("leased rem");
        let _ = w2
            .claim_by_id(
                check_id,
                &[(ActionKind::RemediationCheck, "fake_probe".to_owned())],
            )
            .await
            .expect("claims check")
            .expect("leased check");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let b2 = barrier.clone();
        let h1 = tokio::spawn(async move {
            b1.wait().await;
            w1.end(
                rem_id,
                &ActionEnd::Remediation {
                    result: RemediatorResult::new(RemediatorStatus::Success, "ok"),
                },
            )
            .await
        });
        let h2 = tokio::spawn(async move {
            b2.wait().await;
            w2.end(
                check_id,
                &ActionEnd::RemediationCheck {
                    outcome: ProbeOutcome::FoundEvents {
                        events: vec![RemediationEvent {
                            source: "Vendor".to_owned(),
                            event_type: "removed".to_owned(),
                            timestamp: Utc::now(),
                            description: "removed".to_owned(),
                            event_time: None,
                            actor: None,
                            target: Some("bob@example.com".to_owned()),
                            folder: None,
                            portal_url: None,
                            metadata: serde_json::Map::new(),
                        }],
                        message: None,
                    },
                },
            )
            .await
        });
        // hang guard: two local single-row transactions finish well within 30s
        let (r1, r2) = tokio::time::timeout(Duration::from_secs(30), async {
            (h1.await.expect("h1"), h2.await.expect("h2"))
        })
        .await
        .expect("concurrent ends complete");
        r1.expect("rem end succeeds");
        r2.expect("check end succeeds");

        assert_eq!(
            stored_states(db, root).await,
            vec![
                ("Any".to_owned(), "remediated".to_owned()),
                ("email_remediator".to_owned(), "partial".to_owned()),
                ("fake_probe".to_owned(), "partial".to_owned()),
            ],
            "round {round} lost an update"
        );
    }
}

#[tokio::test]
async fn backfill_rebuilds_missing_and_removes_stale_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let a1 = make_alert_with_deliveries(db, &[("<bf1@x>|a@x", &[])]).await;
    let a2 = make_alert_with_deliveries(db, &[("<bf2@x>|b@x", &[])]).await;
    let a3 = make_alert_with_deliveries(db, &[]).await;

    // Simulate pre-migration state: raw remediation rows with cleared coverage tables, plus a
    // stale state row on an alert with no remediation activity.
    sqlx::query("DELETE FROM queue.remediation_coverage")
        .execute(db.pool())
        .await
        .expect("clears coverage");
    sqlx::query("DELETE FROM queue.remediation_coverage_states")
        .execute(db.pool())
        .await
        .expect("clears states");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'email_remediator', 'email_delivery', '<bf1@x>|a@x', 'remove', 'COMPLETED', 'SUCCESS'),
                ('remediation', 'email_remediator', 'email_delivery', '<bf2@x>|b@x', 'remove', 'COMPLETED', 'FAILED')",
    )
    .execute(db.pool())
    .await
    .expect("inserts raw remediations");
    sqlx::query(
        "INSERT INTO queue.remediation_coverage_states (root_id, source, state)
         VALUES ($1, 'Any', 'remediated')",
    )
    .bind(a3)
    .execute(db.pool())
    .await
    .expect("inserts stale row");

    // Batch size 1 exercises keyset paging across all three alerts.
    let summary = ace_core::remediation_coverage::backfill(db, 1)
        .await
        .expect("backfills");
    assert_eq!(summary.roots_refreshed, 3);
    assert_eq!(summary.coverage_rows, 2);
    assert_eq!(summary.state_rows, 4);

    assert_eq!(
        stored_states(db, a1).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "remediated".to_owned()),
        ]
    );
    assert_eq!(
        stored_states(db, a2).await,
        vec![
            ("Any".to_owned(), "failed".to_owned()),
            ("email_remediator".to_owned(), "failed".to_owned()),
        ]
    );
    assert!(stored_states(db, a3).await.is_empty(), "stale row removed");

    // Invalid batch sizes fail cleanly.
    assert!(
        ace_core::remediation_coverage::backfill(db, 0)
            .await
            .is_err()
    );
    assert!(
        ace_core::remediation_coverage::backfill(
            db,
            ace_core::remediation_coverage::MAX_BACKFILL_BATCH + 1,
        )
        .await
        .is_err()
    );
}
