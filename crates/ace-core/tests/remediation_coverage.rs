//! Persisted per-alert remediation coverage and per-source filter states (issue #64).

use std::time::Duration;

use ace_core::actions::{
    ActionCatalog, ActionWorker, NewCheck, NewRemediation, cancel_in, delete_in, queue_remediation,
    record_check_try, record_outcome, request_check, retry_in,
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
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(tx.conn())
        .await
        .expect("alerts root");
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

async fn read_coverage(db: &ace_core::Db, root: Uuid) -> ace_core::remediation_coverage::Coverage {
    let mut tx = db.begin().await.expect("begins");
    let map = ace_core::remediation_coverage::read_coverage_in(&mut tx, &[root])
        .await
        .expect("reads persisted coverage");
    tx.commit().await.expect("commits");
    map.get(&root).cloned().unwrap_or_default()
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
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (check_id, created) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: bob,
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
    let mut locked = ace_core::queue::lock_root(&mut tx, root_exp)
        .await
        .expect("locks root");
    let (exp_id, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: alice,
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
    let mut locked = ace_core::queue::lock_root(&mut tx, root_sup)
        .await
        .expect("locks root");
    let (c1, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            context: None,
        },
    )
    .await
    .expect("requests c1");
    let (c2, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "other_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            context: None,
        },
    )
    .await
    .expect("requests c2");
    assert!(
        record_outcome(
            locked.tx(),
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
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root2.id)
        .execute(tx.conn())
        .await
        .expect("alerts root2");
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
        let mut locked = ace_core::queue::lock_root(&mut tx, root)
            .await
            .expect("locks root");
        let (check_id, _) = request_check(
            &mut locked,
            &cat,
            &NewCheck {
                handler: "fake_probe",
                observable_type: "email_delivery",
                observable_value: &bob,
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
    // Pre-migration check-only alert (no email_delivery observable, only a remediation_check).
    let a_check = make_alert_with_deliveries(db, &[]).await;
    // Empty alert carrying a stale queue.remediation_coverage row with NO state row.
    let a_stale_cov = make_alert_with_deliveries(db, &[]).await;
    // Unalerted root carrying a stale queue.remediation_coverage row.
    let unalerted = NewRoot::new("email");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &unalerted)
        .await
        .expect("creates unalerted");
    tx.commit().await.expect("commits");

    let seed_pre_migration = || async {
        sqlx::query("DELETE FROM queue.remediation_coverage")
            .execute(db.pool())
            .await
            .expect("clears coverage");
        sqlx::query("DELETE FROM queue.remediation_coverage_states")
            .execute(db.pool())
            .await
            .expect("clears states");
        sqlx::query(
            "INSERT INTO queue.remediation_coverage_states (root_id, source, state)
             VALUES ($1, 'Any', 'remediated')",
        )
        .bind(a3)
        .execute(db.pool())
        .await
        .expect("inserts stale state row");
        let stale_json = json!({
            "targets": [{
                "target": "<stale@x>|ghost@x",
                "sources": ["ACE"],
                "failed": false,
                "pending": false,
                "remediating": false,
                "not_found": false,
                "attempted": true,
                "undelivered": null,
                "not_delivered": false
            }]
        });
        sqlx::query(
            "INSERT INTO queue.remediation_coverage (root_id, coverage) VALUES ($1, $2), ($3, $2)",
        )
        .bind(a_stale_cov)
        .bind(&stale_json)
        .bind(unalerted.id)
        .execute(db.pool())
        .await
        .expect("inserts stale coverage rows");
    };

    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'email_remediator', 'email_delivery', '<bf1@x>|a@x', 'remove', 'COMPLETED', 'SUCCESS'),
                ('remediation', 'email_remediator', 'email_delivery', '<bf2@x>|b@x', 'remove', 'COMPLETED', 'FAILED')",
    )
    .execute(db.pool())
    .await
    .expect("inserts raw remediations");
    let check_id: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, status, result)
         VALUES ('remediation_check', 'fake_probe', 'email_delivery', '<bf-chk@x>|c@x', 'COMPLETED', 'CONFIRMED')
         RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .expect("inserts raw check");
    sqlx::query("INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)")
        .bind(check_id)
        .bind(a_check)
        .execute(db.pool())
        .await
        .expect("attaches raw check");

    let assert_all_clean = || async {
        assert_eq!(
            stored_states(db, a1).await,
            vec![
                ("Any".to_owned(), "remediated".to_owned()),
                ("email_remediator".to_owned(), "remediated".to_owned()),
            ]
        );
        assert_eq!(read_coverage(db, a1).await.filter_value(), "remediated");
        assert_eq!(
            stored_states(db, a2).await,
            vec![
                ("Any".to_owned(), "failed".to_owned()),
                ("email_remediator".to_owned(), "failed".to_owned()),
            ]
        );
        assert_eq!(read_coverage(db, a2).await.filter_value(), "failed");
        assert_eq!(
            stored_states(db, a_check).await,
            vec![
                ("Any".to_owned(), "remediated".to_owned()),
                ("fake_probe".to_owned(), "remediated".to_owned()),
            ]
        );
        assert!(has_coverage_row(db, a_check).await);
        assert_eq!(
            read_coverage(db, a_check).await.filter_value(),
            "remediated"
        );
        assert!(
            stored_states(db, a3).await.is_empty(),
            "stale state removed"
        );
        assert!(!has_coverage_row(db, a3).await);
        assert!(
            !has_coverage_row(db, a_stale_cov).await,
            "stale queue.remediation_coverage row with no state row must be removed"
        );
        assert!(
            !has_coverage_row(db, unalerted.id).await,
            "stale coverage row on unalerted root must be removed"
        );
    };

    // Pass 1: batch_size = 1 exercises keyset paging across all six roots.
    seed_pre_migration().await;
    let summary = ace_core::remediation_coverage::backfill(db, 1)
        .await
        .expect("backfills batch=1");
    assert_eq!(summary.roots_refreshed, 6);
    assert_eq!(summary.coverage_rows, 3);
    assert_eq!(summary.state_rows, 6);
    assert_all_clean().await;

    // Pass 2: batch_size = 10 exercises multi-root unnest batching over populated, check-only,
    // and empty/stale roots in a single refresh_batch_in call.
    seed_pre_migration().await;
    let batch_summary = ace_core::remediation_coverage::backfill(db, 10)
        .await
        .expect("backfills batch=10");
    assert_eq!(batch_summary, summary);
    assert_all_clean().await;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remediation_check_end_and_claim_expiry_do_not_deadlock_with_task_writes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());

    let alice = "<r1-1@example.com>|alice@example.com";
    let root = make_alert_with_deliveries(db, &[(alice, &[])]).await;

    // Part 1: `lock_root` + `record_outcome` (as `Api::land` / `writes::apply` does) vs
    // `ActionWorker::end_in` on the same leased check must not AB-BA deadlock.
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (check_id, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: alice,
            context: None,
        },
    )
    .await
    .expect("requests check");
    tx.commit().await.expect("commits");

    let _ = worker
        .claim_by_id(
            check_id,
            &[(ActionKind::RemediationCheck, "fake_probe".to_owned())],
        )
        .await
        .expect("claims check")
        .expect("leased check");

    // Hold `analysis.roots(root) FOR UPDATE` so `ActionWorker::end_in`'s `FOR KEY SHARE` prelock
    // blocks on the root before locking `queue.actions(check_id) FOR UPDATE`.
    let mut tx_a = db.begin().await.expect("begins tx_a");
    sqlx::query("SELECT id FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(tx_a.conn())
        .await
        .expect("locks root FOR UPDATE");

    let db_b = db.clone();
    let worker_b = worker.clone();
    let handle_b = tokio::spawn(async move {
        let mut tx_b = db_b.begin().await?;
        worker_b
            .end_in(
                &mut tx_b,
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
                            target: Some("alice@example.com".to_owned()),
                            folder: None,
                            portal_url: None,
                            metadata: serde_json::Map::new(),
                        }],
                        message: None,
                    },
                },
            )
            .await?;
        tx_b.commit().await?;
        Ok::<_, ace_core::actions::ActionError>(())
    });

    crate::common::until_sessions_wait(db, 1, "ActionWorker::end_in waiting on root lock").await;

    // Tx A now locks queue.actions(check_id) FOR UPDATE while holding analysis.roots(root).
    let recorded = record_outcome(
        &mut tx_a,
        &cat,
        check_id,
        &ProbeOutcome::NotFound { message: None },
    )
    .await
    .expect("record_outcome must not deadlock with ActionWorker::end_in");
    assert!(!recorded, "leased check should not accept module outcome");
    tx_a.commit().await.expect("commits tx_a");

    // hang guard: local single-row transaction finishes immediately once tx_a commits
    tokio::time::timeout(Duration::from_secs(30), handle_b)
        .await
        .expect("end_in completes")
        .expect("task join")
        .expect("end_in must not deadlock");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
        ]
    );

    // Part 2: `lock_root` + `record_outcome` vs `ActionWorker::claim` expiring a check must not
    // deadlock, and if `record_outcome` confirms the check first, expiry must not overwrite it.
    let bob = "<r1-1@example.com>|bob@example.com";
    let root_exp = make_alert_with_deliveries(db, &[(bob, &[])]).await;
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root_exp)
        .await
        .expect("locks root");
    let (exp_id, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "other_probe",
            observable_type: "email_delivery",
            observable_value: bob,
            context: None,
        },
    )
    .await
    .expect("requests exp check");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(exp_id)
        .execute(db.pool())
        .await
        .expect("expires deadline");

    // Hold `analysis.roots(root_exp) FOR UPDATE` so `ActionWorker::claim`'s `FOR KEY SHARE`
    // expiry prelock blocks on the root before locking `queue.actions(exp_id) FOR UPDATE`.
    let mut tx_a = db.begin().await.expect("begins tx_a");
    sqlx::query("SELECT id FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root_exp)
        .execute(tx_a.conn())
        .await
        .expect("locks root_exp FOR UPDATE");

    let worker_c = worker.clone();
    let handle_c = tokio::spawn(async move {
        worker_c
            .claim(&[(ActionKind::RemediationCheck, "other_probe".to_owned())])
            .await
    });

    crate::common::until_sessions_wait(db, 1, "ActionWorker::claim expiry waiting on root lock")
        .await;

    let recorded = record_outcome(
        &mut tx_a,
        &cat,
        exp_id,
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
    .expect("record_outcome must not deadlock with claim expiry");
    assert!(recorded, "unleased check accepts confirmation");
    tx_a.commit().await.expect("commits tx_a");

    // hang guard: claim finalization completes immediately once tx_a commits
    let claimed = tokio::time::timeout(Duration::from_secs(30), handle_c)
        .await
        .expect("claim completes")
        .expect("task join")
        .expect("claim must not deadlock");
    assert!(claimed.is_none());
    assert_eq!(
        stored_states(db, root_exp).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("other_probe".to_owned(), "remediated".to_owned()),
        ],
        "expiry must not overwrite confirmation recorded before it finalized"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_email_delivery_insert_and_remediation_never_leave_stale_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    // Case 1: ActionWorker::end completes remediation on V while alert R inserts V uncommitted.
    let v1 = "<r1-3-end@example.com>|alice@example.com";
    let mut tx = db.begin().await.expect("begins");
    let rem_id = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: v1,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues remediation");
    tx.commit().await.expect("commits");
    let _ = worker
        .claim_by_id(
            rem_id,
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims")
        .expect("leased");

    let root1 = make_alert_with_deliveries(db, &[]).await;
    let mut tx_obs = db.begin().await.expect("begins tx_obs");
    tree::upsert_observable(
        &mut tx_obs,
        root1,
        &NewObservable::new(ObservableKind::EmailDelivery, v1),
    )
    .await
    .expect("inserts email_delivery uncommitted");

    let worker_end = worker.clone();
    let end_handle = tokio::spawn(async move {
        worker_end
            .end(
                rem_id,
                &ActionEnd::Remediation {
                    result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
                },
            )
            .await
    });

    // Wait until either end_handle blocks on the delivery lock (expected after fix) or finishes
    // early without waiting (the R1-3 bug before fix).
    let started = std::time::Instant::now();
    loop {
        if end_handle.is_finished() {
            let res = end_handle.await.expect("join");
            tx_obs.commit().await.expect("commits tx_obs");
            res.expect("end succeeds");
            break;
        }
        if crate::common::sessions_waiting(db).await >= 1 {
            tx_obs.commit().await.expect("commits tx_obs");
            // hang guard: remediation end finishes immediately once tx_obs commits
            tokio::time::timeout(Duration::from_secs(30), end_handle)
                .await
                .expect("end completes")
                .expect("join")
                .expect("end succeeds");
            break;
        }
        // hang guard: either end blocks on delivery lock or finishes early
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "remediation end neither blocked nor finished"
        );
        // polls pg_locks / handle completion for the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        stored_states(db, root1).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "remediated".to_owned()),
        ],
        "overlapping email_delivery insert and remediation end must not leave stale coverage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_terminal_probe_try_does_not_lock_root_or_refresh_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());

    let alice = "<r1-7@example.com>|alice@example.com";
    let root = make_alert_with_deliveries(db, &[(alice, &[])]).await;

    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (check_id, _) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: alice,
            context: None,
        },
    )
    .await
    .expect("requests check");
    tx.commit().await.expect("commits");

    let _ = worker
        .claim_by_id(
            check_id,
            &[(ActionKind::RemediationCheck, "fake_probe".to_owned())],
        )
        .await
        .expect("claims")
        .expect("leased");

    // Hold `analysis.roots(root) FOR UPDATE`: a non-terminal Pending try must complete without
    // taking `analysis.roots FOR KEY SHARE` or refreshing coverage.
    let mut tx_root = db.begin().await.expect("begins tx_root");
    sqlx::query("SELECT id FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(tx_root.conn())
        .await
        .expect("locks root FOR UPDATE");

    // hang guard: non-terminal end does not touch analysis.roots, so it returns immediately
    tokio::time::timeout(
        Duration::from_secs(5),
        worker.end(
            check_id,
            &ActionEnd::RemediationCheck {
                outcome: ProbeOutcome::Pending {
                    message: Some("still checking".to_owned()),
                },
            },
        ),
    )
    .await
    .expect("non-terminal Pending try must not block on analysis.roots lock")
    .expect("Pending end succeeds");

    tx_root.commit().await.expect("commits tx_root");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );

    // Subsequent terminal FoundEvents try refreshes coverage to remediated.
    sqlx::query("UPDATE queue.actions SET run_after = now() WHERE id = $1")
        .bind(check_id)
        .execute(db.pool())
        .await
        .expect("makes check due");
    let _ = worker
        .claim_by_id(
            check_id,
            &[(ActionKind::RemediationCheck, "fake_probe".to_owned())],
        )
        .await
        .expect("re-claims")
        .expect("re-leased");
    worker
        .end(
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
                        target: Some("alice@example.com".to_owned()),
                        folder: None,
                        portal_url: None,
                        metadata: serde_json::Map::new(),
                    }],
                    message: None,
                },
            },
        )
        .await
        .expect("terminal end succeeds");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
        ]
    );
}

async fn has_coverage_row(db: &ace_core::Db, root: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM queue.remediation_coverage WHERE root_id = $1)",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("checks remediation_coverage row")
}

#[tokio::test]
async fn unalerted_email_root_skips_coverage_until_alerted() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker_act =
        ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    let alice = "<r1-5@example.com>|alice@example.com";
    // Pre-remediate alice so alerting the root immediately produces remediated coverage.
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
    .expect("queues rem");
    tx.commit().await.expect("commits");
    let _ = worker_act
        .claim_by_id(
            rem_id,
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims")
        .expect("leased");
    worker_act
        .end(
            rem_id,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
            },
        )
        .await
        .expect("ends");

    let catalog_mods = ace_core::eligibility::Catalog::new([ace_mod_rdap::MANIFEST]);
    let modes = ace_core::modes::Modes::ace3().with_module_in_mode("email", "rdap_analyzer");
    let orchestrator = ace_core::orchestrator::Orchestrator::new(catalog_mods, modes);
    let (root, _) = crate::common::root_with(
        db,
        "email",
        &[
            (ObservableKind::Fqdn, "first.example"),
            (ObservableKind::Fqdn, "second.example"),
        ],
    )
    .await;
    crate::common::start(db, &orchestrator, root).await;

    let pool_worker =
        crate::common::worker(&test_db, "w1", &["rdap_analyzer"], Duration::from_secs(60)).await;
    let task1 = pool_worker.claim().await.expect("claims").expect("task1");
    let task2 = pool_worker.claim().await.expect("claims").expect("task2");

    let observables_added_before: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added before");

    // Landing 1: adds EmailDelivery(alice) with NO detections -> root stays unalerted and must
    // NOT persist coverage rows.
    let mut result1 = crate::common::result(
        serde_json::to_value(ace_results::ResultEnvelope::new(
            ace_results::types::rdap::RdapAnalysis::default(),
        ))
        .expect("serializes envelope"),
    );
    result1
        .observables
        .push(NewObservable::new(ObservableKind::EmailDelivery, alice));
    let mut tx = db.begin().await.expect("begins");
    let prepared1 = orchestrator
        .prepare_landing(
            &mut tx,
            &task1,
            &result1,
            &std::collections::BTreeMap::new(),
            false,
            ace_core::orchestrator::Ending::DoneNotKept,
        )
        .await
        .expect("prepares result1");
    let mut locked1 = ace_core::queue::lock_task_end(&mut tx, task1.root, task1.id)
        .await
        .expect("locks root for result1");
    orchestrator
        .land_ending(&mut locked1, &pool_worker, &task1, &result1, prepared1)
        .await
        .expect("lands result1");
    tx.commit().await.expect("commits");

    assert!(
        !has_coverage_row(db, root).await,
        "unalerted email root must not persist queue.remediation_coverage"
    );
    assert!(
        stored_states(db, root).await.is_empty(),
        "unalerted email root must not persist queue.remediation_coverage_states"
    );

    // Landing 2: raises a detection -> alerted_at transitions NULL -> NOT NULL -> persisted
    // coverage and states are immediately populated.
    let mut result2 = crate::common::result(
        serde_json::to_value(ace_results::ResultEnvelope::new(
            ace_results::types::rdap::RdapAnalysis::default(),
        ))
        .expect("serializes envelope"),
    );
    result2
        .detections
        .push(ace_results::Detection::new("suspicious domain"));
    let mut tx = db.begin().await.expect("begins");
    let prepared2 = orchestrator
        .prepare_landing(
            &mut tx,
            &task2,
            &result2,
            &std::collections::BTreeMap::new(),
            false,
            ace_core::orchestrator::Ending::DoneNotKept,
        )
        .await
        .expect("prepares result2");
    let mut locked2 = ace_core::queue::lock_task_end(&mut tx, task2.root, task2.id)
        .await
        .expect("locks root for result2");
    orchestrator
        .land_ending(&mut locked2, &pool_worker, &task2, &result2, prepared2)
        .await
        .expect("lands result2");
    tx.commit().await.expect("commits");

    assert!(
        has_coverage_row(db, root).await,
        "alerted root must persist queue.remediation_coverage"
    );
    let observables_added_after: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added after");
    assert_eq!(
        observables_added_after,
        observables_added_before + 1,
        "landing email_delivery must increment analysis.roots.observables_added"
    );
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "remediated".to_owned()),
        ]
    );
}

#[tokio::test]
async fn submit_create_batches_email_delivery_coverage_refresh() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker_act =
        ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    let d1 = "<r1-6@example.com>|a@example.com";
    let d2 = "<r1-6@example.com>|b@example.com";
    let d3 = "<r1-6@example.com>|c@example.com";

    // Pre-remediate d1 (SUCCESS) and d3 (FAILED).
    let mut tx = db.begin().await.expect("begins");
    let rem_ids = ace_core::actions::queue_remediations_in(
        &mut tx,
        &cat,
        &[
            NewRemediation {
                handler: "email_remediator",
                observable_type: "email_delivery",
                observable_value: d1,
                action: RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor,
                user: None,
            },
            NewRemediation {
                handler: "other_remediator",
                observable_type: "email_delivery",
                observable_value: d3,
                action: RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor,
                user: None,
            },
        ],
    )
    .await
    .expect("queues remediations");
    tx.commit().await.expect("commits");
    let _ = worker_act
        .claim_by_id(
            rem_ids[0],
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims d1")
        .expect("leased d1");
    worker_act
        .end(
            rem_ids[0],
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "ok"),
            },
        )
        .await
        .expect("ends d1");
    let _ = worker_act
        .claim_by_id(
            rem_ids[1],
            &[(ActionKind::Remediation, "other_remediator".to_owned())],
        )
        .await
        .expect("claims d3")
        .expect("leased d3");
    worker_act
        .end(
            rem_ids[1],
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Failed, "err"),
            },
        )
        .await
        .expect("ends d3");

    let cache = tempfile::tempdir().expect("cache dir");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("bucket config"),
        ace_store::NodeCache::new(cache.path(), 1 << 20).expect("cache"),
    )
    .await;
    let bucket = ace_core::bucket::Bucket::new(
        db.clone(),
        store,
        ace_core::bucket::BucketSettings::default(),
    );
    let orchestrator = ace_core::orchestrator::Orchestrator::new(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
    );

    let submission: ace_core::submit::Submission = serde_json::from_value(json!({
        "analysis_mode": "correlation",
        "description": "batched submit test",
        "observables": [
            {"type": "email_delivery", "value": d1},
            {"type": "email_delivery", "value": d2},
        ],
    }))
    .expect("valid submission");
    let mut origin = ace_core::submit::Origin::default();
    origin
        .observables
        .push(NewObservable::new(ObservableKind::EmailDelivery, d3));
    let root =
        ace_core::submit::prepare(&orchestrator, &submission, &origin, &[]).expect("prepares root");

    let mut tx = db.begin().await.expect("begins");
    ace_core::submit::create(
        &mut tx,
        &bucket,
        &orchestrator,
        &root,
        &submission,
        &origin,
        &[],
        tree::DirectivesFrom::submission("test"),
    )
    .await
    .expect("creates root");
    let (ins, upd): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads pg_stat_xact_user_tables");
    tx.commit().await.expect("commits");
    assert_eq!(
        (ins, upd),
        (1, 0),
        "submit::create with 3 email_delivery observables must refresh coverage once, not per observable"
    );

    let mut tx = db.begin().await.expect("begins");
    let cov = ace_core::remediation_coverage::read_coverage_in(&mut tx, &[root.id])
        .await
        .expect("reads coverage");
    tx.commit().await.expect("commits");
    assert_eq!(cov[&root.id].targets.len(), 3);
    let observables_added: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root.id)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added");
    assert_eq!(
        observables_added, 3,
        "submit::create must count all 3 inserted email_delivery observables"
    );
    assert_eq!(
        stored_states(db, root.id).await,
        vec![
            ("Any".to_owned(), "failed".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
            ("other_remediator".to_owned(), "failed".to_owned()),
        ]
    );
}

#[tokio::test]
async fn add_from_result_and_hooks_write_update_persisted_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker_act =
        ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    let alice = "<r1-8@example.com>|alice@example.com";
    let dl = "<r1-8@example.com>|dl@example.com";

    // Pre-remediate alice (SUCCESS) and dl (FAILED).
    let mut tx = db.begin().await.expect("begins");
    let rem_ids = ace_core::actions::queue_remediations_in(
        &mut tx,
        &cat,
        &[
            NewRemediation {
                handler: "email_remediator",
                observable_type: "email_delivery",
                observable_value: alice,
                action: RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor,
                user: None,
            },
            NewRemediation {
                handler: "other_remediator",
                observable_type: "email_delivery",
                observable_value: dl,
                action: RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor,
                user: None,
            },
        ],
    )
    .await
    .expect("queues remediations");
    tx.commit().await.expect("commits");
    let _ = worker_act
        .claim_by_id(
            rem_ids[0],
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims alice")
        .expect("leased alice");
    worker_act
        .end(
            rem_ids[0],
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
            },
        )
        .await
        .expect("ends alice");
    let _ = worker_act
        .claim_by_id(
            rem_ids[1],
            &[(ActionKind::Remediation, "other_remediator".to_owned())],
        )
        .await
        .expect("claims dl")
        .expect("leased dl");
    worker_act
        .end(
            rem_ids[1],
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Failed, "not a mailbox"),
            },
        )
        .await
        .expect("ends dl");

    // Part 1: land EmailDelivery observables via `tree::add_from_result` (including a duplicate
    // entry to force two chunks and verify one refresh updates persisted coverage).
    let root = make_alert_with_deliveries(db, &[]).await;
    let mut tx = db.begin().await.expect("begins");
    let seed = tree::upsert_observable(
        &mut tx,
        root,
        &NewObservable::new(ObservableKind::Fqdn, "seed.example"),
    )
    .await
    .expect("upserts seed");
    let envelope = crate::common::result(
        serde_json::to_value(ace_results::ResultEnvelope::new(
            ace_results::types::rdap::RdapAnalysis::default(),
        ))
        .expect("serializes envelope"),
    );
    let result_id = tree::insert_result(&mut tx, root, seed.id, "rdap_analyzer", &envelope)
        .await
        .expect("inserts result");
    let obs_alice = NewObservable::new(ObservableKind::EmailDelivery, alice);
    let obs_dl = NewObservable::new(ObservableKind::EmailDelivery, dl);
    let obs_alice_dup = NewObservable::new(ObservableKind::EmailDelivery, alice);
    let additions = [
        tree::ResultAddition {
            observable: &obs_alice,
            file: None,
        },
        tree::ResultAddition {
            observable: &obs_dl,
            file: None,
        },
        tree::ResultAddition {
            observable: &obs_alice_dup,
            file: None,
        },
    ];
    tree::add_from_result(
        &mut tx,
        root,
        result_id,
        false,
        1,
        tree::DirectivesFrom::module("email_analyzer"),
        &additions,
    )
    .await
    .expect("add_from_result succeeds");
    tx.commit().await.expect("commits");

    assert!(has_coverage_row(db, root).await);
    assert_eq!(read_coverage(db, root).await.filter_value(), "failed");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "failed".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
            ("other_remediator".to_owned(), "failed".to_owned()),
        ]
    );

    // Part 2: run `Orchestrator::run_hooks` with a modifier rule adding `delivery_expanded` to dl,
    // which must refresh persisted coverage and states from `failed` to `remediated`.
    let overlay = ace_sdk::Overlay::from_yaml(
        r#"
hooks:
  observable_modifier:
    rules:
      - name: mark expanded delivery
        uuid: 11111111-2222-3333-4444-555555555555
        conditions:
          observable_types: [email_delivery]
          value_pattern: '\|dl@example\.com$'
        actions:
          add_tags: [delivery_expanded]
"#,
    )
    .expect("parses hooks overlay");
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    let orchestrator = ace_core::orchestrator::Orchestrator::new(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
    )
    .with_hooks(hooks);
    crate::common::start(db, &orchestrator, root).await;

    let hooks_worker = crate::common::worker(
        &test_db,
        "core/hooks",
        &[ace_core::hooks::HOOKS_MODULE],
        Duration::from_secs(60),
    )
    .await;
    let task = hooks_worker
        .claim()
        .await
        .expect("claims hooks task")
        .expect("hooks task");
    let ran = orchestrator
        .run_hooks(&hooks_worker, &task)
        .await
        .expect("runs hooks");
    assert!(ran.effects.matched, "modifier rule must match dl");

    assert_eq!(read_coverage(db, root).await.filter_value(), "remediated");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
        ]
    );
}

#[tokio::test]
async fn deleting_only_check_removes_empty_coverage_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();

    // Check-only alert: no email_delivery observable on the root.
    let root = make_alert_with_deliveries(db, &[]).await;
    assert!(!has_coverage_row(db, root).await);

    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (check_id, created) = request_check(
        &mut locked,
        &cat,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: "<check-only@example.com>|alice@example.com",
            context: None,
        },
    )
    .await
    .expect("requests check");
    assert!(created);
    tx.commit().await.expect("commits");

    assert!(has_coverage_row(db, root).await);
    assert_eq!(read_coverage(db, root).await.filter_value(), "watching");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );

    // Deleting the sole check leaves 0 targets and must delete the row from
    // `queue.remediation_coverage` (`empty_cov_roots`) as well as its state rows.
    let mut tx = db.begin().await.expect("begins");
    assert!(
        delete_in(&mut tx, check_id)
            .await
            .expect("deletes")
            .is_some()
    );
    tx.commit().await.expect("commits");

    assert!(
        !has_coverage_row(db, root).await,
        "empty coverage row must be deleted from queue.remediation_coverage"
    );
    assert!(read_coverage(db, root).await.targets.is_empty());
    assert!(stored_states(db, root).await.is_empty());
}

#[tokio::test]
async fn shared_delivery_fan_out_updates_multiple_alerts_with_distinct_targets() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let worker = ActionWorker::new(db.clone(), "worker-1", Duration::from_secs(60), cat.clone());
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    let shared = "<campaign@example.com>|shared@example.com";
    let extra1 = "<campaign@example.com>|extra1@example.com";
    let extra2 = "<campaign@example.com>|extra2@example.com";

    // Two alerts share `shared`, with different other targets and tags:
    // r1 has 2 counted targets (shared, extra1);
    // r2 has 1 counted target once extra2's FAILED removal is explained by `delivery_expanded`.
    let r1 = make_alert_with_deliveries(db, &[(shared, &[]), (extra1, &[])]).await;
    let r2 =
        make_alert_with_deliveries(db, &[(shared, &[]), (extra2, &["delivery_expanded"])]).await;

    let mut tx = db.begin().await.expect("begins");
    let rem_extra2 = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "other_remediator",
            observable_type: "email_delivery",
            observable_value: extra2,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues extra2");
    tx.commit().await.expect("commits");
    let _ = worker
        .claim_by_id(
            rem_extra2,
            &[(ActionKind::Remediation, "other_remediator".to_owned())],
        )
        .await
        .expect("claims extra2")
        .expect("leased extra2");
    worker
        .end(
            rem_extra2,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Failed, "distribution list"),
            },
        )
        .await
        .expect("ends extra2");

    // Queueing a removal on `shared` fans out to BOTH r1 and r2.
    let mut tx = db.begin().await.expect("begins");
    let rem_shared = queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: shared,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues shared");
    tx.commit().await.expect("commits");

    assert_eq!(read_coverage(db, r1).await.filter_value(), "remediating");
    assert_eq!(read_coverage(db, r2).await.filter_value(), "remediating");
    assert_eq!(
        stored_states(db, r1).await,
        vec![
            ("Any".to_owned(), "remediating".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
        ]
    );
    assert_eq!(
        stored_states(db, r2).await,
        vec![
            ("Any".to_owned(), "remediating".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
        ]
    );

    // Completing the removal on `shared` updates BOTH alerts to their distinct final states.
    let _ = worker
        .claim_by_id(
            rem_shared,
            &[(ActionKind::Remediation, "email_remediator".to_owned())],
        )
        .await
        .expect("claims shared")
        .expect("leased shared");
    worker
        .end(
            rem_shared,
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Success, "deleted"),
            },
        )
        .await
        .expect("ends shared");

    assert_eq!(read_coverage(db, r1).await.filter_value(), "partial");
    assert_eq!(read_coverage(db, r2).await.filter_value(), "remediated");
    assert_eq!(
        stored_states(db, r1).await,
        vec![
            ("Any".to_owned(), "partial".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
        ]
    );
    assert_eq!(
        stored_states(db, r2).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("email_remediator".to_owned(), "partial".to_owned()),
        ]
    );
}

#[tokio::test]
async fn record_check_try_refreshes_coverage_when_created_or_completed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let delivery = "<msg-try@example.com>|carol@example.com";
    let root = make_alert_with_deliveries(db, &[(delivery, &[])]).await;

    // `create_if_missing: false` with no existing check leaves coverage absent.
    let mut tx = db.begin().await.expect("begins");
    let skipped = record_check_try(
        &mut tx,
        &cat,
        root,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: delivery,
            context: None,
        },
        None,
        false,
    )
    .await
    .expect("records check try");
    tx.commit().await.expect("commits");
    assert!(!skipped.created);
    assert_eq!(read_coverage(db, root).await.filter_value(), "none");
    assert!(stored_states(db, root).await.is_empty());

    // Creating a check with no outcome refreshes coverage to `watching`.
    let mut tx = db.begin().await.expect("begins");
    let created = record_check_try(
        &mut tx,
        &cat,
        root,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: delivery,
            context: None,
        },
        None,
        true,
    )
    .await
    .expect("creates check try");
    tx.commit().await.expect("commits");
    assert!(created.created);
    assert_eq!(read_coverage(db, root).await.filter_value(), "watching");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );

    // Concluding the existing check to `COMPLETED` via `record_check_try` refreshes coverage.
    let mut tx = db.begin().await.expect("begins");
    let concluded = record_check_try(
        &mut tx,
        &cat,
        root,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: delivery,
            context: None,
        },
        Some(&ProbeOutcome::FoundEvents {
            events: vec![RemediationEvent {
                source: "Vendor".to_owned(),
                event_type: "removed".to_owned(),
                timestamp: Utc::now(),
                description: "quarantined".to_owned(),
                event_time: None,
                actor: None,
                target: Some("carol@example.com".to_owned()),
                folder: None,
                portal_url: None,
                metadata: serde_json::Map::new(),
            }],
            message: Some("confirmed".to_owned()),
        }),
        false,
    )
    .await
    .expect("concludes check try");
    tx.commit().await.expect("commits");
    assert!(!concluded.created);
    assert!(concluded.recorded);
    assert_eq!(read_coverage(db, root).await.filter_value(), "remediated");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
        ]
    );

    // Creating a check and recording a non-terminal `Pending` outcome in the same call (run-1
    // path) must still refresh coverage to `watching`.
    let delivery_pending = "<msg-try-pending@example.com>|dave@example.com";
    let root_pending = make_alert_with_deliveries(db, &[(delivery_pending, &[])]).await;
    let mut tx = db.begin().await.expect("begins");
    let created_pending = record_check_try(
        &mut tx,
        &cat,
        root_pending,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: delivery_pending,
            context: None,
        },
        Some(&ProbeOutcome::Pending { message: None }),
        true,
    )
    .await
    .expect("creates check with pending outcome");
    tx.commit().await.expect("commits");
    assert!(created_pending.created);
    assert!(created_pending.recorded);
    assert_eq!(
        read_coverage(db, root_pending).await.filter_value(),
        "watching"
    );
    assert_eq!(
        stored_states(db, root_pending).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );

    // A follow-up non-terminal `Pending` try on the existing check keeps `watching` without
    // writing to `queue.remediation_coverage`. Replace the persisted JSONB with a sentinel so a
    // spurious `refresh_roots_in` cannot be hidden by `IS DISTINCT FROM` skipping identical JSONB.
    let sentinel = json!({"sentinel": "record_check_try_pending"});
    sqlx::query("UPDATE queue.remediation_coverage SET coverage = $2 WHERE root_id = $1")
        .bind(root_pending)
        .bind(&sentinel)
        .execute(db.pool())
        .await
        .expect("writes sentinel coverage row");

    let mut tx = db.begin().await.expect("begins");
    let (ins_before, upd_before): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads pg_stat_xact_user_tables before");
    let repeated_pending = record_check_try(
        &mut tx,
        &cat,
        root_pending,
        &NewCheck {
            handler: "fake_probe",
            observable_type: "email_delivery",
            observable_value: delivery_pending,
            context: None,
        },
        Some(&ProbeOutcome::Pending { message: None }),
        true,
    )
    .await
    .expect("records follow-up pending try");
    let (ins_after, upd_after): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads pg_stat_xact_user_tables after");
    tx.commit().await.expect("commits");
    assert!(!repeated_pending.created);
    assert!(repeated_pending.recorded);
    assert_eq!(
        (ins_after - ins_before, upd_after - upd_before),
        (0, 0),
        "follow-up non-terminal Pending try must not refresh persisted coverage"
    );
    let stored_json: serde_json::Value =
        sqlx::query_scalar("SELECT coverage FROM queue.remediation_coverage WHERE root_id = $1")
            .bind(root_pending)
            .fetch_one(db.pool())
            .await
            .expect("reads raw coverage json");
    assert_eq!(
        stored_json, sentinel,
        "follow-up non-terminal Pending try must leave persisted coverage row untouched"
    );
    assert_eq!(
        stored_states(db, root_pending).await,
        vec![
            ("Any".to_owned(), "watching".to_owned()),
            ("fake_probe".to_owned(), "watching".to_owned()),
        ]
    );
}

#[tokio::test]
async fn writes_apply_refreshes_coverage_for_remediation_check_writes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let delivery = "<msg-writes@example.com>|erin@example.com";
    let root = make_alert_with_deliveries(db, &[(delivery, &[])]).await;

    let observable_id: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables
         WHERE root_id = $1 AND type = 'email_delivery' AND value = $2",
    )
    .bind(root)
    .bind(delivery)
    .fetch_one(db.pool())
    .await
    .expect("reads email_delivery observable id");

    let cache = tempfile::tempdir().expect("cache dir");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("bucket config"),
        ace_store::NodeCache::new(cache.path(), 1 << 20).expect("cache"),
    )
    .await;
    let bucket = ace_core::bucket::Bucket::new(
        db.clone(),
        store,
        ace_core::bucket::BucketSettings::default(),
    );
    let stores = ace_core::writes::Stores {
        archive: None,
        bucket: &bucket,
        actions: &cat,
    };
    let task = ace_core::queue::Task {
        id: ace_core::queue::TaskId(1),
        root,
        observable: ace_core::queue::TaskObservable {
            id: tree::ObservableId(observable_id),
            kind: ObservableKind::EmailDelivery,
            value: delivery.to_owned(),
            time: None,
            directives: Vec::new(),
        },
        module: "test_probe_module".to_owned(),
        attempts: 1,
        input_hashes: Vec::new(),
        lease_expires_at: Utc::now(),
        delayed: None,
        held_back: None,
    };

    // Batch of two new `Checked::RemediationCheck` writes with distinct JSONB transitions: a
    // concluding `FoundEvents` write (`fake_probe`, sets `sources = {"Vendor"}` with `pending =
    // false`) followed by a `Pending` write (`other_probe`, sets `pending = true`). Deferred
    // batching performs one update `(0, 1)`; eager `request_check` or eager `record_outcome`
    // produces `(0, 2)` or `(0, 3)`.
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (ins_before, upd_before): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables before batch");
    ace_core::writes::apply(
        &mut locked,
        stores,
        &task,
        &[
            ace_core::writes::Checked::RemediationCheck {
                probe: "fake_probe",
                context: None,
                outcome: Some(ProbeOutcome::FoundEvents {
                    events: vec![RemediationEvent {
                        source: "Vendor".to_owned(),
                        event_type: "removed".to_owned(),
                        timestamp: Utc::now(),
                        description: "quarantined".to_owned(),
                        event_time: None,
                        actor: None,
                        target: Some("erin@example.com".to_owned()),
                        folder: None,
                        portal_url: None,
                        metadata: serde_json::Map::new(),
                    }],
                    message: Some("confirmed".to_owned()),
                }),
            },
            ace_core::writes::Checked::RemediationCheck {
                probe: "other_probe",
                context: None,
                outcome: Some(ProbeOutcome::Pending { message: None }),
            },
        ],
    )
    .await
    .expect("applies creation batch");
    let (ins_after, upd_after): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables after batch");
    tx.commit().await.expect("commits");
    assert_eq!(read_coverage(db, root).await.filter_value(), "remediated");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
            ("other_probe".to_owned(), "watching".to_owned()),
        ]
    );
    assert_eq!(
        (ins_after - ins_before, upd_after - upd_before),
        (0, 1),
        "writes::apply must defer one coverage refresh across a batch of remediation-check writes"
    );

    // A follow-up non-terminal `Pending` write on an existing check does not refresh coverage.
    // Replace the stored JSONB with a distinct sentinel so a spurious refresh overwrites it and
    // registers an update.
    let sentinel = json!({"sentinel": "writes_apply_repeat_pending"});
    sqlx::query("UPDATE queue.remediation_coverage SET coverage = $2 WHERE root_id = $1")
        .bind(root)
        .bind(&sentinel)
        .execute(db.pool())
        .await
        .expect("writes sentinel coverage row");

    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (ins_before, upd_before): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables before repeat");
    ace_core::writes::apply(
        &mut locked,
        stores,
        &task,
        &[ace_core::writes::Checked::RemediationCheck {
            probe: "other_probe",
            context: None,
            outcome: Some(ProbeOutcome::Pending { message: None }),
        }],
    )
    .await
    .expect("applies repeat pending write");
    let (ins_after, upd_after): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables after repeat");
    tx.commit().await.expect("commits");
    assert_eq!(
        (ins_after - ins_before, upd_after - upd_before),
        (0, 0),
        "repeat non-terminal write on an existing check must not refresh persisted coverage"
    );
    let stored_json: serde_json::Value =
        sqlx::query_scalar("SELECT coverage FROM queue.remediation_coverage WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads raw coverage json");
    assert_eq!(
        stored_json, sentinel,
        "repeat non-terminal write must leave persisted coverage row untouched"
    );

    // Concluding the existing `other_probe` check with `FoundEvents` refreshes persisted coverage
    // (replacing the sentinel) and updates `other_probe`'s filter state to `remediated`.
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks root");
    let (ins_before, upd_before): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables before conclude");
    ace_core::writes::apply(
        &mut locked,
        stores,
        &task,
        &[ace_core::writes::Checked::RemediationCheck {
            probe: "other_probe",
            context: None,
            outcome: Some(ProbeOutcome::FoundEvents {
                events: vec![RemediationEvent {
                    source: "VendorB".to_owned(),
                    event_type: "removed".to_owned(),
                    timestamp: Utc::now(),
                    description: "quarantined".to_owned(),
                    event_time: None,
                    actor: None,
                    target: Some("erin@example.com".to_owned()),
                    folder: None,
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: Some("confirmed".to_owned()),
            }),
        }],
    )
    .await
    .expect("applies concluding write");
    let (ins_after, upd_after): (i64, i64) = sqlx::query_as(
        "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
         WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
    )
    .fetch_one(locked.tx().conn())
    .await
    .expect("reads pg_stat_xact_user_tables after conclude");
    tx.commit().await.expect("commits");
    assert_eq!(read_coverage(db, root).await.filter_value(), "remediated");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediated".to_owned()),
            ("fake_probe".to_owned(), "remediated".to_owned()),
            ("other_probe".to_owned(), "remediated".to_owned()),
        ]
    );
    assert_eq!(
        (ins_after - ins_before, upd_after - upd_before),
        (0, 1),
        "concluding write must update persisted coverage once"
    );
}

#[tokio::test]
async fn try_hit_defers_locked_email_delivery_and_land_kept_persists_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let delivery = "<msg-try-hit@example.com>|frank@example.com";
    let fqdn = "cached-mail.example";

    let component = ace_sdk::Component {
        cache_ttl: Some(Duration::from_secs(600)),
        ..ace_sdk::Component::of(ace_sdk::Manifest::lookup::<crate::common::stubs::Cached>())
    };
    let modes = ace_core::modes::Modes::ace3().with_mode(ace_core::modes::AnalysisMode {
        name: "cached_email".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["test_cached".to_owned()],
        disabled_modules: Vec::new(),
    });
    let orchestrator = ace_core::orchestrator::Orchestrator::new(
        ace_core::eligibility::Catalog::of(vec![component.clone()]),
        modes,
    );

    // Seed the analysis cache with a kept result that emits `delivery`.
    let mut kept_env =
        ace_results::ResultEnvelope::new(ace_results::types::sandbox::QrCodeAnalysis::default());
    kept_env
        .observables
        .push(NewObservable::new(ObservableKind::EmailDelivery, delivery));
    let kept_raw = kept_env.to_raw().expect("encodes kept result");
    {
        let mut tx = db.begin().await.expect("begins cache seed");
        let extended = ace_core::cache::extended(&mut tx, &component, fqdn, None)
            .await
            .expect("reads extended")
            .expect("extended available");
        let key = ace_core::cache::key(&component, "fqdn", fqdn, &extended).expect("cache key");
        ace_core::cache::keep(
            &mut tx,
            &ace_core::cache::Keep {
                key,
                module: &component.key,
                observable_type: "fqdn",
                observable_value: fqdn,
                result: &kept_raw,
                file_paths: Vec::new(),
                ttl: Duration::from_secs(600),
            },
        )
        .await
        .expect("keeps result");
        tx.commit().await.expect("commits cache seed");
    }

    // Create an alerted root whose only observable is `fqdn`.
    let root = NewRoot::new("cached_email");
    {
        let mut tx = db.begin().await.expect("begins root");
        tree::create_root(&mut tx, &root)
            .await
            .expect("creates root");
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(root.id)
            .execute(tx.conn())
            .await
            .expect("alerts root");
        tree::upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, fqdn),
        )
        .await
        .expect("upserts fqdn");
        tx.commit().await.expect("commits root");
    }

    // Hold the level-1 exclusive delivery lock via a real uncommitted remediation transaction.
    let mut tx_rem = db.begin().await.expect("begins tx_rem");
    let requester = json!({"kind": "internal", "id": "test"});
    queue_remediation(
        &mut tx_rem,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: delivery,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &requester,
            user: None,
        },
    )
    .await
    .expect("queues remediation under exclusive delivery lock");

    // Start the root while `tx_rem` holds the exclusive delivery lock: `try_hit` must log INFO
    // and fall back to queueing the task instead of blocking or landing stale coverage.
    let logs = ace_testkit::LogCapture::this_thread();
    let start_db = db.clone();
    let start_orch = orchestrator.clone();
    let start_root = root.id;
    let start_handle = tokio::spawn(async move {
        let mut tx = start_db.begin().await.expect("begins start");
        start_orch.start(&mut tx, start_root).await.expect("starts");
        tx.commit().await.expect("commits start");
    });
    // hang guard: try_hit uses non-blocking try_lock and commits immediately
    tokio::time::timeout(Duration::from_secs(10), start_handle)
        .await
        .expect("try_hit did not block on exclusive delivery lock")
        .expect("join start");

    let task_states: Vec<(String, String)> = sqlx::query_as(
        "SELECT module, state::text FROM queue.tasks WHERE root_id = $1 ORDER BY id",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads tasks");
    assert_eq!(
        task_states,
        vec![("test_cached".to_owned(), "queued".to_owned())],
        "try_hit must fall back to queueing the task when email_delivery is locked"
    );
    let delivery_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM analysis.observables
         WHERE root_id = $1 AND type = 'email_delivery'",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("counts email_delivery observables");
    assert_eq!(
        delivery_count, 0,
        "deferred cache hit must not land email_delivery before lease recovery"
    );
    let captured = logs.text();
    drop(logs);
    assert!(
        captured.contains("INFO")
            && captured.contains("email_delivery is locked by a remediation write"),
        "try_hit must log INFO when deferring a locked email_delivery cache hit:\n{captured}"
    );

    // Lease the queued task and run `land_kept` while `tx_rem` still holds the exclusive delivery
    // lock: `land_kept` must wait on level-1 `lock_delivery_values_shared_in` until `tx_rem`
    // commits, then persist `remediating` coverage.
    let worker = crate::common::worker(
        &test_db,
        "kept-worker",
        &["test_cached"],
        Duration::from_secs(60),
    )
    .await;
    let task = crate::common::recording::claim_on(db, &worker, root.id, fqdn).await;
    let kept = {
        let mut tx = db.begin().await.expect("begins kept lookup");
        let kept = orchestrator
            .kept_for(&mut tx, &component, ObservableKind::Fqdn, fqdn)
            .await
            .expect("looks up kept")
            .expect("kept exists");
        tx.commit().await.expect("commits kept lookup");
        kept
    };
    let envelope = ace_core::cache::for_path(&component, &kept, None).expect("envelope");

    let observables_added_before: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root.id)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added before land_kept");

    let land_db = db.clone();
    let land_orch = orchestrator.clone();
    let land_handle = tokio::spawn(async move {
        let mut tx = land_db.begin().await.expect("begins land_kept");
        land_orch
            .land_kept(&mut tx, &worker, &task, &envelope, &kept)
            .await
            .expect("lands kept result")
            .expect("files are present");
        tx.commit().await.expect("commits land_kept");
    });

    let started = std::time::Instant::now();
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT l.pid) FROM pg_locks l
             JOIN pg_stat_activity a ON a.pid = l.pid
             WHERE NOT l.granted AND a.datname = current_database()",
        )
        .fetch_one(db.pool())
        .await
        .expect("reads pg_locks");
        if waiting >= 1 {
            break;
        }
        assert!(
            !land_handle.is_finished(),
            "land_kept finished without waiting for tx_rem's exclusive delivery lock"
        );
        // hang guard: land_kept reaches lock_delivery_values_shared_in within milliseconds
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "land_kept never waited on tx_rem's exclusive delivery lock"
        );
        // polls pg_locks for the wait, the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tx_rem.commit().await.expect("commits tx_rem");
    // hang guard: land_kept finishes immediately once tx_rem releases the delivery lock
    tokio::time::timeout(Duration::from_secs(30), land_handle)
        .await
        .expect("land_kept finishes after tx_rem commits")
        .expect("join land_kept");

    assert_eq!(
        read_coverage(db, root.id).await.filter_value(),
        "remediating"
    );
    let observables_added_after: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root.id)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added after land_kept");
    assert_eq!(
        observables_added_after,
        observables_added_before + 1,
        "land_kept must increment analysis.roots.observables_added for the added email_delivery"
    );
    assert_eq!(
        stored_states(db, root.id).await,
        vec![
            ("Any".to_owned(), "remediating".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
        ]
    );
}

#[tokio::test]
async fn delivery_locks_enforce_transaction_and_value_membership_on_locked_upserts_and_submit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let cat = catalog();
    let actor = json!({"kind": "user", "id": "u1", "name": "analyst"});

    let v1 = "<guard-1@example.com>|alice@example.com";
    let v2 = "<guard-1@example.com>|bob@example.com";

    // Pre-remediate v1 so inserting v1 under a locked root produces remediating coverage.
    let mut tx = db.begin().await.expect("begins");
    queue_remediation(
        &mut tx,
        &cat,
        &NewRemediation {
            handler: "email_remediator",
            observable_type: "email_delivery",
            observable_value: v1,
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("queues v1");
    tx.commit().await.expect("commits");

    let root = make_alert_with_deliveries(db, &[]).await;

    // 1. Unlocked email_delivery value (empty DeliveryLocks or a different value) is refused.
    {
        let mut tx = db.begin().await.expect("begins");
        let empty_locks =
            ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx, &[])
                .await
                .expect("acquires empty locks");
        let err = tree::upsert_observable_locked(
            &mut tx,
            &empty_locks,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v1),
            0,
        )
        .await
        .expect_err("empty DeliveryLocks must reject email_delivery insert");
        assert!(matches!(err, ace_core::DbError::Decode(_)), "{err:?}");

        let wrong_locks =
            ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx, &[v2])
                .await
                .expect("acquires v2 lock");
        let err = tree::upsert_observable_locked(
            &mut tx,
            &wrong_locks,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v1),
            0,
        )
        .await
        .expect_err("DeliveryLocks for v2 must reject v1 insert");
        assert!(matches!(err, ace_core::DbError::Decode(_)), "{err:?}");
        tx.rollback().await.expect("rolls back");
    }

    // 2. DeliveryLocks from a different transaction is refused for both email_delivery and fqdn.
    {
        let mut tx_other = db.begin().await.expect("begins tx_other");
        let other_locks =
            ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx_other, &[v1])
                .await
                .expect("acquires v1 in tx_other");
        let mut tx = db.begin().await.expect("begins tx");
        let err = tree::upsert_observable_locked(
            &mut tx,
            &other_locks,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v1),
            0,
        )
        .await
        .expect_err("DeliveryLocks from tx_other must be rejected for email_delivery");
        assert!(matches!(err, ace_core::DbError::Decode(_)), "{err:?}");

        let err = tree::upsert_observable_locked(
            &mut tx,
            &other_locks,
            root,
            &NewObservable::new(ObservableKind::Fqdn, "wrong-tx.example"),
            0,
        )
        .await
        .expect_err("DeliveryLocks from tx_other must be rejected for non-email_delivery");
        assert!(matches!(err, ace_core::DbError::Decode(_)), "{err:?}");
        tx.rollback().await.expect("rolls back tx");
        tx_other.rollback().await.expect("rolls back tx_other");
    }

    // 3. Correct DeliveryLocks under a held analysis.roots lock inserts, increments
    // observables_added once (and not on merge), and refreshes persisted remediation coverage.
    {
        let mut tx = db.begin().await.expect("begins");
        let locks = ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx, &[v1])
            .await
            .expect("locks v1");
        sqlx::query("SELECT id FROM analysis.roots WHERE id = $1 FOR UPDATE")
            .bind(root)
            .execute(tx.conn())
            .await
            .expect("locks root");
        let inserted = tree::upsert_observable_locked(
            &mut tx,
            &locks,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v1),
            0,
        )
        .await
        .expect("inserts v1");
        assert!(inserted.inserted);
        let merged = tree::upsert_observable_locked(
            &mut tx,
            &locks,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v1),
            0,
        )
        .await
        .expect("merges v1");
        assert!(!merged.inserted);
        assert_eq!(merged.id, inserted.id);
        let fqdn = tree::upsert_observable_locked(
            &mut tx,
            &locks,
            root,
            &NewObservable::new(ObservableKind::Fqdn, "allowed.example"),
            0,
        )
        .await
        .expect("inserts fqdn");
        assert!(fqdn.inserted);
        tx.commit().await.expect("commits");
    }
    let observables_added: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added");
    assert_eq!(observables_added, 2);
    assert_eq!(read_coverage(db, root).await.filter_value(), "remediating");
    assert_eq!(
        stored_states(db, root).await,
        vec![
            ("Any".to_owned(), "remediating".to_owned()),
            ("email_remediator".to_owned(), "remediating".to_owned()),
        ]
    );

    // 4. try_lock_delivery_values_shared_in returns None while an exclusive lock is held, and
    // Some(DeliveryLocks) once released (and for an empty slice).
    {
        let mut tx_excl = db.begin().await.expect("begins tx_excl");
        ace_core::remediation_coverage::lock_delivery_values_exclusive_in(&mut tx_excl, &[v2])
            .await
            .expect("locks v2 exclusively");
        let mut tx_try = db.begin().await.expect("begins tx_try");
        assert!(
            ace_core::remediation_coverage::try_lock_delivery_values_shared_in(&mut tx_try, &[v2])
                .await
                .expect("try_lock returns cleanly")
                .is_none(),
            "try_lock must return None while exclusive lock is held"
        );
        assert!(
            ace_core::remediation_coverage::try_lock_delivery_values_shared_in(&mut tx_try, &[])
                .await
                .expect("empty try_lock succeeds")
                .is_some()
        );
        tx_excl.commit().await.expect("releases v2");
        let acquired =
            ace_core::remediation_coverage::try_lock_delivery_values_shared_in(&mut tx_try, &[v2])
                .await
                .expect("try_lock succeeds after release")
                .expect("returns DeliveryLocks");
        let upserted = tree::upsert_observable_locked(
            &mut tx_try,
            &acquired,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, v2),
            0,
        )
        .await
        .expect("inserts v2 with try_lock guard");
        assert!(upserted.inserted);
        tx_try.commit().await.expect("commits tx_try");
    }

    // 5. submit::create_with_delivery_locks enforces value membership and updates coverage + count.
    let cache = tempfile::tempdir().expect("cache dir");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("bucket config"),
        ace_store::NodeCache::new(cache.path(), 1 << 20).expect("cache"),
    )
    .await;
    let bucket = ace_core::bucket::Bucket::new(
        db.clone(),
        store,
        ace_core::bucket::BucketSettings::default(),
    );
    let orchestrator = ace_core::orchestrator::Orchestrator::new(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
    );
    let submission: ace_core::submit::Submission = serde_json::from_value(json!({
        "analysis_mode": "correlation",
        "description": "guarded submit test",
        "observables": [{"type": "email_delivery", "value": v1}],
    }))
    .expect("valid submission");
    let mut origin = ace_core::submit::Origin::default();
    origin
        .observables
        .push(NewObservable::new(ObservableKind::EmailDelivery, v2));
    let sub_root =
        ace_core::submit::prepare(&orchestrator, &submission, &origin, &[]).expect("prepares");

    // Missing v2 from DeliveryLocks fails without creating the root.
    {
        let mut tx = db.begin().await.expect("begins");
        let partial =
            ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx, &[v1])
                .await
                .expect("locks only v1");
        let err = ace_core::submit::create_with_delivery_locks(
            &mut tx,
            &partial,
            &bucket,
            &orchestrator,
            &sub_root,
            &submission,
            &origin,
            &[],
            tree::DirectivesFrom::submission("test"),
        )
        .await
        .expect_err("missing v2 must fail create_with_delivery_locks");
        assert!(
            matches!(
                err,
                ace_core::submit::SubmitError::Orchestrator(
                    ace_core::orchestrator::OrchestratorError::Db(ace_core::DbError::Decode(_))
                )
            ),
            "{err:?}"
        );
        tx.rollback().await.expect("rolls back");
    }

    // Locking both v1 and v2 succeeds, increments observables_added by 2, and refreshes coverage once.
    {
        let mut tx = db.begin().await.expect("begins");
        let (ins_before, upd_before): (i64, i64) = sqlx::query_as(
            "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
             WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
        )
        .fetch_one(tx.conn())
        .await
        .expect("reads coverage stats before");
        let vals = ace_core::submit::delivery_values(&submission, &origin);
        let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
        let locks = ace_core::remediation_coverage::lock_delivery_values_shared_in(&mut tx, &refs)
            .await
            .expect("locks both");
        ace_core::submit::create_with_delivery_locks(
            &mut tx,
            &locks,
            &bucket,
            &orchestrator,
            &sub_root,
            &submission,
            &origin,
            &[],
            tree::DirectivesFrom::submission("test"),
        )
        .await
        .expect("creates root with delivery locks");
        let (ins_after, upd_after): (i64, i64) = sqlx::query_as(
            "SELECT n_tup_ins, n_tup_upd FROM pg_stat_xact_user_tables
             WHERE schemaname = 'queue' AND relname = 'remediation_coverage'",
        )
        .fetch_one(tx.conn())
        .await
        .expect("reads coverage stats after");
        assert_eq!((ins_after - ins_before, upd_after - upd_before), (1, 0));
        tx.commit().await.expect("commits");
    }
    let sub_added: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(sub_root.id)
            .fetch_one(db.pool())
            .await
            .expect("reads sub observables_added");
    assert_eq!(sub_added, 2);
    assert_eq!(
        read_coverage(db, sub_root.id).await.filter_value(),
        "remediating"
    );
}

#[tokio::test]
async fn land_ending_rejects_unlocked_email_delivery_and_cross_tx_prepared_landing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let catalog_mods = ace_core::eligibility::Catalog::new([ace_mod_rdap::MANIFEST]);
    let modes = ace_core::modes::Modes::ace3().with_module_in_mode("correlation", "rdap_analyzer");
    let orchestrator = ace_core::orchestrator::Orchestrator::new(catalog_mods, modes);
    let (root, _) = crate::common::root_with(
        db,
        "correlation",
        &[(ObservableKind::Fqdn, "check-prepared.example")],
    )
    .await;
    crate::common::start(db, &orchestrator, root).await;

    let pool_worker =
        crate::common::worker(&test_db, "w1", &["rdap_analyzer"], Duration::from_secs(60)).await;
    let task = pool_worker.claim().await.expect("claims").expect("task");

    let empty_result = crate::common::result(
        serde_json::to_value(ace_results::ResultEnvelope::new(
            ace_results::types::rdap::RdapAnalysis::default(),
        ))
        .expect("serializes"),
    );
    let mut delivery_result = empty_result.clone();
    delivery_result.observables.push(NewObservable::new(
        ObservableKind::EmailDelivery,
        "<unprepared@example.com>|alice@example.com",
    ));

    // 1. Preparing with no email_delivery and landing a result with an email_delivery fails.
    {
        let mut tx = db.begin().await.expect("begins");
        let prepared = orchestrator
            .prepare_landing(
                &mut tx,
                &task,
                &empty_result,
                &std::collections::BTreeMap::new(),
                false,
                ace_core::orchestrator::Ending::DoneNotKept,
            )
            .await
            .expect("prepares empty result");
        let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
            .await
            .expect("locks task end");
        let err = orchestrator
            .land_ending(&mut locked, &pool_worker, &task, &delivery_result, prepared)
            .await
            .expect_err("land_ending must reject unlocked email_delivery");
        assert!(
            matches!(
                err,
                ace_core::orchestrator::OrchestratorError::Db(ace_core::DbError::Decode(_))
            ),
            "{err:?}"
        );
        tx.rollback().await.expect("rolls back");
    }

    // 2. Preparing in tx_other and landing in tx fails with a cross-transaction error.
    {
        let mut tx_other = db.begin().await.expect("begins tx_other");
        let prepared = orchestrator
            .prepare_landing(
                &mut tx_other,
                &task,
                &delivery_result,
                &std::collections::BTreeMap::new(),
                false,
                ace_core::orchestrator::Ending::DoneNotKept,
            )
            .await
            .expect("prepares in tx_other");
        let mut tx = db.begin().await.expect("begins tx");
        let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
            .await
            .expect("locks task end");
        let err = orchestrator
            .land_ending(&mut locked, &pool_worker, &task, &delivery_result, prepared)
            .await
            .expect_err("land_ending must reject cross-tx PreparedLanding");
        assert!(
            matches!(
                err,
                ace_core::orchestrator::OrchestratorError::Db(ace_core::DbError::Decode(_))
            ),
            "{err:?}"
        );
        tx.rollback().await.expect("rolls back tx");
        tx_other.rollback().await.expect("rolls back tx_other");
    }
}
