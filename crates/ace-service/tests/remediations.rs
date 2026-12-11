use crate::common::*;

fn action_state_json(action: &str, status: &str, result: Option<&str>, value: &str) -> Value {
    json!({
        "kind": "remediation", "handler": "test", "observable_type": "test",
        "observable_value": value, "action": action, "status": status, "result": result,
    })
}

pub(crate) async fn queue_remediations_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let queued = service
        .queue_remediations(
            &actor,
            RemediationAction::Remove,
            &[test_target("SUCCESS"), test_target("FAILED")],
        )
        .await
        .expect("queues");
    assert_eq!(queued.len(), 2);
    assert_eq!(
        (queued[0].status.as_str(), queued[0].action.as_deref()),
        ("NEW", Some("remove"))
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "queue_remediations".to_owned(),
            target: (
                "actions".to_owned(),
                format!("{},{}", queued[0].id, queued[1].id)
            ),
            before: None,
            after: Some(json!({"action": "remove", "remediations": [
                {"id": queued[0].id, "remediator": "test", "observable_type": "test", "observable_value": "SUCCESS"},
                {"id": queued[1].id, "remediator": "test", "observable_type": "test", "observable_value": "FAILED"},
            ]})),
            details: json!({}),
        }
    );
    // attributed to the person who asked
    let attributed: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM queue.actions WHERE id = $1")
            .bind(queued[0].id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(attributed, Some(Uuid::from_u128(0xAD)));

    // a refusal, a remediator this server hasn't, a type it doesn't remediate or a key with no owner has
    // no row and queues nothing
    let rows = audit_rows(db).await.len();
    let reader = UserId(Uuid::from_u128(0x7E));
    grant(
        db,
        &Holder::User(reader),
        "remediation",
        "read",
        Effect::Allow,
    )
    .await;
    let rows = rows + 1;
    let before = action_rows(db).await;
    assert!(matches!(
        service
            .queue_remediations(&user(reader), RemediationAction::Remove, &[test_target("SUCCESS")])
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "remediation:write"
    ));
    let nobody = TargetKey {
        remediator: "office365_email".to_owned(),
        ..test_target("x")
    };
    assert!(matches!(
        service
            .queue_remediations(
                &actor,
                RemediationAction::Remove,
                &[test_target("SUCCESS"), nobody]
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let wrong_type = TargetKey {
        observable_type: "fqdn".to_owned(),
        ..test_target("x")
    };
    assert!(matches!(
        service
            .queue_remediations(&actor, RemediationAction::Remove, &[wrong_type])
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let made = service
        .create_api_key(&actor, "service", None, &[])
        .await
        .expect("makes a key");
    grant(
        db,
        &Holder::ApiKey(made.id),
        "remediation",
        "write",
        Effect::Allow,
    )
    .await;
    let rows = rows + 2;
    let ownerless = Actor::ApiKey {
        id: made.id,
        name: "service".to_owned(),
        owner: None,
    };
    assert!(matches!(
        service
            .queue_remediations(
                &ownerless,
                RemediationAction::Remove,
                &[test_target("SUCCESS")]
            )
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    assert_eq!(action_rows(db).await, before);
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn cancel_remediation_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let queued = service
        .queue_remediations(&actor, RemediationAction::Remove, &[test_target("DELAYED")])
        .await
        .expect("queues");
    let id = queued[0].id;
    let cancelled = service
        .cancel_remediation(&actor, id)
        .await
        .expect("cancels");
    assert_eq!(
        (cancelled.status.as_str(), cancelled.result.as_deref()),
        ("COMPLETED", Some("CANCELLED"))
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "cancel_remediation".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(action_state_json("remove", "NEW", None, "DELAYED")),
            after: Some(action_state_json(
                "remove",
                "COMPLETED",
                Some("CANCELLED"),
                "DELAYED"
            )),
            details: json!({}),
        }
    );
    let history = service
        .remediation_history(&actor, id, 10)
        .await
        .expect("reads");
    assert_eq!(history[0].message, "cancelled by alice");
    // a completed one is a conflict, and a missing one isn't found
    assert!(matches!(
        service.cancel_remediation(&actor, id).await,
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        service.cancel_remediation(&actor, i64::MAX).await,
        Err(ServiceError::NotFound(_))
    ));
    row.action
}

pub(crate) async fn retry_remediation_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let queued = service
        .queue_remediations(&actor, RemediationAction::Remove, &[test_target("ERROR")])
        .await
        .expect("queues");
    let id = queued[0].id;
    assert!(matches!(
        service.retry_remediation(&actor, id).await,
        Err(ServiceError::Conflict(_))
    ));
    complete(db, id, "ERROR").await;
    let retried = service
        .retry_remediation(&actor, id)
        .await
        .expect("retries");
    assert_eq!((retried.status.as_str(), retried.result), ("NEW", None));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "retry_remediation".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(action_state_json(
                "remove",
                "COMPLETED",
                Some("ERROR"),
                "ERROR"
            )),
            after: Some(action_state_json("remove", "NEW", None, "ERROR")),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn restore_remediation_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let queued = service
        .queue_remediations(&actor, RemediationAction::Remove, &[test_target("SUCCESS")])
        .await
        .expect("queues");
    let id = queued[0].id;
    assert!(matches!(
        service.restore_remediation(&actor, id).await,
        Err(ServiceError::Conflict(_))
    ));
    complete(db, id, "SUCCESS").await;
    let restore = service
        .restore_remediation(&actor, id)
        .await
        .expect("restores");
    assert_eq!(restore.action.as_deref(), Some("restore"));
    let key: Option<String> =
        sqlx::query_scalar("SELECT restore_key FROM queue.actions WHERE id = $1")
            .bind(restore.id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(key, Some(format!("key-{id}")), "the removal's restore key");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "restore_remediation".to_owned(),
            target: ("action".to_owned(), restore.id.to_string()),
            before: None,
            after: Some(json!({"action": "restore", "remediations": [
                {"id": restore.id, "remediator": "test", "observable_type": "test", "observable_value": "SUCCESS"},
            ]})),
            details: json!({"removal": id}),
        }
    );
    // queueing a restore of the target takes the same key
    let again = service
        .queue_remediations(
            &actor,
            RemediationAction::Restore,
            &[test_target("SUCCESS")],
        )
        .await
        .expect("queues");
    let key: Option<String> =
        sqlx::query_scalar("SELECT restore_key FROM queue.actions WHERE id = $1")
            .bind(again[0].id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(key, Some(format!("key-{id}")));
    row.action
}

pub(crate) async fn delete_remediation_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let queued = service
        .queue_remediations(&actor, RemediationAction::Remove, &[test_target("IGNORE")])
        .await
        .expect("queues");
    let id = queued[0].id;
    service
        .delete_remediation(&actor, id)
        .await
        .expect("deletes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_remediation".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(action_state_json("remove", "NEW", None, "IGNORE")),
            after: None,
            details: json!({}),
        }
    );
    assert!(matches!(
        service.delete_remediation(&actor, id).await,
        Err(ServiceError::NotFound(_))
    ));
    row.action
}

fn collection_state_json(status: &str, result: Option<&str>, value: &str) -> Value {
    json!({
        "kind": "file_collection", "handler": "edr", "observable_type": "file_location",
        "observable_value": value, "action": null, "status": status, "result": result,
    })
}

/// The owner's decision of 2026-11-13: someone asks a collector for a file. A request for a file a
/// pending collection is fetching joins it, the alerts it names belonging to it as well (#1101), and each
/// is audited; one after that collection completed queues another; what isn't a request is refused with no
/// row.
pub(crate) async fn request_file_collection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (first, second) = (an_alert(db).await, an_alert(db).await);
    let value = "h8@C:\\r.exe";
    let queued = service
        .request_file_collection(&actor, &collection_ask(value, &[]))
        .await
        .expect("queues");
    assert!(queued.queued);
    assert_eq!(
        (
            queued.status.as_str(),
            queued.result.as_deref(),
            queued.alerts.len()
        ),
        ("NEW", None, 0)
    );
    let id = queued.id;
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "request_file_collection".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: None,
            after: Some(json!({
                "collector": "edr", "observable_type": "file_location", "observable_value": value,
                "alerts": [],
            })),
            details: json!({}),
        }
    );
    let (by, user): (Value, Option<Uuid>) =
        sqlx::query_as("SELECT requested_by, user_id FROM queue.actions WHERE id = $1")
            .bind(id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!((by, user), (boss_json(), Some(Uuid::from_u128(0xAD))));

    // the same file again joins it, for the alerts named, a repeated one once
    let joined = service
        .request_file_collection(&actor, &collection_ask(value, &[first, first]))
        .await
        .expect("joins");
    assert_eq!((joined.id, joined.queued), (id, false));
    assert_eq!(joined.alerts, [first]);
    let joined = service
        .request_file_collection(&actor, &collection_ask(value, &[second, first]))
        .await
        .expect("joins");
    assert_eq!((joined.id, joined.queued), (id, false));
    assert_eq!(joined.alerts, [first, second], "in the order they asked");
    let joined_row = last_audit(db).await;
    let state = |alerts: Value| {
        json!({
            "collector": "edr", "observable_type": "file_location", "observable_value": value,
            "alerts": alerts,
        })
    };
    assert_eq!(
        (
            joined_row.action.as_str(),
            joined_row.before,
            joined_row.after
        ),
        (
            "request_file_collection",
            Some(state(json!([first]))),
            Some(state(json!([first, second]))),
        )
    );
    // a module's request for one of those alerts joins it too
    let by_module = collection(db, Some(first), value).await;
    assert_eq!(by_module, id);

    // once it completed, a request queues another, where a module would get its own back
    complete(db, id, "SUCCESS").await;
    let again = service
        .request_file_collection(&actor, &collection_ask(value, &[first]))
        .await
        .expect("queues");
    assert!(again.queued);
    assert_ne!(again.id, id);

    // refusals, with no row
    let rows = audit_rows(db).await.len();
    let not_an_alert = alert(db).await;
    let refusals: Vec<(ace_service::CollectionAsk, &str)> = vec![
        (
            ace_service::CollectionAsk {
                collector: "unknown".to_owned(),
                ..collection_ask(value, &[])
            },
            "invalid",
        ),
        (
            ace_service::CollectionAsk {
                observable_type: "hostname".to_owned(),
                ..collection_ask("h8", &[])
            },
            "invalid",
        ),
        (collection_ask("no-at-sign", &[]), "invalid"),
        (collection_ask("@C:\\x", &[]), "invalid"),
        (collection_ask("h8@  ", &[]), "invalid"),
        (collection_ask("", &[]), "invalid"),
        (collection_ask("h8@C:\\nul\0", &[]), "invalid"),
        (
            collection_ask(
                value,
                &(0..=ace_service::MAX_COLLECTION_ALERTS as u128)
                    .map(Uuid::from_u128)
                    .collect::<Vec<_>>(),
            ),
            "invalid",
        ),
        (collection_ask(value, &[Uuid::from_u128(0xDEAD)]), "missing"),
        (collection_ask(value, &[first, not_an_alert]), "missing"),
    ];
    for (ask, why) in refusals {
        let refused = service.request_file_collection(&actor, &ask).await;
        match why {
            "invalid" => assert!(
                matches!(refused, Err(ServiceError::InvalidRequest(_))),
                "{ask:?}: {refused:?}"
            ),
            _ => assert!(
                matches!(refused, Err(ServiceError::NotFound(_))),
                "{ask:?}: {refused:?}"
            ),
        }
    }
    assert_eq!(
        audit_rows(db).await.len(),
        rows,
        "nothing refused has a row"
    );
    let attached: i64 =
        sqlx::query_scalar("SELECT count(*) FROM queue.action_roots WHERE action_id = $1")
            .bind(again.id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(attached, 1, "a refused request attached nothing");
    row.action
}

/// PLAN.md decision 49: a collection's file is downloaded once it succeeded and while something
/// holds it, audited as a read of it; one still trying is a conflict, one whose file was let go of is
/// gone, and a refusal has no row.
pub(crate) async fn download_file_collection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let sha256 = "d".repeat(64);
    let id = collection_with_file(db, "h6@C:\\d.exe", &sha256, 0).await;
    let download = service
        .download_file_collection(&actor, id)
        .await
        .expect("may download");
    assert_eq!(
        download,
        ace_service::CollectedDownload {
            id,
            sha256: sha256.clone(),
            name: "b.exe".to_owned(),
        }
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "download_file_collection".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: None,
            after: None,
            details: json!({"collector": "edr", "sha256": sha256, "name": "b.exe"}),
        }
    );

    let rows = audit_rows(db).await.len();
    let pending = collection(db, None, "h6@C:\\e.exe").await;
    assert!(
        matches!(
            service.download_file_collection(&actor, pending).await,
            Err(ServiceError::Conflict(why)) if why.contains("hasn't collected a file: it is NEW")
        ),
        "a collection still trying"
    );
    assert!(matches!(
        service.download_file_collection(&actor, id + 1000).await,
        Err(ServiceError::NotFound(_))
    ));
    let reader = UserId(Uuid::from_u128(0x5E));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    assert!(matches!(
        service.download_file_collection(&user(reader), id).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "file_collection:read"
    ));
    sqlx::query("DELETE FROM store.holds WHERE sha256 = $1")
        .bind(&sha256)
        .execute(db.pool())
        .await
        .expect("lets go of the file");
    assert!(matches!(
        service.download_file_collection(&actor, id).await,
        Err(ServiceError::Gone(_))
    ));
    assert_eq!(
        audit_rows(db).await.len(),
        rows,
        "nothing refused has a row"
    );
    row.action
}

/// A collector with a limit on unfinished requests per requester, as a site's
/// `max_pending_per_user`.
static CAPPED_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::FileCollection,
    "capped_edr",
    "Capped EDR",
    "Collects files in tests, two pending per requester.",
    "file_location",
)
.max_pending_per_requester(2);

/// PLAN.md decision 49: a collector's `max_pending_per_requester` refuses a request that would queue
/// a third unfinished collection for one person (429, nothing written), lets a request that joins a
/// pending one through, counts a key with no owner on its own, and doesn't count a module's or a
/// finished collection.
#[tokio::test]
async fn a_collector_s_limit_refuses_a_requester_past_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = Service::new(db.clone(), orchestrator()).with_actions(
        ace_core::actions::ActionCatalog::new(&[&CAPPED_COLLECTOR]).expect("a catalog"),
    );
    let actor = admin(db).await;
    let ask = |value: &str| ace_service::CollectionAsk {
        collector: "capped_edr".to_owned(),
        ..collection_ask(value, &[])
    };
    for value in ["c1@C:\\a", "c2@C:\\a"] {
        assert!(
            service
                .request_file_collection(&actor, &ask(value))
                .await
                .expect("queues")
                .queued
        );
    }
    let rows = audit_rows(db).await.len();
    let refused = service
        .request_file_collection(&actor, &ask("c3@C:\\a"))
        .await;
    assert!(
        matches!(&refused, Err(ServiceError::RateLimited { detail, retry_after_seconds })
            if detail.contains("you already have 2 unfinished capped_edr collections (the limit is 2)")
               && *retry_after_seconds == ace_service::PAST_LIMIT_RETRY_SECONDS),
        "{refused:?}"
    );
    assert_eq!(audit_rows(db).await.len(), rows, "refused, with no row");
    // a module's pending collection isn't counted, and joining it is let through
    let module_root = an_alert(db).await;
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, module_root)
        .await
        .expect("locks");
    ace_core::actions::request_collection(
        &mut locked,
        service.actions(),
        &ace_core::actions::NewCollection {
            handler: "capped_edr",
            observable_type: "file_location",
            observable_value: "m1@C:\\a",
            requested_by: None,
            user: None,
        },
    )
    .await
    .expect("a module's request");
    tx.commit().await.expect("commits");
    let joined = service
        .request_file_collection(&actor, &ask("m1@C:\\a"))
        .await
        .expect("joins");
    assert!(!joined.queued);
    // a key with no owner counts on its own
    let key = service
        .create_api_key(&actor, "collector client", None, &[])
        .await
        .expect("makes a key");
    grant(
        db,
        &Holder::ApiKey(key.id),
        "file_collection",
        "create",
        Effect::Allow,
    )
    .await;
    let keyed = Actor::ApiKey {
        id: key.id,
        name: "collector client".to_owned(),
        owner: None,
    };
    for value in ["k1@C:\\a", "k2@C:\\a"] {
        service
            .request_file_collection(&keyed, &ask(value))
            .await
            .expect("queues");
    }
    assert!(matches!(
        service
            .request_file_collection(&keyed, &ask("k3@C:\\a"))
            .await,
        Err(ServiceError::RateLimited { .. })
    ));
    // once one of the person's finishes, they may ask again
    let first: i64 =
        sqlx::query_scalar("SELECT id FROM queue.actions WHERE observable_value = 'c1@C:\\a'")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    complete(db, first, "SUCCESS").await;
    assert!(
        service
            .request_file_collection(&actor, &ask("c3@C:\\a"))
            .await
            .expect("queues")
            .queued
    );
}

pub(crate) async fn cancel_file_collection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = collection(db, None, "h3@C:\\c.exe").await;
    service
        .cancel_file_collection(&actor, id)
        .await
        .expect("cancels");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "cancel_file_collection".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(collection_state_json("NEW", None, "h3@C:\\c.exe")),
            after: Some(collection_state_json(
                "COMPLETED",
                Some("CANCELLED"),
                "h3@C:\\c.exe"
            )),
            details: json!({}),
        }
    );
    assert!(matches!(
        service.cancel_file_collection(&actor, id).await,
        Err(ServiceError::Conflict(_))
    ));
    // a remediation isn't a collection
    let remediation = service
        .queue_remediations(&actor, RemediationAction::Remove, &[test_target("SUCCESS")])
        .await
        .expect("queues");
    assert!(matches!(
        service
            .cancel_file_collection(&actor, remediation[0].id)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    row.action
}

pub(crate) async fn retry_file_collection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = collection(db, None, "h4@C:\\d.exe").await;
    complete(db, id, "HOST_OFFLINE").await;
    let retried = service
        .retry_file_collection(&actor, id)
        .await
        .expect("retries");
    assert_eq!((retried.status.as_str(), retried.result), ("NEW", None));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "retry_file_collection".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(collection_state_json(
                "COMPLETED",
                Some("HOST_OFFLINE"),
                "h4@C:\\d.exe"
            )),
            after: Some(collection_state_json("NEW", None, "h4@C:\\d.exe")),
            details: json!({}),
        }
    );
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM queue.actions WHERE id = $1")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(attempts, 0, "a retry starts over");
    row.action
}

pub(crate) async fn delete_file_collection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let sha256 = "d".repeat(64);
    let id = collection_with_file(db, "h5@C:\\e.exe", &sha256, 1).await;
    service
        .delete_file_collection(&actor, id)
        .await
        .expect("deletes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_file_collection".to_owned(),
            target: ("action".to_owned(), id.to_string()),
            before: Some(collection_state_json(
                "COMPLETED",
                Some("SUCCESS"),
                "h5@C:\\e.exe"
            )),
            after: None,
            details: json!({}),
        }
    );
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM store.holds WHERE sha256 = $1")
        .bind(&sha256)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(held, 0, "its own hold went with it");
    row.action
}

pub(crate) async fn prune_file_collections_records_its_row(db: &Db) -> String {
    let service = service(db);
    let pruner = component("scheduler:file_collection_prune");
    let sha256 = "e".repeat(64);
    let old = collection_with_file(db, "h6@C:\\f.exe", &sha256, 8).await;
    let fresh = collection_with_file(db, "h7@C:\\g.exe", &"f".repeat(64), 1).await;
    let pruned = service
        .prune_file_collections(&pruner)
        .await
        .expect("prunes");
    assert!(pruned.released >= 1 && pruned.batches == 1, "{pruned:?}");
    let row = last_audit(db).await;
    assert_eq!(
        (row.actor.clone(), row.action.as_str(), row.target.clone()),
        (
            json!({"kind": "internal", "id": "scheduler:file_collection_prune"}),
            "prune_file_collections",
            ("file_collections".to_owned(), "expired".to_owned())
        )
    );
    let before = row.before.clone().expect("a before");
    assert_eq!(before["retention_days"], 7);
    assert!(
        before["collections"]
            .as_array()
            .expect("a list")
            .iter()
            .any(|c| c["id"] == old && c["sha256"] == sha256.as_str())
    );
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT holder_id FROM store.holds WHERE holder_kind = 'file_collection' ORDER BY holder_id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert!(held.contains(&fresh.to_string()) && !held.contains(&old.to_string()));
    // nothing left to prune is no row; an analyst can't prune
    let rows = audit_rows(db).await.len();
    assert_eq!(
        service
            .prune_file_collections(&pruner)
            .await
            .expect("prunes"),
        ace_service::CollectionsPruned::default()
    );
    assert!(matches!(
        service
            .prune_file_collections(&user(UserId(Uuid::from_u128(0x7D))))
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// PLAN.md 7.9: the remediations and the file collections are listed newest first through their screens'
/// filters, each filter and its inverse, with the filters' total and a keyset; the targets of an alert are
/// its observables of a remediator's type; and coverage sums up ACE's removals and the checks' findings.
#[tokio::test]
async fn remediations_and_collections_list_through_their_screens_filters() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let queued = service
        .queue_remediations(
            &actor,
            RemediationAction::Remove,
            &[
                test_target("SUCCESS"),
                test_target("FAILED"),
                test_target("evil%_\\"),
            ],
        )
        .await
        .expect("queues");
    complete(db, queued[0].id, "SUCCESS").await;
    let query = |filters: Vec<ace_service::FilterEntry>| ActionQuery {
        filters,
        ..ActionQuery::default()
    };
    let ids = |page: ace_service::RemediationPage| {
        page.remediations.iter().map(|r| r.id).collect::<Vec<_>>()
    };
    let all = service
        .remediations(&actor, &query(vec![]), None, None)
        .await
        .expect("lists");
    assert_eq!(all.total, 3);
    assert_eq!(
        ids(all.clone()),
        [queued[2].id, queued[1].id, queued[0].id],
        "newest first"
    );
    assert_eq!(
        all.remediations[0].display_name.as_deref(),
        Some("Test Remediator")
    );
    assert_eq!(
        all.remediations[0].analyst.as_deref(),
        Some(&*format!("u{}", Uuid::from_u128(0xAD).simple()))
    );
    let first = service
        .remediations(&actor, &query(vec![]), Some(2), None)
        .await
        .expect("lists");
    assert_eq!((first.total, first.next), (3, Some(queued[1].id)));
    let second = service
        .remediations(&actor, &query(vec![]), Some(2), first.next)
        .await
        .expect("lists");
    assert_eq!(ids(second), [queued[0].id]);
    for (entry, expected) in [
        (text("Result", false, &["SUCCESS"]), vec![queued[0].id]),
        (
            text("Result", true, &["SUCCESS"]),
            vec![queued[2].id, queued[1].id],
        ),
        (
            text("Status", false, &["new"]),
            vec![queued[2].id, queued[1].id],
        ),
        (text("Value", false, &["%_\\"]), vec![queued[2].id]),
        (
            text("Value", true, &["fail"]),
            vec![queued[2].id, queued[0].id],
        ),
        (
            text("ID", false, &[&queued[1].id.to_string()]),
            vec![queued[1].id],
        ),
        (text("Action", false, &["restore"]), vec![]),
        (
            text("Remediator", false, &["TES"]),
            vec![queued[2].id, queued[1].id, queued[0].id],
        ),
        (text("Analyst", true, &["u"]), vec![]),
        (
            text("Created", false, &["-1d"]),
            vec![queued[2].id, queued[1].id, queued[0].id],
        ),
        (text("Created", true, &["-1d"]), vec![]),
    ] {
        let name = format!("{entry:?}");
        assert_eq!(
            ids(service
                .remediations(&actor, &query(vec![entry]), None, None)
                .await
                .expect("lists")),
            expected,
            "{name}"
        );
    }
    for bad in [
        text("Result", false, &["HOST_OFFLINE"]),
        text("ID", false, &["x"]),
        text("Collector", false, &["x"]),
    ] {
        assert!(matches!(
            service
                .remediations(&actor, &query(vec![bad]), None, None)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert_eq!(
        service
            .remediation(&actor, queued[0].id)
            .await
            .expect("reads")
            .result
            .as_deref(),
        Some("SUCCESS")
    );
    // remediation:read is what reads them
    let outsider = user(UserId(Uuid::from_u128(0x7C)));
    assert!(matches!(
        service
            .remediations(&outsider, &query(vec![]), None, None)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    // an alert's targets are its observables of a remediator's type, each with its latest remediation
    let root = alert(db).await;
    let mut tx = db.begin().await.expect("begins");
    for (kind, value) in [
        (ObservableKind::Test, "SUCCESS"),
        (ObservableKind::Test, "NEW_ONE"),
        (ObservableKind::EmailDelivery, "<a@b>|x@example.com"),
        (ObservableKind::EmailDelivery, "<c@d>|y@example.com"),
    ] {
        tree::upsert_observable(&mut tx, root, &NewObservable::new(kind, value))
            .await
            .expect("adds");
    }
    tx.commit().await.expect("commits");
    assert!(matches!(
        service.remediation_targets_of_alerts(&actor, &[root]).await,
        Err(ServiceError::NotFound(_))
    ));
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    let targets = service
        .remediation_targets_of_alerts(&actor, &[root])
        .await
        .expect("finds them");
    let found: Vec<(&str, Option<i64>)> = targets
        .iter()
        .map(|t| {
            (
                t.key.observable_value.as_str(),
                t.current.as_ref().map(|c| c.id),
            )
        })
        .collect();
    assert_eq!(found, [("NEW_ONE", None), ("SUCCESS", Some(queued[0].id))]);
    let looked_up = service
        .remediation_targets_of_observables(
            &actor,
            &[
                ("test".to_owned(), "SUCCESS".to_owned()),
                ("fqdn".to_owned(), "x.example".to_owned()),
            ],
        )
        .await
        .expect("finds them");
    assert_eq!(looked_up.len(), 1);
    assert!(matches!(
        service
            .remediation_targets_of_observables(
                &actor,
                &[("no_such_type".to_owned(), "x".to_owned())]
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // coverage: one delivery ACE removed, one a check is still watching
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<a@b>|x@example.com', 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .execute(db.pool())
    .await
    .expect("a removal");
    let check: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value)
         VALUES ('remediation_check', 'vendor', 'email_delivery', '<c@d>|y@example.com') RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .expect("a check");
    sqlx::query("INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)")
        .bind(check)
        .bind(root)
        .execute(db.pool())
        .await
        .expect("attaches");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[root])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    let other = alert(db).await;
    let coverage = service
        .remediation_coverage(&actor, &[root, other])
        .await
        .expect("reads");
    assert_eq!(coverage[&root].state(), CoverageState::Partial);
    assert_eq!(coverage[&root].label(), "remediated 1/2 · ACE");
    assert_eq!(
        coverage[&root].tooltip(),
        "x@example.com: ACE\ny@example.com: watching"
    );
    assert_eq!(coverage[&other].state(), CoverageState::None);

    // a delivery tag on the alert's observable explains a removal that found nothing (ace3's
    // 1b4077d1): the distribution list is shown with why and left out of the counts
    let listed = alert(db).await;
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(listed)
        .execute(tx.conn())
        .await
        .expect("alerts listed");
    tree::upsert_observable(
        &mut tx,
        listed,
        &NewObservable::new(ObservableKind::EmailDelivery, "<a@b>|x@example.com"),
    )
    .await
    .expect("adds");
    let mut dl = NewObservable::new(ObservableKind::EmailDelivery, "<a@b>|dl@example.com");
    dl.tags.push("delivery_expanded".to_owned());
    tree::upsert_observable(&mut tx, listed, &dl)
        .await
        .expect("adds");
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<a@b>|dl@example.com', 'remove', 'COMPLETED', 'FAILED')",
    )
    .execute(db.pool())
    .await
    .expect("a removal that failed");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[listed])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    let coverage = service
        .remediation_coverage(&actor, &[listed])
        .await
        .expect("reads");
    assert_eq!(coverage[&listed].state(), CoverageState::Remediated);
    assert_eq!(coverage[&listed].label(), "remediated 1/1 · ACE");
    assert!(
        coverage[&listed]
            .tooltip()
            .contains("dl@example.com: distribution list"),
        "{}",
        coverage[&listed].tooltip()
    );

    // the file collections, and the alerts each belongs to
    let shared = collection(db, Some(root), "h@C:\\x.exe").await;
    assert_eq!(
        collection(db, Some(other), "h@C:\\x.exe").await,
        shared,
        "joined"
    );
    let lone = collection(db, None, "h@C:\\y.exe").await;
    let collections = |filters| {
        let service = service.clone();
        let actor = actor.clone();
        async move {
            service
                .file_collections(&actor, &query(filters), None, None)
                .await
                .expect("lists")
        }
    };
    let page = collections(vec![]).await;
    assert_eq!(page.total, 2);
    assert_eq!(page.collections[1].alerts, [root, other]);
    assert_eq!(
        page.collections[1].display_name.as_deref(),
        Some("Test EDR")
    );
    let by_alert = collections(vec![text("Alert", false, &[&other.to_string()])]).await;
    assert_eq!(
        by_alert
            .collections
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        [shared]
    );
    let not_alert = collections(vec![text("Alert", true, &[&other.to_string()])]).await;
    assert_eq!(
        not_alert
            .collections
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        [lone]
    );
    assert!(matches!(
        service
            .file_collections(
                &actor,
                &query(vec![text("Alert", false, &["not-a-uuid"])]),
                None,
                None
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service.file_collection_history(&actor, shared, 0).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(
        service
            .file_collection_history(&actor, shared, 10)
            .await
            .expect("reads")
            .is_empty()
    );
}

/// ace3's #1199 cases of `test_coverage.py` (1b4077d1, 0b42ba1e): an address the journal shows didn't
/// receive its own copy, whose removal found nothing the journal explains, is shown with why and left
/// out of the counts; while it's pending or once it's remediated it counts.
#[test]
fn coverage_leaves_out_what_the_journal_explains() {
    use ace_results::types::email::DeliveryReason::{Expanded, Forwarded, NotJournaled};
    use ace_service::journal_explains;
    for (reason, result, explains) in [
        (None, "NOT_FOUND", false),
        (Some(Expanded), "SUCCESS", false),
        (Some(Expanded), "FAILED", true),
        (Some(Expanded), "ERROR", true),
        (Some(Forwarded), "FAILED", true),
        (Some(Forwarded), "NOT_FOUND", true),
        (Some(Forwarded), "ERROR", false),
        (Some(NotJournaled), "NOT_FOUND", true),
        (Some(NotJournaled), "FAILED", false),
        (Some(NotJournaled), "ERROR", false),
    ] {
        assert_eq!(
            journal_explains(reason, Some(result)),
            explains,
            "{reason:?} {result}"
        );
    }
    let (alice, dl) = (
        "<msg-1@example.com>|alice@example.com",
        "<msg-1@example.com>|dl@example.com",
    );
    let values = BTreeSet::from([alice.to_owned(), dl.to_owned()]);
    let assemble = |dl_row: ace_service::CoverageRemediation, reason| {
        let rows = std::collections::BTreeMap::from([
            (
                alice.to_owned(),
                vec![ace("remove", "COMPLETED", Some("SUCCESS"))],
            ),
            (dl.to_owned(), vec![dl_row]),
        ]);
        ace_service::assemble_coverage(
            values.clone(),
            &rows,
            &[],
            std::collections::BTreeMap::from([(dl.to_owned(), reason)]),
        )
    };
    let listed = assemble(ace("remove", "COMPLETED", Some("FAILED")), Expanded);
    assert_eq!(listed.state(), CoverageState::Remediated);
    assert_eq!(listed.status_label(), "remediated 1/1");
    assert!(
        listed.tooltip().contains(
            "dl@example.com: distribution list; its members' copies are their own deliveries"
        ),
        "{}",
        listed.tooltip()
    );
    let unjournaled = assemble(ace("remove", "COMPLETED", Some("FAILED")), NotJournaled);
    assert_eq!(unjournaled.state(), CoverageState::Failed);
    for row in [
        ace("remove", "IN_PROGRESS", None),
        ace("remove", "COMPLETED", Some("SUCCESS")),
    ] {
        assert_eq!(assemble(row, Forwarded).total(), 2);
    }
}

/// ace3's `tests/saq/remediation/test_coverage.py` cases, over rows rather than ORM objects.
#[test]
fn coverage_sums_up_as_ace3_s() {
    let values = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
    let none = ace_service::assemble_coverage(
        values(&["<a>|x@y"]),
        &std::collections::BTreeMap::new(),
        &[],
        Default::default(),
    );
    assert_eq!(none.state(), CoverageState::None);
    assert!(!none.visible());

    let mut rows = std::collections::BTreeMap::new();
    rows.insert(
        "<a>|x@y".to_owned(),
        vec![ace("remove", "COMPLETED", Some("SUCCESS"))],
    );
    let done = ace_service::assemble_coverage(values(&["<a>|x@y"]), &rows, &[], Default::default());
    assert_eq!(done.state(), CoverageState::Remediated);
    assert_eq!(done.label(), "remediated 1/1 · ACE");
    assert_eq!(done.tooltip(), "x@y: ACE");

    // a restore after the removal puts it back
    rows.get_mut("<a>|x@y")
        .expect("a row")
        .push(ace("restore", "COMPLETED", Some("SUCCESS")));
    let restored = ace_service::assemble_coverage(
        values(&["<a>|x@y", "<b>|z@y"]),
        &rows,
        &[],
        Default::default(),
    );
    assert_eq!(restored.state(), CoverageState::Unremediated);
    assert_eq!(restored.status_label(), "not remediated 0/2");

    let check = |value: &str, status: &str, result: Option<&str>, events: Option<Value>| {
        ace_service::CoverageCheck {
            value: value.to_owned(),
            handler: "mail_vendor".to_owned(),
            status: status.to_owned(),
            result: result.map(str::to_owned),
            result_message: None,
            events,
        }
    };
    let watching = ace_service::assemble_coverage(
        values(&["<b>|z@y"]),
        &std::collections::BTreeMap::new(),
        &[check("<b>|z@y", "NEW", None, None)],
        Default::default(),
    );
    assert_eq!(watching.state(), CoverageState::Pending);
    assert_eq!(watching.status_label(), "watching 0/1");
    let events = serde_json::json!([{
        "source": "Mail Vendor", "event_type": "remediated", "timestamp": "2026-11-01T00:00:00Z",
        "description": "moved"
    }]);
    let partial = ace_service::assemble_coverage(
        values(&["<b>|z@y", "<c>|w@y"]),
        &std::collections::BTreeMap::new(),
        &[check(
            "<b>|z@y",
            "COMPLETED",
            Some("CONFIRMED"),
            Some(events),
        )],
        Default::default(),
    );
    assert_eq!(partial.state(), CoverageState::Partial);
    assert_eq!(partial.label(), "remediated 1/2 · Mail Vendor");

    let mut failed = std::collections::BTreeMap::new();
    failed.insert(
        "<c>|w@y".to_owned(),
        vec![ace("remove", "COMPLETED", Some("ERROR"))],
    );
    assert_eq!(
        ace_service::assemble_coverage(values(&["<c>|w@y"]), &failed, &[], Default::default())
            .state(),
        CoverageState::Failed
    );
    let mut missing = std::collections::BTreeMap::new();
    missing.insert(
        "<c>|w@y".to_owned(),
        vec![ace("remove", "COMPLETED", Some("NOT_FOUND"))],
    );
    let not_found =
        ace_service::assemble_coverage(values(&["<c>|w@y"]), &missing, &[], Default::default());
    assert_eq!(not_found.state(), CoverageState::NotFound);
    assert_eq!(not_found.label(), "not in mailbox 1/1");
    let mut pending = std::collections::BTreeMap::new();
    pending.insert(
        "<c>|w@y".to_owned(),
        vec![ace("remove", "IN_PROGRESS", Some("DELAYED"))],
    );
    assert_eq!(
        ace_service::assemble_coverage(values(&["<c>|w@y"]), &pending, &[], Default::default())
            .status_label(),
        "remediating 0/1"
    );
    let superseded = ace_service::CoverageCheck {
        result_message: Some(ace_core::actions::probe_supersede_reason(
            "other_vendor",
            None,
        )),
        ..check("<c>|w@y", "COMPLETED", Some("SUPERSEDED"), None)
    };
    assert_eq!(
        ace_service::assemble_coverage(
            values(&["<c>|w@y"]),
            &std::collections::BTreeMap::new(),
            &[superseded],
            Default::default()
        )
        .label(),
        "remediated 1/1 · other_vendor"
    );
    let many: Vec<String> = (0..30).map(|i| format!("<m>|u{i}@y")).collect();
    let many = ace_service::assemble_coverage(
        many.iter().cloned().collect(),
        &std::collections::BTreeMap::new(),
        &[check("<m>|u0@y", "NEW", None, None)],
        Default::default(),
    );
    assert!(
        many.tooltip().ends_with("... and 5 more"),
        "{}",
        many.tooltip()
    );
}

/// A remediation of `value` and its tries, each (status, result, message, resolved_target, seconds
/// after 2026-11-01 12:00 UTC); the remediation ends as its last try did.
async fn remediation_with_tries(
    db: &Db,
    handler: &str,
    value: &str,
    action: &str,
    tries: &[(&str, &str, &str, Option<&str>, i64)],
) -> i64 {
    let (status, result) = tries.last().map_or(("NEW", None), |t| (t.0, Some(t.1)));
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', $1, 'email_delivery', $2, $3, $4, $5) RETURNING id",
    )
    .bind(handler)
    .bind(value)
    .bind(action)
    .bind(status)
    .bind(if status == "COMPLETED" { result } else { None })
    .fetch_one(db.pool())
    .await
    .expect("a remediation");
    for (status, result, message, resolved, after) in tries {
        sqlx::query(
            "INSERT INTO queue.action_attempts (action_id, status, result, message, resolved_target, created_at)
             VALUES ($1, $2, $3, $4, $5, '2026-11-01 12:00:00+00'::timestamptz + make_interval(secs => $6))",
        )
        .bind(id)
        .bind(status)
        .bind(result)
        .bind(message)
        .bind(resolved)
        .bind(*after as f64)
        .execute(db.pool())
        .await
        .expect("a try");
    }
    id
}

/// ace3's timeline rows of one alert: ACE's tries labelled from `resolved_target` and the journal's
/// delivery tags, a vendor's confirmed events, a pending row for what's still watched, in ace3's
/// order; `remediation:read` reads it, and an alert with nothing remediated has none.
#[tokio::test]
async fn an_alerts_remediation_timeline_labels_each_try_as_ace3s() {
    use ace_results::{ObservableRef, Relationship, RelationshipKind};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let root = alert(db).await;
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now(), event_time = '2026-11-01 11:58:30.250+00',
             event_time_source = 'event' WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("an alert with an event time");
    let delivery = |recipient: &str| format!("<m1@example.net>|{recipient}");
    let mut tx = db.begin().await.expect("begins");
    for recipient in [
        "alias@example.com",
        "owner@example.com",
        "other@example.com",
        "late@example.com",
    ] {
        tree::upsert_observable(
            &mut tx,
            root,
            &NewObservable::new(ObservableKind::EmailDelivery, delivery(recipient)),
        )
        .await
        .expect("adds");
    }
    // a forward the journal links to the mailbox that got its mail, and an address it doesn't name
    let mut forward =
        NewObservable::new(ObservableKind::EmailDelivery, delivery("fwd@example.com"));
    forward.tags.push("delivery_forwarded".to_owned());
    forward.relationships.push(Relationship::new(
        RelationshipKind::DeliveredTo,
        ObservableRef::new(ObservableKind::EmailDelivery, delivery("owner@example.com")),
    ));
    tree::upsert_observable(&mut tx, root, &forward)
        .await
        .expect("adds");
    let mut ghost =
        NewObservable::new(ObservableKind::EmailDelivery, delivery("ghost@example.com"));
    ghost.tags.push("delivery_not_journaled".to_owned());
    tree::upsert_observable(&mut tx, root, &ghost)
        .await
        .expect("adds");
    tx.commit().await.expect("commits");

    let alias = remediation_with_tries(
        db,
        "test",
        &delivery("alias@example.com"),
        "remove",
        &[(
            "COMPLETED",
            "SUCCESS",
            "alias@example.com is an alias of owner@example.com: removed",
            Some("owner@example.com"),
            30,
        )],
    )
    .await;
    remediation_with_tries(
        db,
        "test",
        &delivery("owner@example.com"),
        "remove",
        &[("COMPLETED", "SUCCESS", "removed", None, 10)],
    )
    .await;
    // the owner's own removal covers what an alias's search didn't find (decision 36)
    remediation_with_tries(
        db,
        "test",
        &delivery("other@example.com"),
        "remove",
        &[(
            "COMPLETED",
            "NOT_FOUND",
            "other@example.com is an alias of owner@example.com, which has its own removal of message-id <m1@example.net>",
            Some("owner@example.com"),
            40,
        )],
    )
    .await;
    remediation_with_tries(
        db,
        "test",
        &delivery("fwd@example.com"),
        "remove",
        &[
            ("IN_PROGRESS", "ERROR", "timed out", None, 20),
            ("COMPLETED", "NOT_FOUND", "", None, 50),
        ],
    )
    .await;
    remediation_with_tries(
        db,
        "test",
        &delivery("ghost@example.com"),
        "remove",
        &[("COMPLETED", "NOT_FOUND", "", None, 60)],
    )
    .await;
    // a vendor confirmed one, and is still watching another
    for (value, status, result, events, deadline) in [
        (
            delivery("owner@example.com"),
            "COMPLETED",
            Some("CONFIRMED"),
            Some(json!([{
                "source": "Vendor Mail", "event_type": "zap", "description": "moved to junk",
                "timestamp": "2026-11-01T12:00:05Z", "event_time": "2026-11-01T11:58:30Z",
                "target": "owner@example.com", "portal_url": "https://portal.example/m/1"
            }, {"not": "an event"}])),
            None,
        ),
        (
            delivery("late@example.com"),
            "NEW",
            None,
            None,
            Some("2026-11-02 12:00:00+00"),
        ),
    ] {
        let check: i64 = sqlx::query_scalar(
            "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, status, result, events,
                                        deadline_at, created_at)
             VALUES ('remediation_check', 'vendor', 'email_delivery', $1, $2, $3, $4, $5::timestamptz,
                     '2026-11-01 12:01:00+00') RETURNING id",
        )
        .bind(&value)
        .bind(status)
        .bind(result)
        .bind(events)
        .bind(deadline)
        .fetch_one(db.pool())
        .await
        .expect("a check");
        sqlx::query("INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)")
            .bind(check)
            .bind(root)
            .execute(db.pool())
            .await
            .expect("attaches");
    }
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[root])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");

    let timeline = service
        .remediation_timeline(&actor, root)
        .await
        .expect("reads");
    let rows: Vec<(String, &str, &str, bool)> = timeline
        .events
        .iter()
        .map(|e| {
            (
                e.timestamp.format("%H:%M:%S").to_string(),
                e.target.as_deref().unwrap_or(""),
                e.description.as_str(),
                e.pending,
            )
        })
        .collect();
    let at = |s: &str| s.to_owned();
    assert_eq!(
        rows,
        [
            // the vendor's message time is a whole second, ACE's carries the root's 250 ms: shown
            // alike, they sort by when
            (at("12:00:05"), "owner@example.com", "moved to junk", false),
            (
                at("12:00:10"),
                "owner@example.com",
                "Remove (Success)",
                false
            ),
            (at("12:00:20"), "fwd@example.com", "Remove (Error)", false),
            (
                at("12:00:30"),
                "alias@example.com \u{2192} owner@example.com",
                "Remove (Success) via owner@example.com",
                false
            ),
            (
                at("12:00:40"),
                "other@example.com \u{2192} owner@example.com",
                "Remove (Not_found) via owner@example.com",
                false
            ),
            (
                at("12:00:50"),
                "fwd@example.com",
                "Remove (not delivered to this address; forwarded to owner@example.com)",
                false
            ),
            (
                at("12:01:00"),
                "ghost@example.com",
                "Remove (no journal record of a copy delivered to this address)",
                false
            ),
            (
                at("12:01:00"),
                "late@example.com",
                "Watching (until 2026-11-02 12:00:00 UTC)",
                true
            ),
        ]
    );
    assert_eq!((timeline.event_count(), timeline.pending_count()), (7, 1));
    assert!(!timeline.truncated);
    let by_target = |target: &str| {
        timeline
            .events
            .iter()
            .find(|e| e.target.as_deref() == Some(target))
            .expect("a row")
    };
    let aliased = by_target("alias@example.com \u{2192} owner@example.com");
    assert_eq!(aliased.source, "ACE");
    assert_eq!(aliased.remediation, Some(alias));
    assert_eq!(
        aliased.message.as_deref(),
        Some("alias@example.com is an alias of owner@example.com: removed")
    );
    assert_eq!(aliased.duration_display().as_deref(), Some("1m 59s"));
    let vendor = by_target("owner@example.com");
    assert_eq!(
        (
            vendor.source.as_str(),
            vendor.portal_url.as_deref(),
            vendor.remediation
        ),
        ("Vendor Mail", Some("https://portal.example/m/1"), None)
    );
    let pending = timeline.events.last().expect("a pending row");
    assert_eq!(pending.source, "Vendor");
    assert_eq!(
        pending.delivery.as_deref(),
        Some(delivery("late@example.com").as_str())
    );
    assert_eq!(pending.duration(), None);
    // the badge reads the same rows: the forward and the address the journal doesn't name had
    // nothing to remove and are left out of its counts
    assert_eq!(
        timeline.coverage.label(),
        "remediated 3/4 · ACE, Vendor Mail"
    );

    // nothing remediated: no rows, and no badge
    let quiet = alert(db).await;
    let empty = service
        .remediation_timeline(&actor, quiet)
        .await
        .expect("reads");
    assert!(empty.events.is_empty());
    assert_eq!(empty.coverage.state(), CoverageState::None);

    // remediation:read is what reads it
    let outsider = user(UserId(Uuid::from_u128(0x7D)));
    assert!(matches!(
        service.remediation_timeline(&outsider, root).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

/// ace3's `_format_duration` and its sort of rows that show the same time.
#[test]
fn a_timeline_reads_its_durations_and_ties_as_ace3s() {
    use ace_service::format_duration;
    use chrono::Duration;
    for (seconds, shown) in [
        (-5, "0s"),
        (0, "0s"),
        (59, "59s"),
        (60, "1m"),
        (322, "5m 22s"),
        (3600, "1h"),
        (3660, "1h 1m"),
        (86400, "1d"),
        (100800, "1d 4h"),
    ] {
        assert_eq!(
            format_duration(Duration::seconds(seconds)),
            shown,
            "{seconds}"
        );
    }
    assert_eq!(ace_service::upper_first("vendor mail"), "Vendor mail");
}
