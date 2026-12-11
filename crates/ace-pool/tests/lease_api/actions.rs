use super::common::*;

/// A remediation check whose probe answers pending once and then finds the vendor's event, as ace3's
/// probes do for a vendor that acts minutes later.
struct FakeProbe;

impl ace_sdk::actions::RemediationProbe for FakeProbe {
    fn spec(&self) -> &'static ace_sdk::actions::ActionSpec {
        &FAKE_PROBE
    }

    fn probe<'a>(
        &'a self,
        target: &'a ace_sdk::actions::LeasedAction,
    ) -> ace_sdk::actions::ActionFuture<'a, ace_sdk::actions::ProbeOutcome> {
        Box::pin(async move {
            if target.attempts == 0 {
                return ace_sdk::actions::ProbeOutcome::Pending {
                    message: Some("nothing yet".to_owned()),
                };
            }
            ace_sdk::actions::ProbeOutcome::FoundEvents {
                events: vec![ace_sdk::actions::RemediationEvent {
                    source: "Fake Vendor".to_owned(),
                    event_type: "moved_to_junk".to_owned(),
                    timestamp: chrono::Utc::now(),
                    description: format!("moved {}", target.observable_value),
                    event_time: None,
                    actor: None,
                    target: None,
                    folder: Some("Junk".to_owned()),
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: None,
            }
        })
    }
}

/// A file collector whose host is offline at the first try and gives the file at the second.
struct FakeCollector;

impl ace_sdk::actions::FileCollector for FakeCollector {
    fn spec(&self) -> &'static ace_sdk::actions::ActionSpec {
        &FAKE_COLLECTOR
    }

    fn collect<'a>(
        &'a self,
        target: &'a ace_sdk::actions::LeasedAction,
        dir: &'a Path,
    ) -> ace_sdk::actions::ActionFuture<'a, ace_sdk::actions::CollectorResult> {
        Box::pin(async move {
            if target.attempts == 0 {
                return ace_sdk::actions::CollectorResult {
                    status: ace_sdk::actions::CollectorStatus::HostOffline,
                    message: Some("the host is offline".to_owned()),
                    file: None,
                };
            }
            let path = dir.join("evil.ps1");
            std::fs::write(&path, format!("collected from {}", target.observable_value))
                .expect("writes");
            ace_sdk::actions::CollectorResult {
                status: ace_sdk::actions::CollectorStatus::Success,
                message: None,
                file: Some(path),
            }
        })
    }
}

/// The handlers `action_pool` runs: the test remediator, the fake probe and the fake collector.
static POOL_HANDLERS: [&ace_sdk::actions::ActionSpec; 3] = [
    &ace_sdk::actions::TEST_REMEDIATOR,
    &FAKE_PROBE,
    &FAKE_COLLECTOR,
];

/// A core whose test pool lists the handlers of `specs`.
async fn actions_core(
    specs: &[&'static ace_sdk::actions::ActionSpec],
) -> (Core, ace_core::actions::ActionCatalog) {
    let catalog = ace_core::actions::ActionCatalog::new(specs).expect("a catalog");
    let entries: Vec<String> = specs.iter().map(|s| s.pool_entry()).collect();
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let configured = catalog.clone();
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |config| config.actions(configured),
    )
    .await;
    (core, catalog)
}

fn action_pool(core: &Core) -> ace_pool::actions::ActionPool {
    let handlers = ace_pool::actions::Handlers::new()
        .with(ace_pool::actions::Handler::Remediator(std::sync::Arc::new(
            ace_sdk::actions::TestRemediator,
        )))
        .and_then(|h| {
            h.with(ace_pool::actions::Handler::Probe(std::sync::Arc::new(
                FakeProbe,
            )))
        })
        .and_then(|h| {
            h.with(ace_pool::actions::Handler::Collector(std::sync::Arc::new(
                FakeCollector,
            )))
        })
        .expect("handlers");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "actions").expect("a client");
    ace_pool::actions::ActionPool::new(client, std::sync::Arc::new(handlers), 4)
        .lease_wait(Duration::from_secs(1))
}

async fn plain_root(core: &Core) -> uuid::Uuid {
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    root.id
}

/// An action's status, result and tries.
async fn action_state(core: &Core, id: i64) -> (String, Option<String>, i32) {
    sqlx::query_as("SELECT status, result, attempts FROM queue.actions WHERE id = $1")
        .bind(id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads")
}

/// Waits up to 30 seconds for an action to complete, making one that waits for its backoff due at once.
async fn wait_completed(core: &Core, id: i64) -> (String, Option<String>, i32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let state = action_state(core, id).await;
        if state.0 == "COMPLETED" {
            return state;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "action {id} is still {state:?}"
        );
        sqlx::query(
            "UPDATE queue.actions SET run_after = now() WHERE id = $1 AND lease_owner IS NULL",
        )
        .bind(id)
        .execute(core.test_db.db().pool())
        .await
        .expect("updates");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// ace3's aaeef15e: a remediator that resolves its key to another target (an alias to the mailbox that
/// owns it) asks whether that target's own removal covers the message, and its result names what it
/// acted on, which the try's history keeps. Only the remediation's own worker may ask, only of a
/// remediation, and the answer is its own handler's latest remediation of the key, of the same type.
#[tokio::test]
async fn a_remediator_asks_what_another_removal_covers_and_names_what_it_acted_on() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let remove = |value: &'static str| ace_core::actions::NewRemediation {
        handler: "test",
        observable_type: "test",
        observable_value: value,
        action: ace_sdk::actions::RemediationAction::Remove,
        restore_key: None,
        requested_by: &analyst,
        user: None,
    };
    let mut tx = db.begin().await.expect("begins");
    let alias = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("alias"))
        .await
        .expect("queues");
    let owner = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("owner"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("an action");
    assert_eq!(leased.id, alias);
    // the owner's removal is queued and not yet tried: it covers the message
    assert!(
        client
            .removal_covers(alias, "owner")
            .await
            .expect("answers")
    );
    assert!(
        !client
            .removal_covers(alias, "nobody")
            .await
            .expect("answers")
    );
    // only the action's own worker may ask, and only with a key
    assert!(matches!(
        client.as_worker("w2").removal_covers(alias, "owner").await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));
    assert!(matches!(
        client.removal_covers(alias, "").await,
        Err(ace_pool::client::ClientError::Api { status: 400, .. })
    ));
    client
        .end_action(
            alias,
            &ace_sdk::actions::ActionEnd::Remediation {
                result: ace_sdk::actions::RemediatorResult::new(
                    ace_sdk::actions::RemediatorStatus::NotFound,
                    "left to the owner's own removal",
                )
                .resolved_to("owner"),
            },
        )
        .await
        .expect("ends");
    let (result, resolved): (String, Option<String>) = sqlx::query_as(
        "SELECT result, resolved_target FROM queue.action_attempts WHERE action_id = $1",
    )
    .bind(alias)
    .fetch_one(db.pool())
    .await
    .expect("its try");
    assert_eq!(
        (result.as_str(), resolved.as_deref()),
        ("NOT_FOUND", Some("owner"))
    );

    // ace3's cases: a finished removal covers only when it removed the message or found it gone, and a
    // restore uncovers it
    for (status, result, covers) in [
        ("IN_PROGRESS", Some("DELAYED"), true),
        ("COMPLETED", Some("SUCCESS"), true),
        ("COMPLETED", Some("NOT_FOUND"), true),
        ("COMPLETED", Some("FAILED"), false),
        ("COMPLETED", Some("ERROR"), false),
        ("COMPLETED", Some("CANCELLED"), false),
    ] {
        sqlx::query(
            "UPDATE queue.actions SET status = $2, result = $3,
                 lease_owner = NULL, lease_expires_at = NULL WHERE id = $1",
        )
        .bind(owner)
        .bind(status)
        .bind(result)
        .execute(db.pool())
        .await
        .expect("updates");
        assert_eq!(
            ace_core::actions::removal_covers(db.pool(), "test", "test", "owner")
                .await
                .expect("answers"),
            covers,
            "{status} {result:?}"
        );
    }
    sqlx::query("UPDATE queue.actions SET result = 'SUCCESS' WHERE id = $1")
        .bind(owner)
        .execute(db.pool())
        .await
        .expect("updates");
    let mut tx = db.begin().await.expect("begins");
    let restore = ace_core::actions::queue_remediation(
        &mut tx,
        &catalog,
        &ace_core::actions::NewRemediation {
            action: ace_sdk::actions::RemediationAction::Restore,
            ..remove("owner")
        },
    )
    .await
    .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS' WHERE id = $1")
        .bind(restore)
        .execute(db.pool())
        .await
        .expect("restored");
    assert!(
        !ace_core::actions::removal_covers(db.pool(), "test", "test", "owner")
            .await
            .expect("answers"),
        "the latest action put it back"
    );
    // another remediator's row for the key, or another type's, isn't this target's
    assert!(
        !ace_core::actions::removal_covers(db.pool(), "other", "test", "alias")
            .await
            .expect("answers")
    );
}

/// PLAN.md 7.9's Done check: a remediation, a remediation check and a file collection each run from the
/// queue, through the lease API, on a pool that holds only its token. Two alerts that ask for one file
/// share one collection, which belongs to each of them (#1101).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remediation_checks_and_file_collections_run_from_the_queue() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let (first, second) = (plain_root(&core).await, plain_root(&core).await);
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let mut tx = db.begin().await.expect("begins");
    let remediation = ace_core::actions::queue_remediation(
        &mut tx,
        &catalog,
        &ace_core::actions::NewRemediation {
            handler: "test",
            observable_type: "test",
            observable_value: "SUCCESS",
            action: ace_sdk::actions::RemediationAction::Remove,
            restore_key: None,
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("queues");
    let context = serde_json::json!({"recipient": "bob@example.com"});
    let (check, new) = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_check(
            &mut locked,
            &catalog,
            &ace_core::actions::NewCheck {
                handler: "fake_vendor",
                observable_type: "email_delivery",
                observable_value: "<m@example.com>|bob@example.com",
                context: Some(&context),
            },
        )
        .await
        .expect("queues")
    };
    assert!(new);
    let collection = || ace_core::actions::NewCollection {
        handler: "fake_edr",
        observable_type: "file_location",
        observable_value: "host1@C:\\Users\\bob\\evil.ps1",
        requested_by: None,
        user: None,
    };
    let queued = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("queues")
    };
    let joined = {
        let mut locked = ace_core::queue::lock_root(&mut tx, second)
            .await
            .expect("locks");
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("joins")
    };
    assert!(matches!(queued, ace_core::actions::Requested::Queued(_)));
    assert_eq!(
        joined,
        ace_core::actions::Requested::Joined(queued.id()),
        "the second alert joins the first's collection"
    );
    // a pending check for the same alert and target isn't queued twice
    let (again, new) = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_check(
            &mut locked,
            &catalog,
            &ace_core::actions::NewCheck {
                handler: "fake_vendor",
                observable_type: "email_delivery",
                observable_value: "<m@example.com>|bob@example.com",
                context: None,
            },
        )
        .await
        .expect("finds it")
    };
    assert_eq!((again, new), (check, false));
    // a handler this server hasn't, or a type its handler doesn't act on, is refused
    {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        assert!(
            ace_core::actions::request_collection(
                &mut locked,
                &catalog,
                &ace_core::actions::NewCollection {
                    observable_type: "ipv4",
                    ..collection()
                }
            )
            .await
            .is_err()
        );
    }
    tx.commit().await.expect("commits");

    let stop = tokio_util::sync::CancellationToken::new();
    let pool = action_pool(&core);
    let running = {
        let stop = stop.clone();
        tokio::spawn(async move { pool.run(stop).await })
    };
    assert_eq!(
        wait_completed(&core, remediation).await,
        ("COMPLETED".to_owned(), Some("SUCCESS".to_owned()), 1)
    );
    assert_eq!(
        wait_completed(&core, check).await,
        ("COMPLETED".to_owned(), Some("CONFIRMED".to_owned()), 2)
    );
    assert_eq!(
        wait_completed(&core, queued.id()).await,
        ("COMPLETED".to_owned(), Some("SUCCESS".to_owned()), 2)
    );
    stop.cancel();
    let stats = running.await.expect("joins");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(stats.ended, 5, "{stats:?}");

    // each try is recorded, as ace3's history tables record them
    let attempts: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT action_id, status, result FROM queue.action_attempts ORDER BY action_id, id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        attempts,
        [
            (remediation, "COMPLETED".to_owned(), "SUCCESS".to_owned()),
            (check, "NEW".to_owned(), "PENDING".to_owned()),
            (check, "COMPLETED".to_owned(), "CONFIRMED".to_owned()),
            (
                queued.id(),
                "IN_PROGRESS".to_owned(),
                "HOST_OFFLINE".to_owned()
            ),
            (queued.id(), "COMPLETED".to_owned(), "SUCCESS".to_owned()),
        ]
    );
    let events: serde_json::Value =
        sqlx::query_scalar("SELECT events FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(events[0]["source"], "Fake Vendor");
    assert_eq!(events[0]["folder"], "Junk");

    // the collected file is in the bucket, held by the collection and by both alerts
    let (sha256, size, name): (String, i64, String) =
        sqlx::query_as("SELECT file_sha256, file_size, file_name FROM queue.actions WHERE id = $1")
            .bind(queued.id())
            .fetch_one(db.pool())
            .await
            .expect("reads");
    let expected = "collected from host1@C:\\Users\\bob\\evil.ps1".to_owned();
    assert_eq!(sha256, hex(&sha2::Sha256::digest(expected.as_bytes())));
    assert_eq!((size, name.as_str()), (expected.len() as i64, "evil.ps1"));
    let mut holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(&sha256)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    holds.sort();
    let mut expected_holds = vec![
        ("file_collection".to_owned(), queued.id().to_string()),
        ("root".to_owned(), first.to_string()),
        ("root".to_owned(), second.to_string()),
    ];
    expected_holds.sort();
    assert_eq!(holds, expected_holds);
    // the upload is gone once the core moved it into the pool
    let uploads = core
        .bucket
        .store()
        .list("uploads/actions/")
        .await
        .expect("lists");
    assert!(!uploads.iter().any(|k| k.ends_with(&sha256)), "{uploads:?}");
    // the first alert going leaves the second's collection as it was (#1101)
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("deletes");
    let roots: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT root_id FROM queue.action_roots WHERE action_id = $1")
            .bind(queued.id())
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert_eq!(roots, [second]);
    // the second alert asking again gets its own collection back
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, second)
        .await
        .expect("locks");
    assert_eq!(
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("finds it"),
        ace_core::actions::Requested::Collected(queued.id())
    );
    drop(locked);
    tx.rollback().await.expect("rolls back");

    // a prune lets go of the collection's own hold once its retention passed; the alert's stays
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::prune_collections_in(&mut tx, Duration::from_secs(3600))
            .await
            .expect("prunes")
            .is_empty()
    );
    let pruned = ace_core::actions::prune_collections_in(&mut tx, Duration::ZERO)
        .await
        .expect("prunes");
    tx.commit().await.expect("commits");
    assert_eq!(
        pruned.iter().map(|p| p.id).collect::<Vec<_>>(),
        [queued.id()]
    );
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2
         ORDER BY holder_kind, holder_id",
    )
    .bind(ALERT_FILES)
    .bind(&sha256)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert!(
        holds.contains(&("root".to_owned(), second.to_string())),
        "{holds:?}"
    );
    assert!(
        !holds.iter().any(|(kind, _)| kind == "file_collection"),
        "{holds:?}"
    );
    let sha: Sha256 = sha256.parse().expect("a sha256");
    core.bucket
        .store()
        .delete(ALERT_FILES, &sha)
        .await
        .expect("deletes");
}

/// A delayed remediation runs again until it completes, a cancel stops one between tries, and a check past
/// its deadline or confirmed by ACE's own removal ends without a try, as ace3's worker finalizes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_retries_cancels_expires_and_supersedes_actions() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let remove = |value: &'static str| ace_core::actions::NewRemediation {
        handler: "test",
        observable_type: "test",
        observable_value: value,
        action: ace_sdk::actions::RemediationAction::Remove,
        restore_key: None,
        requested_by: &analyst,
        user: None,
    };
    let delivery = "<n@example.com>|carol@example.com";
    let mut tx = db.begin().await.expect("begins");
    let delayed = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("DELAYED"))
        .await
        .expect("queues");
    let check = |value| ace_core::actions::NewCheck {
        handler: "fake_vendor",
        observable_type: "email_delivery",
        observable_value: value,
        context: None,
    };
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (expired, _) = ace_core::actions::request_check(&mut locked, &catalog, &check(delivery))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(expired)
        .execute(db.pool())
        .await
        .expect("updates");

    // a pool gets the remediation, and the next ask ends the expired check without giving it out
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("a client");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("an action");
    assert_eq!(leased.id, delayed);
    assert!(
        client
            .as_worker("w2")
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    assert_eq!(
        action_state(&core, expired).await,
        ("COMPLETED".to_owned(), Some("EXPIRED".to_owned()), 0)
    );
    // another worker can't end or renew it
    let other = client.as_worker("x");
    let end = ace_sdk::actions::ActionEnd::Remediation {
        result: ace_sdk::actions::RemediatorResult::new(
            ace_sdk::actions::RemediatorStatus::Delayed,
            "later",
        ),
    };
    assert!(matches!(
        other.end_action(delayed, &end).await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));
    // a check's end isn't a remediation's
    let wrong = ace_sdk::actions::ActionEnd::RemediationCheck {
        outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
    };
    assert!(matches!(
        client.end_action(delayed, &wrong).await,
        Err(ace_pool::client::ClientError::Api { status: 400, .. })
    ));
    let ending = std::time::Instant::now();
    client.end_action(delayed, &end).await.expect("ends");
    assert_eq!(
        action_state(&core, delayed).await,
        ("IN_PROGRESS".to_owned(), Some("DELAYED".to_owned()), 1)
    );
    let wait: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions WHERE id = $1",
    )
    .bind(delayed)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    // the delay is 60 s from the end, less the time since, which `since` measures from before it.
    // Postgres's clock and this process's are different clocks, and Postgres's can step while the
    // test runs, so allow `CLOCKS` on both ends; 1 s is far less than the 60 s delay.
    const CLOCKS: f64 = 1.0;
    let since = ending.elapsed().as_secs_f64();
    assert!(
        wait <= 60.0 + CLOCKS && wait >= 60.0 - since - CLOCKS,
        "{wait}, {since} s since the end"
    );
    // a cancel while it waits completes it, and a pool holding it learns at its renewal
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::cancel_in(&mut tx, delayed, "cancelled by alice")
            .await
            .expect("cancels")
    );
    assert!(
        !ace_core::actions::cancel_in(&mut tx, delayed, "again")
            .await
            .expect("cancels")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, delayed).await,
        ("COMPLETED".to_owned(), Some("CANCELLED".to_owned()), 1)
    );
    // a retry queues it again as it was
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::retry_in(&mut tx, &catalog, delayed)
            .await
            .expect("retries")
    );
    tx.commit().await.expect("commits");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the retry");
    assert_eq!(leased.id, delayed);
    let mut tx = db.begin().await.expect("begins");
    ace_core::actions::cancel_in(&mut tx, delayed, "cancelled by alice")
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    let renewal = client.renew_action(delayed).await.expect("renews");
    assert!(renewal.cancelled);
    assert!(matches!(
        client.end_action(delayed, &end).await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));

    // what an action acts on doesn't change once it's queued
    let mut tx = db.begin().await.expect("begins");
    let removal = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("SUCCESS"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET observable_type = 'email_delivery' WHERE id = $1")
        .bind(removal)
        .execute(db.pool())
        .await
        .expect_err("an action's target doesn't change");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the removal");
    assert_eq!(leased.id, removal);
    client
        .end_action(
            removal,
            &ace_sdk::actions::ActionEnd::Remediation {
                result: ace_sdk::actions::RemediatorResult::new(
                    ace_sdk::actions::RemediatorStatus::Success,
                    "removed",
                ),
            },
        )
        .await
        .expect("ends");
    // a check of an email_delivery ACE removed a minute ago, past the probe's grace of none
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result, updated_at)
         VALUES ('remediation', 'test', 'email_delivery', $1, 'remove', 'COMPLETED', 'SUCCESS', now() - interval '1 minute')",
    )
    .bind(delivery)
    .execute(db.pool())
    .await
    .expect("inserts");
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (fresh, new) = ace_core::actions::request_check(&mut locked, &catalog, &check(delivery))
        .await
        .expect("queues");
    assert!(new, "the expired one completed, so a new one is queued");
    tx.commit().await.expect("commits");
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    let (status, result, _) = action_state(&core, fresh).await;
    assert_eq!(
        (status.as_str(), result.as_deref()),
        ("COMPLETED", Some("SUPERSEDED"))
    );
    let message: String =
        sqlx::query_scalar("SELECT result_message FROM queue.actions WHERE id = $1")
            .bind(fresh)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        ace_core::actions::superseding_source(Some(&message)).as_deref(),
        Some("ACE")
    );

    // a lease that lapses is taken back and given again
    let mut tx = db.begin().await.expect("begins");
    let lost = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("SUCCESS"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| a.id),
        Some(lost)
    );
    sqlx::query(
        "UPDATE queue.actions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(lost)
    .execute(db.pool())
    .await
    .expect("updates");
    assert_eq!(ace_core::actions::reap_actions(db).await.expect("reaps"), 1);
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| (a.id, a.attempts)),
        Some((lost, 0))
    );
}

/// A probe on ace3's default backoff, 60 s doubling to an hour, allowed 3 tries, whose tries the tests
/// end by hand.
static FLAKY_PROBE: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::RemediationCheck,
    "flaky_vendor",
    "Flaky Vendor",
    "Ended by the test.",
    "email_delivery",
)
.retry(ace_sdk::actions::Retry {
    initial_delay_seconds: 60,
    max_delay_seconds: 3600,
    max_attempts: Some(3),
    deadline_seconds: Some(3600),
})
.supersede_grace_seconds(0);

async fn queue_check(
    core: &Core,
    catalog: &ace_core::actions::ActionCatalog,
    handler: &str,
    root: uuid::Uuid,
    value: &str,
) -> i64 {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (id, new) = ace_core::actions::request_check(
        &mut locked,
        catalog,
        &ace_core::actions::NewCheck {
            handler,
            observable_type: "email_delivery",
            observable_value: value,
            context: None,
        },
    )
    .await
    .expect("queues");
    assert!(new);
    tx.commit().await.expect("commits");
    id
}

fn check_end(outcome: ace_sdk::actions::ProbeOutcome) -> ace_sdk::actions::ActionEnd {
    ace_sdk::actions::ActionEnd::RemediationCheck { outcome }
}

/// ace3 29d57ba6: the vendor didn't answer a try that failed, so it isn't one of the check's tries. It
/// leaves the check's tries and its place on its backoff as they were and is tried again after the
/// initial delay, doubling with each error in a row; an answer ends the streak; and `max_attempts`
/// errors in a row end the check ERROR. A module's own answer follows the same rule, and a retry
/// starts the check over.
#[tokio::test]
async fn a_checks_transient_errors_back_off_on_their_own_and_spend_no_tries() {
    // the core serves on this test's one thread, so its log is caught here too
    let logs = ace_testkit::LogCapture::this_thread();
    let (core, catalog) = actions_core(&[&FLAKY_PROBE, &FAKE_PROBE]).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let check = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<1@example.com>|bob@example.com",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("a client");
    let pending = || ace_sdk::actions::ProbeOutcome::Pending { message: None };
    // the outcome, then the check's tries, its errors in a row and the wait before it's due again
    let mut tries_before = 0;
    for (outcome, tries, streak, wait) in [
        (transient(), 0, 1, 60.0),
        (transient(), 0, 2, 120.0),
        // an answer after two errors: its first try, so its backoff's second step
        (pending(), 1, 0, 120.0),
        (transient(), 1, 1, 60.0),
        (transient(), 1, 2, 120.0),
    ] {
        let leased = client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .expect("the check");
        assert_eq!((leased.id, leased.attempts), (check, tries_before));
        client
            .end_action(check, &check_end(outcome.clone()))
            .await
            .expect("ends");
        assert_eq!(
            action_state(&core, check).await,
            ("NEW".to_owned(), None, i32::try_from(tries).expect("small")),
            "after {outcome:?}"
        );
        assert_eq!(
            streak_and_wait(&core, check).await,
            (streak, wait),
            "after {outcome:?}"
        );
        tries_before = tries;
        make_due(&core, check).await;
    }
    // the third error in a row ends it, with one try spent
    client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    client
        .end_action(check, &check_end(transient()))
        .await
        .expect("ends");
    assert_eq!(
        action_state(&core, check).await,
        ("COMPLETED".to_owned(), Some("ERROR".to_owned()), 1)
    );
    let (message, last_error): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT result_message, last_error FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        (message.as_deref(), last_error.as_deref()),
        (
            Some("3 transient errors in a row"),
            Some("503 Service Unavailable")
        )
    );
    // each error is logged at WARN with its streak, and the give-up at ERROR
    let text = logs.text();
    let failed: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("probe failed") && line.contains(&format!("action={check}")))
        .collect();
    assert_eq!(failed.len(), 5, "{text}");
    assert!(
        failed
            .iter()
            .all(|line| line.contains("handler=flaky_vendor")),
        "{text}"
    );
    assert!(
        failed[..4]
            .iter()
            .all(|line| line.contains("WARN") && line.contains("in a row): 503")),
        "{text}"
    );
    assert!(
        failed[4].contains(" ERROR ")
            && failed[4].contains(
                "failed 3 times in a row, giving up: the check ends ERROR: 503 Service Unavailable"
            ),
        "{}",
        failed[4]
    );
    // every try is on its history, answered or not
    assert_eq!(tries_on_history(&core, check).await, 6);
    // a retry starts it over, with no tries and no errors
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::retry_in(&mut tx, &catalog, check)
            .await
            .expect("retries")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, check).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, check).await.0, 0);

    // a module's own try that failed is no try either
    let asked = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<2@example.com>|bob@example.com",
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::record_outcome(&mut tx, &catalog, asked, &transient())
            .await
            .expect("records")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, asked).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, asked).await, (1, 60.0));

    // a module's own rate limit is no try either, and pauses the probe for every pool, where ace3's
    // module path only releases the check
    assert_eq!(paused_until(&core, "flaky_vendor").await, None);
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::record_outcome(&mut tx, &catalog, asked, &rate_limited(30.0))
            .await
            .expect("records")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, asked).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, asked).await, (1, 60.0));
    assert_eq!(tries_on_history(&core, asked).await, 1);
    assert!(paused_until(&core, "flaky_vendor").await.is_some());
    make_due(&core, asked).await;
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
}

/// ace3 bd7e0c0f and 7c5e11b9: a vendor's rate limit isn't a try. The check goes back to the queue with
/// its tries, its errors and its schedule as they were, and nothing on its history; no check of that
/// probe goes to any pool until the pause the vendor asked for ends, at most 240 seconds later, while
/// another probe's still do; a pause is never shortened; a check whose deadline passes during it ends
/// EXPIRED without a try; and the pause is logged at INFO with the probe and the check.
#[tokio::test]
async fn a_rate_limit_pauses_its_probe_everywhere_without_spending_a_try() {
    // the core serves on this test's one thread, so its log is caught here too
    let logs = ace_testkit::LogCapture::this_thread();
    let (core, catalog) = actions_core(&[&FLAKY_PROBE, &FAKE_PROBE]).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let first = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<1@example.com>|bob@example.com",
    )
    .await;
    let second = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<2@example.com>|bob@example.com",
    )
    .await;
    let other = queue_check(
        &core,
        &catalog,
        "fake_vendor",
        root,
        "<3@example.com>|bob@example.com",
    )
    .await;
    // a check with an error behind it, to show a rate limit leaves its streak and schedule alone
    sqlx::query("UPDATE queue.actions SET error_streak = 2 WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("updates");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let other_pool = client.as_worker("w2");
    let mut leased = Vec::new();
    for pool in [&client, &other_pool] {
        leased.push(
            pool.lease_action(Duration::ZERO)
                .await
                .expect("leases")
                .expect("a check")
                .id,
        );
    }
    assert_eq!(leased, [first, second]);
    let run_after: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT run_after FROM queue.actions WHERE id = $1")
            .bind(first)
            .fetch_one(db.pool())
            .await
            .expect("reads");

    let ending = std::time::Instant::now();
    client
        .end_action(first, &check_end(rate_limited(1000.0)))
        .await
        .expect("ends");
    assert_eq!(
        action_state(&core, first).await,
        ("NEW".to_owned(), None, 0)
    );
    let row: (
        i32,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT error_streak, updated_at, run_after, result_message, lease_owner IS NULL
             FROM queue.actions WHERE id = $1",
    )
    .bind(first)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        row,
        (
            2,
            None,
            run_after,
            Some("429 Too Many Requests".to_owned()),
            true
        )
    );
    assert_eq!(tries_on_history(&core, first).await, 0);
    // the vendor's 1000 seconds, capped at 240 from the end, less the time since, which `since`
    // measures from before it. Postgres's clock and this process's are different clocks, and
    // Postgres's can step while the test runs, so allow `CLOCKS` on both ends; 1 s is far less
    // than the 240 s cap.
    const CLOCKS: f64 = 1.0;
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM paused_until - now())::float8 FROM queue.action_pauses
         WHERE kind = 'remediation_check' AND handler = 'flaky_vendor'",
    )
    .fetch_one(db.pool())
    .await
    .expect("a pause");
    let since = ending.elapsed().as_secs_f64();
    assert!(
        left <= 240.0 + CLOCKS && left >= 240.0 - since - CLOCKS,
        "{left}, {since} s since the end"
    );
    let pause = paused_until(&core, "flaky_vendor").await;

    // another pool's try that was in flight is refused too, and its shorter pause leaves the longer one
    other_pool
        .end_action(second, &check_end(rate_limited(5.0)))
        .await
        .expect("ends");
    assert_eq!(paused_until(&core, "flaky_vendor").await, pause);
    assert_eq!(
        action_state(&core, second).await,
        ("NEW".to_owned(), None, 0)
    );

    // the other probe's check still goes out, and neither of the paused probe's does, to any pool
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| a.id),
        Some(other)
    );
    for pool in [&client, &other_pool] {
        assert!(
            pool.lease_action(Duration::ZERO)
                .await
                .expect("leases")
                .is_none()
        );
    }

    // a check whose deadline passed during the pause ends without a try
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(second)
        .execute(db.pool())
        .await
        .expect("updates");
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    assert_eq!(
        action_state(&core, second).await,
        ("COMPLETED".to_owned(), Some("EXPIRED".to_owned()), 0)
    );

    // once the pause is over the check goes out again, its tries as they were
    sqlx::query("UPDATE queue.action_pauses SET paused_until = now() - interval '1 second'")
        .execute(db.pool())
        .await
        .expect("updates");
    let again = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!((again.id, again.attempts), (first, 0));

    // a pause that isn't one is refused, and the check stays leased, with the pause where it was
    let pause = paused_until(&core, "flaky_vendor").await;
    for seconds in [0.0, -1.0] {
        assert!(
            matches!(
                client
                    .end_action(first, &check_end(rate_limited(seconds)))
                    .await,
                Err(ace_pool::client::ClientError::Api { status: 400, .. })
            ),
            "{seconds}"
        );
        let owner: Option<String> =
            sqlx::query_scalar("SELECT lease_owner FROM queue.actions WHERE id = $1")
                .bind(first)
                .fetch_one(db.pool())
                .await
                .expect("reads");
        // the pool `test`'s worker w1
        assert_eq!(owner.as_deref(), Some("test/w1"), "{seconds}");
        assert_eq!(
            paused_until(&core, "flaky_vendor").await,
            pause,
            "{seconds}"
        );
    }

    let text = logs.text();
    let paused = text
        .lines()
        .find(|line| line.contains("rate limit") && line.contains(&format!("action={first}")))
        .unwrap_or_else(|| panic!("no pause logged: {text}"));
    assert!(
        paused.contains("INFO") && paused.contains("handler=flaky_vendor"),
        "{paused}"
    );
    // the in-flight try that didn't move the pause doesn't log one
    assert!(
        !text
            .lines()
            .any(|line| line.contains("rate limit") && line.contains(&format!("action={second}"))),
        "{text}"
    );
}
