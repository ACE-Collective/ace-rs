use super::common::*;

/// A core whose catalog has the test modules that ask for a check and the fake probe.
async fn check_core() -> Core {
    let names = [
        "test_remediation_check",
        "test_remediation_check_and_log",
        "test_remediation_check_read",
        "archive",
    ];
    let mut entries: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    entries.push(FAKE_PROBE.pool_entry());
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_PROBE, &ace_sdk::actions::TEST_REMEDIATOR])
            .expect("a catalog");
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<checks::AsksForACheck>(),
            ace_sdk::Manifest::lookup::<checks::AlsoLogs>(),
            ace_sdk::Manifest::lookup::<checks::ReadsACheck>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                names.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config.actions(catalog)
        },
    )
    .await
}

/// The checks of a root: id, status, result, tries, context and events.
async fn checks_of(
    core: &Core,
    root: uuid::Uuid,
) -> Vec<(
    i64,
    String,
    Option<String>,
    i32,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
)> {
    sqlx::query_as(
        "SELECT a.id, a.status, a.result, a.attempts, a.context, a.events FROM queue.actions a
         JOIN queue.action_roots r ON r.action_id = a.id
         WHERE r.root_id = $1 AND a.kind = 'remediation_check' ORDER BY a.id",
    )
    .bind(root)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

fn check_write(body: serde_json::Value) -> ace_sdk::writes::WireWrite {
    ace_sdk::writes::WireWrite {
        write: "remediation-check".to_owned(),
        body,
    }
}

/// PLAN.md decision 32: a module's `remediation-check` queues a check of its own observable for its
/// root, with its context, and records its answer as a try, with a delay as with a skip; the next run
/// finds the pending check again rather than queueing a second, as ace3's module does, and its answer
/// is the check's next try.
#[tokio::test]
async fn a_module_s_remediation_check_is_queued_once_and_its_answers_are_tries() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let context = serde_json::json!({"event_time": "2026-11-20T10:00:00+00:00"});
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 0.0,
                state: serde_json::json!({"attempts": 1}),
                scan: None,
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "context": context,
                    "outcome": {"outcome": "pending", "message": "nothing yet"},
                }))],
            },
        )
        .await
        .expect("the delay lands with its write");
    assert_eq!(
        common::task_of(&core, root, "test_remediation_check")
            .await
            .0,
        "delayed"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    let (check, status, result, attempts, kept, _) = checks[0].clone();
    assert_eq!((status.as_str(), result, attempts), ("NEW", None, 1));
    assert_eq!(kept, Some(context));
    let (handler, value): (String, String) =
        sqlx::query_as("SELECT handler, observable_value FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(
        (handler.as_str(), value.as_str()),
        ("fake_vendor", DELIVERY)
    );

    // the next run finds the pending check and records its answer as the next try
    let task = lease_one(&client, "test_remediation_check").await;
    let event = serde_json::json!({
        "source": "Fake Vendor", "event_type": "moved", "timestamp": "2026-11-20T10:05:00Z",
        "description": "Moved", "target": "bob@example.com",
    });
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "later"},
                    "outcome": {"outcome": "found_events", "events": [event]},
                }))],
            },
        )
        .await
        .expect("ends");
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1, "one check for the probe, target and alert");
    let (again, status, result, attempts, kept, events) = checks[0].clone();
    assert_eq!(again, check);
    assert_eq!(
        (status.as_str(), result.as_deref(), attempts),
        ("COMPLETED", Some("CONFIRMED"), 2)
    );
    assert_eq!(
        kept.expect("kept")["event_time"],
        "2026-11-20T10:00:00+00:00",
        "the pending check keeps its own"
    );
    assert_eq!(events.expect("events")[0]["event_type"], "moved");
    let tries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM queue.action_attempts WHERE action_id = $1")
            .bind(check)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts");
    assert_eq!(tries, 2);

    // with the check ended, another root's module queues one of its own, for that root alone
    let other = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({"probe": "fake_vendor"}))],
            },
        )
        .await
        .expect("ends");
    let theirs = checks_of(&core, other).await;
    assert_eq!(theirs.len(), 1);
    assert_ne!(theirs[0].0, check);
    assert_eq!(
        (theirs[0].1.as_str(), theirs[0].3),
        ("NEW", 0),
        "queued, no answer recorded"
    );
    assert_eq!(checks_of(&core, root).await.len(), 1);
}

/// A pool holding the check decides its try: a module's answer then queues nothing new and records
/// nothing.
#[tokio::test]
async fn a_module_s_answer_leaves_a_check_a_pool_holds() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 0.0,
                state: serde_json::Value::Null,
                scan: None,
                writes: vec![check_write(serde_json::json!({"probe": "fake_vendor"}))],
            },
        )
        .await
        .expect("delays");
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                }))],
            },
        )
        .await
        .expect("ends");
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        (checks[0].0, checks[0].1.as_str(), checks[0].3),
        (leased.id, "NEW", 0)
    );
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("the pool's try ends");
    assert_eq!(checks_of(&core, root).await[0].3, 1);
}

/// A `remediation-check` is refused, failing the task with nothing written, from a module that
/// doesn't declare it (403), with a body that doesn't read (400), naming a probe the core hasn't or a
/// handler that isn't a probe (403), with a context past its bound (403), with a rate limit that
/// pauses 0 seconds or less (403), asking twice for one probe (403), or beside a write that can't come
/// with a delay (403).
#[tokio::test]
async fn a_remediation_check_is_refused_as_the_contract_says() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let big = "x".repeat(ace_sdk::writes::MAX_CHECK_CONTEXT_BYTES);
    let probe = |body| check_write(body);
    let skip = |writes| ace_sdk::wire::TaskEnd::Skipped {
        reason: "asked".to_owned(),
        writes,
    };
    let delay = |writes| ace_sdk::wire::TaskEnd::Delay {
        after_seconds: 0.0,
        state: serde_json::Value::Null,
        scan: None,
        writes,
    };
    let refusals = [
        (
            "archive",
            skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": 5}))]),
            400,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(
                serde_json::json!({"probe": "fake_vendor", "context": [1]}),
            )]),
            400,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": "no_such_vendor"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": "test"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(
                serde_json::json!({"probe": "fake_vendor", "context": {"big": big}}),
            )]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": 0},
            }))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": -1.5},
            }))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![
                probe(serde_json::json!({"probe": "fake_vendor"})),
                probe(serde_json::json!({"probe": "fake_vendor"})),
            ]),
            403,
        ),
        (
            "test_remediation_check_and_log",
            delay(vec![
                probe(serde_json::json!({"probe": "fake_vendor"})),
                ace_sdk::writes::WireWrite {
                    write: "smtp-log".to_owned(),
                    body: serde_json::json!({"rows": []}),
                },
            ]),
            403,
        ),
    ];
    for (module, end, expected) in refusals {
        let root = root_of(
            &core,
            ace_results::ObservableKind::EmailDelivery,
            &[DELIVERY],
            module,
        )
        .await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &end).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert!(
            checks_of(&core, root).await.is_empty(),
            "{module}: nothing written"
        );
    }
    // a probe of another type than the task's observable's is refused too
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let refused = client
        .end(
            task.id,
            &skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert!(checks_of(&core, root).await.is_empty());
    // a lease lost before the end writes nothing
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let lost = client
        .as_worker("w2")
        .end(
            task.id,
            &skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert!(checks_of(&core, root).await.is_empty());
}

/// Ticket #69: a module calling the immediate `remediation-check` read learns whether the core
/// queued a check, recorded its outcome, or refused the try because a probe pool holds the lease
/// or the check already ended.
#[tokio::test]
async fn a_remediation_check_read_answers_whether_the_try_was_recorded_and_why() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    // With create_if_missing = false and no check yet, nothing is queued.
    let missing: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("missing check read succeeds"),
    )
    .expect("parses");
    assert_eq!(
        missing,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    // Creating a check with outcome = None queues it with 0 tries and frozen context.
    let context = serde_json::json!({"event_time": "2026-12-10T10:00:00+00:00"});
    let queued: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": context,
                }),
                false,
            )
            .await
            .expect("queue-only read succeeds"),
    )
    .expect("parses");
    assert!(queued.created);
    assert!(!queued.recorded);
    let check = queued.check.expect("a check");
    assert_eq!(check.status, "NEW");
    assert_eq!(check.result, None);
    assert_eq!(check.attempts, 0);
    assert_eq!(check.max_attempts, Some(5));
    assert!(!check.leased);

    // A second call in the same task reuses the pending check, keeps its original context, and
    // records a Pending outcome as try 1.
    let first_try: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "later"},
                    "outcome": {"outcome": "pending", "message": "not seen yet"},
                }),
                false,
            )
            .await
            .expect("first try succeeds"),
    )
    .expect("parses");
    assert!(!first_try.created);
    assert!(first_try.recorded);
    let state = first_try.check.expect("the check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.result, None);
    assert_eq!(state.result_message.as_deref(), Some("not seen yet"));
    assert_eq!(state.attempts, 1);
    assert!(!state.leased);
    assert_eq!(
        checks_of(&core, root).await[0].4,
        Some(context),
        "pending check keeps its original context"
    );

    // TransientError and RateLimited are recorded without spending a try, and RateLimited pauses
    // the handler.
    let transient: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {
                        "outcome": "transient_error",
                        "error": "503",
                        "message": "vendor down",
                    },
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("transient error succeeds"),
    )
    .expect("parses");
    assert!(transient.recorded);
    let state = transient.check.expect("the check");
    assert_eq!((state.status.as_str(), state.attempts), ("NEW", 1));
    assert_eq!(streak_and_wait(&core, check.id).await.0, 1);

    let limited: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {
                        "outcome": "rate_limited",
                        "seconds": 30.0,
                        "message": "429",
                    },
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("rate limit succeeds"),
    )
    .expect("parses");
    assert!(limited.recorded);
    let state = limited.check.expect("the check");
    assert_eq!((state.status.as_str(), state.attempts), ("NEW", 1));
    assert_eq!(state.result_message.as_deref(), Some("429"));
    let paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM queue.action_pauses
                        WHERE kind = 'remediation_check' AND handler = 'fake_vendor'
                          AND paused_until > now())",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads pause");
    assert!(paused, "rate limit pauses the probe");
    // Clear the pause and make the check due so the probe pool can lease it.
    sqlx::query("DELETE FROM queue.action_pauses WHERE handler = 'fake_vendor'")
        .execute(core.test_db.db().pool())
        .await
        .expect("clears pause");
    make_due(&core, check.id).await;

    // A probe pool leases the check: the module's verdict is refused with leased = true.
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!(leased.id, check.id);

    let refused: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "safe verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("refused try still answers 200 with recorded=false"),
    )
    .expect("parses");
    assert!(!refused.created);
    assert!(!refused.recorded);
    let state = refused.check.expect("the leased check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.result, None);
    assert_eq!(state.attempts, 1);
    assert!(state.leased);

    // An expired lease does not block recording: simulate an expired lease, then restore active
    // lease behavior by letting a fresh lease end first.
    sqlx::query(
        "UPDATE queue.actions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(check.id)
    .execute(core.test_db.db().pool())
    .await
    .expect("expires action lease");
    let after_expiry: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "after expired lease"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("expired lease allows recording"),
    )
    .expect("parses");
    assert!(after_expiry.recorded);
    let state = after_expiry.check.expect("the check");
    assert_eq!(state.attempts, 2);
    assert!(!state.leased);

    // Probe leases again and finishes with Pending (try 3), then the module records NotFound (try 4).
    make_due(&core, check.id).await;
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("probe ends");
    let retried: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "safe verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("retry succeeds"),
    )
    .expect("parses");
    assert!(!retried.created);
    assert!(retried.recorded);
    let state = retried.check.expect("the completed check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "COMPLETED");
    assert_eq!(state.result.as_deref(), Some("NOT_FOUND"));
    assert_eq!(state.attempts, 4);
    assert!(!state.leased);

    // A late verdict with create_if_missing = false leaves the ended check alone and queues no
    // second check.
    let late: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "late verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("late read succeeds"),
    )
    .expect("parses");
    assert!(!late.created);
    assert!(!late.recorded);
    let state = late.check.expect("the ended check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "COMPLETED");
    assert_eq!(state.result.as_deref(), Some("NOT_FOUND"));
    assert_eq!(state.attempts, 4);
    assert!(!state.leased);
    assert_eq!(checks_of(&core, root).await.len(), 1);

    // With create_if_missing = true after completion, a new check is queued (matching request_check).
    let fresh: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "create_if_missing": true,
                }),
                false,
            )
            .await
            .expect("fresh check succeeds"),
    )
    .expect("parses");
    assert!(fresh.created);
    assert!(!fresh.recorded);
    let fresh_id = fresh.check.expect("new check").id;
    assert_ne!(fresh_id, check.id);
    assert_eq!(checks_of(&core, root).await.len(), 2);

    // With both a completed check and a newer unfinished check in the same root, both replay
    // (`latest_check`) and `create_if_missing: false` (`record_check_try`) select the unfinished
    // check (`fresh_id`), not the older completed check.
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("replay read succeeds"),
    )
    .expect("parses");
    assert!(!replayed.created);
    assert!(!replayed.recorded);
    let replayed_state = replayed.check.expect("replayed check");

    let on_fresh: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "on fresh"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("retry on fresh check succeeds"),
    )
    .expect("parses");
    assert!(!on_fresh.created);
    let on_fresh_state = on_fresh.check.expect("selected check");
    assert_eq!(
        (
            replayed_state.id,
            replayed_state.status.as_str(),
            on_fresh.recorded,
            on_fresh_state.id,
            on_fresh_state.status.as_str(),
            on_fresh_state.attempts,
        ),
        (fresh_id, "NEW", true, fresh_id, "NEW", 1),
        "replay and create_if_missing=false must pick the active check over the completed one"
    );

    // Another root on the same DELIVERY observable does not see or reuse the first root's pending
    // check: create_if_missing = false and replay return check = None, and create_if_missing = true
    // queues a distinct check attached only to the second root.
    let other_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let other_task = lease_one(&client, "test_remediation_check_read").await;
    let other_missing: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("second root create_if_missing=false succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_missing,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    let other_replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("second root replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, other_root).await.is_empty());

    let other_created: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "create_if_missing": true,
                }),
                false,
            )
            .await
            .expect("second root create_if_missing=true succeeds"),
    )
    .expect("parses");
    assert!(other_created.created);
    assert!(!other_created.recorded);
    let other_check_id = other_created.check.expect("distinct check").id;
    assert_ne!(other_check_id, check.id);
    assert_ne!(other_check_id, fresh_id);
    let other_checks = checks_of(&core, other_root).await;
    assert_eq!(other_checks.len(), 1);
    assert_eq!(other_checks[0].0, other_check_id);
    assert_eq!(
        checks_of(&core, root).await.len(),
        2,
        "second root's check is not attached to the first root"
    );
}

/// Ticket #69 end-to-end: a lookup module calling `TaskContext::read::<RemediationCheck>` delays
/// when a probe pool holds the check's lease and records its verdict once the probe releases it.
#[tokio::test]
async fn a_lookup_module_retries_a_refused_remediation_check_verdict_until_the_probe_releases_it() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let modules = ace_pool::modules::Modules::new().with_lookup(
        ace_pool::modules::Entry::<checks::ReadsACheck>::lookup(None, &ace_sdk::Secrets::new())
            .expect("the module"),
    );
    let run_once = || {
        let client = client.clone();
        let modules = &modules;
        async move {
            let task = lease_one(&client, "test_remediation_check_read").await;
            let dir = tempfile::tempdir().expect("tempdir");
            let outputs = std::sync::Arc::new(
                ace_sdk::LocalFileStore::new(dir.path().join("outputs")).expect("store"),
            );
            let run = ace_pool::modules::Run {
                task: &task,
                input: None,
                email_parts: &[],
                tree_files: None,
                outputs,
                cancel: tokio_util::sync::CancellationToken::new(),
                contained: false,
                reader: Some(std::sync::Arc::new(client.reads())),
                tools: None,
                scan_output: None,
                task_dir: None,
            };
            let end = modules
                .lookup("test_remediation_check_read")
                .expect("module")
                .run(run)
                .await
                .end;
            client.end(task.id, &end).await.expect("ends task");
            end
        }
    };

    // Run 1: queues the check with Pending and delays.
    let end1 = run_once().await;
    assert!(
        matches!(end1, ace_sdk::wire::TaskEnd::Delay { .. }),
        "{end1:?}"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    let check_id = checks[0].0;
    assert_eq!((checks[0].1.as_str(), checks[0].3), ("NEW", 1));

    // Probe leases the check.
    make_due(&core, check_id).await;
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!(leased.id, check_id);

    // Run 2: module sees recorded=false, leased=true and delays to retry.
    let end2 = run_once().await;
    assert!(
        matches!(end2, ace_sdk::wire::TaskEnd::Delay { .. }),
        "{end2:?}"
    );
    assert_eq!(checks_of(&core, root).await[0].3, 1);

    // Probe releases its lease with Pending (try 2).
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("probe ends");

    // Run 3: module retries, records NotFound (try 3), and finishes.
    let end3 = run_once().await;
    assert!(
        matches!(&end3, ace_sdk::wire::TaskEnd::Skipped { reason, .. } if reason == "recorded=true"),
        "{end3:?}"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        (
            checks[0].0,
            checks[0].1.as_str(),
            checks[0].2.as_deref(),
            checks[0].3
        ),
        (check_id, "COMPLETED", Some("NOT_FOUND"), 3)
    );
}

/// The `remediation-check` read obeys the read contract's refusals (401, 409, 400, 403) and
/// validates probe, observable type, context size, event count, and rate-limit pause, writing
/// nothing on any refusal.
#[tokio::test]
async fn a_remediation_check_read_is_refused_as_the_contract_says() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let undeclared_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "archive",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;
    let undeclared = lease_one(&client, "archive").await;

    assert_refusals(
        &core,
        task.id,
        "remediation-check",
        serde_json::json!({"probe": "fake_vendor", "create_if_missing": false}),
        serde_json::json!({"probe": "no_such_vendor"}),
        undeclared.id,
    )
    .await;
    assert!(checks_of(&core, root).await.is_empty());
    assert!(checks_of(&core, undeclared_root).await.is_empty());

    // Fresh task for body and bound refusals.
    let root2 = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task2 = lease_one(&client, "test_remediation_check_read").await;
    let big = "x".repeat(ace_sdk::writes::MAX_CHECK_CONTEXT_BYTES);
    let too_many_events: Vec<serde_json::Value> = (0..=ace_sdk::actions::MAX_EVENTS)
        .map(|i| {
            serde_json::json!({
                "source": "Fake Vendor",
                "event_type": "moved",
                "timestamp": "2026-12-10T10:00:00Z",
                "description": format!("e{i}"),
                "target": "bob@example.com",
            })
        })
        .collect();
    let refusals = [
        (serde_json::json!({"probe": 5}), 400),
        (
            serde_json::json!({"probe": "fake_vendor", "context": [1]}),
            400,
        ),
        (
            serde_json::json!({"probe": "fake_vendor", "unknown": true}),
            400,
        ),
        (serde_json::json!({"probe": "test"}), 403),
        (
            serde_json::json!({"probe": "fake_vendor", "context": {"big": big}}),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "found_events", "events": too_many_events},
            }),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": 0},
            }),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": -1.5},
            }),
            403,
        ),
    ];
    for (body, expected) in refusals {
        let got = status(
            &client
                .read(task2.id, "remediation-check", &body, false)
                .await,
        );
        assert_eq!(got, Some(expected), "{body}");
    }
    assert!(checks_of(&core, root2).await.is_empty());

    // Wrong observable type is refused (403).
    let fqdn_root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_remediation_check_read",
    )
    .await;
    let fqdn_task = lease_one(&client, "test_remediation_check_read").await;
    assert_eq!(
        status(
            &client
                .read(
                    fqdn_task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor"}),
                    false,
                )
                .await
        ),
        Some(403)
    );
    assert!(checks_of(&core, fqdn_root).await.is_empty());

    // A missing root is refused cleanly as ActionError::Invalid rather than a foreign-key error.
    let catalog = ace_core::actions::ActionCatalog::new(&[&FAKE_PROBE]).expect("catalog");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let err = ace_core::actions::record_check_try(
        &mut tx,
        &catalog,
        uuid::Uuid::new_v4(),
        &ace_core::actions::NewCheck {
            handler: "fake_vendor",
            observable_type: "email_delivery",
            observable_value: DELIVERY,
            context: None,
        },
        None,
        true,
    )
    .await
    .expect_err("missing root is refused");
    assert!(
        matches!(err, ace_core::actions::ActionError::Invalid(_)),
        "{err:?}"
    );
    tx.rollback().await.expect("rolls back");
}

/// On `ace task replay` (`/api/admin/v1/tasks/{id}/reads/remediation-check`), validation still
/// runs, but no check is created, updated, or paused; the root's current check state is returned
/// read-only with `created = false` and `recorded = false`.
#[tokio::test]
async fn a_remediation_check_read_skips_mutations_on_replay_and_validates_requests() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    // Without admin token, the replay route returns 401.
    assert_eq!(
        status(
            &client
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor"}),
                    true,
                )
                .await
        ),
        Some(401)
    );

    // Replay with no existing check and create_if_missing = true mutates nothing.
    let empty: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "2026-12-10T10:00:00+00:00"},
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": true,
                }),
                true,
            )
            .await
            .expect("replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        empty,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    // Replay still validates bad bodies (400) and bad probes / bounds (403).
    assert_eq!(
        status(
            &admin
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "no_such_vendor"}),
                    true,
                )
                .await
        ),
        Some(403)
    );
    assert_eq!(
        status(
            &admin
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor", "unknown": 1}),
                    true,
                )
                .await
        ),
        Some(400)
    );

    // Create a real check via the worker route, then replay a RateLimited and a NotFound outcome:
    // neither updates the row, writes an attempt, nor pauses the handler.
    let created: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                false,
            )
            .await
            .expect("creates check"),
    )
    .expect("parses");
    let check_id = created.check.expect("check").id;

    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "rate_limited", "seconds": 60.0, "message": "429"},
                }),
                true,
            )
            .await
            .expect("replay succeeds"),
    )
    .expect("parses");
    assert!(!replayed.created);
    assert!(!replayed.recorded);
    let state = replayed.check.expect("existing check");
    assert_eq!(state.id, check_id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.attempts, 0);
    assert!(!state.leased);
    assert_eq!(tries_on_history(&core, check_id).await, 0);
    let paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM queue.action_pauses WHERE handler = 'fake_vendor')",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads pauses");
    assert!(!paused, "replay must not pause the probe");

    // A second root on the same DELIVERY observable sees check = None on replay rather than the
    // first root's pending check.
    let other_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let other_task = lease_one(&client, "test_remediation_check_read").await;
    let other_replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("second root replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, other_root).await.is_empty());
}

/// Issue #54 lock order: `remediation-check` read locks the root (`FOR KEY SHARE`) before
/// `lock_target`, matching a task end landing a `remediation-check` write in the same root, so the
/// two never deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remediation_check_read_and_a_landing_in_the_same_root_both_commit() {
    let core = check_core().await;
    let db = core.test_db.db();
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    // Also queue a task of `test_remediation_check` on the same root and observable.
    let obs_id: i64 =
        sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1 AND value = $2")
            .bind(root)
            .bind(DELIVERY)
            .fetch_one(db.pool())
            .await
            .expect("reads observable");
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(
        &mut tx,
        root,
        ace_core::tree::ObservableId(obs_id),
        "test_remediation_check",
    )
    .await
    .expect("queues second module");
    tx.commit().await.expect("commits");

    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let read_task = lease_one(&client, "test_remediation_check_read").await;
    let write_task = lease_one(&client, "test_remediation_check").await;

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;

    let write_client = client.clone();
    let write_fut = tokio::spawn(async move {
        write_client
            .end(
                write_task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "asked".to_owned(),
                    writes: vec![check_write(serde_json::json!({
                        "probe": "fake_vendor",
                        "outcome": {"outcome": "pending", "message": "from write"},
                    }))],
                },
            )
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the task end").await;

    let read_client = client.clone();
    let read_fut = tokio::spawn(async move {
        read_client
            .read(
                read_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "from read"},
                }),
                false,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the remediation-check read").await;

    holder.rollback().await.expect("releases root lock");
    // hang guard: both go on once the root's row is released, or Postgres's deadlock detector
    // aborts one within deadlock_timeout; this only stops a lost wake hanging the run
    let (read_res, write_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(read_fut, write_fut)
    })
    .await
    .expect("both end");
    assert_eq!(read_res.expect("doesn't panic"), Ok(()));
    assert_eq!(write_res.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1, "both operated on the single check");
}

/// R1-1: NUL bytes in a `remediation-check` read's `context` and `FoundEvents` are replaced with
/// U+FFFD before Postgres writes JSONB, matching `remediation-check` writes.
#[tokio::test]
async fn a_remediation_check_read_strips_nul_bytes_from_context_and_events() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    let answer: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"sub\0ject": "hello\0world"},
                    "outcome": {
                        "outcome": "found_events",
                        "message": "found\0one",
                        "events": [{
                            "source": "Fake\0Vendor",
                            "event_type": "moved",
                            "timestamp": "2026-12-10T10:00:00Z",
                            "description": "moved\0it",
                            "target": "bob\0@example.com",
                        }],
                    },
                }),
                false,
            )
            .await
            .expect("NUL bytes in remediation-check read are stripped"),
    )
    .expect("parses");
    assert!(answer.created);
    assert!(answer.recorded);
    let check = answer.check.expect("a check");
    assert_eq!(check.status, "COMPLETED");
    assert_eq!(check.result.as_deref(), Some("CONFIRMED"));
    assert_eq!(check.result_message.as_deref(), Some("found\u{fffd}one"));

    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        checks[0].4,
        Some(serde_json::json!({"sub\u{fffd}ject": "hello\u{fffd}world"}))
    );
    let events: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT events FROM queue.actions WHERE id = $1")
            .bind(check.id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads events");
    let events = events.expect("events stored");
    assert_eq!(events[0]["source"], "Fake\u{fffd}Vendor");
    assert_eq!(events[0]["description"], "moved\u{fffd}it");
    assert_eq!(events[0]["target"], "bob\u{fffd}@example.com");
}

/// R1-2: both the worker and admin replay read routes accept a `FoundEvents` body larger than
/// Axum's 2 MiB default, up to `MAX_ACTION_END_BYTES` (8 MiB), matching `end_action`.
#[tokio::test]
async fn a_remediation_check_read_accepts_large_found_events_up_to_action_end_limit() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    let padding = "x".repeat(3000);
    let events: Vec<serde_json::Value> = (0..900)
        .map(|i| {
            serde_json::json!({
                "source": "Fake Vendor",
                "event_type": "moved",
                "timestamp": "2026-12-10T10:00:00Z",
                "description": format!("e{i}-{padding}"),
                "target": "bob@example.com",
            })
        })
        .collect();
    let body = serde_json::json!({
        "probe": "fake_vendor",
        "outcome": {
            "outcome": "found_events",
            "events": events,
            "message": "confirmed",
        },
    });
    let encoded_len = serde_json::to_vec(&body).expect("encodes").len();
    assert!(
        encoded_len > 2 * 1024 * 1024,
        "payload must exceed Axum's 2 MiB default ({encoded_len} bytes)"
    );

    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(task.id, "remediation-check", &body, true)
            .await
            .expect("replay route accepts >2 MiB FoundEvents"),
    )
    .expect("parses");
    assert_eq!(
        replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    let answer: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(task.id, "remediation-check", &body, false)
            .await
            .expect("worker route accepts >2 MiB FoundEvents"),
    )
    .expect("parses");
    assert!(answer.created);
    assert!(answer.recorded);
    let check = answer.check.expect("a check");
    assert_eq!(check.status, "COMPLETED");
    assert_eq!(check.result.as_deref(), Some("CONFIRMED"));
    assert_eq!(checks_of(&core, root).await.len(), 1);
}
