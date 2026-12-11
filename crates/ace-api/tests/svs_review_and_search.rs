use crate::common::*;

/// A person's actions on runs, and a run's alerts (PLAN.md 7.10 batch 7b): ace3's
/// `tests/aceapi_v2/svs/test_review.py` and the `TestAlerts` and `test_review_blockers` cases of
/// `test_run_page_reads.py`.
///
/// test_review.py: `test_review`, `test_review_takes_from_a_confirmed_owner`, `test_bulk_actions`,
/// `test_left_alone_is_a_confirmation`, `test_permissions` (with the sweep's 403s) and
/// `test_a_config_key_is_refused` are below, each named where it starts; `test_comments` came with batch
/// 5b (`svs_run_reads`). TestAlerts: `test_the_alerts`, `test_paging_and_export` and `test_unknown_runs`;
/// `test_an_alert_that_is_gone` has no case, since an attribution goes with its alert here
/// (`svs.attributions.root_id` cascades), so a run never lists an alert that is gone.
pub(crate) async fn svs_review(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let launcher = key(stack, &["svs:run_register"]).await;
    let reader = key(stack, &["svs:run_read"]).await;
    let admin = key(stack, &["svs:admin", "svs:run_read"]).await;
    // a key that belongs to nobody, though it manages runs
    let nobody = key(stack, &["svs:run_manage", "svs:run_read"]).await;
    let (_, reviewer) = session_of(
        stack,
        "svs-reviewer",
        &["svs:run_manage", "svs:run_read", "alert:read"],
    )
    .await;
    let (_, bob) = session_of(stack, "svs-bob", &["svs:run_manage", "svs:run_read"]).await;
    let (l, r, a, k, v, b) = (
        Some(launcher.as_str()),
        Some(reader.as_str()),
        Some(admin.as_str()),
        Some(nobody.as_str()),
        Some(reviewer.as_str()),
        Some(bob.as_str()),
    );
    let timers = Actor::Internal {
        id: Component::new("scheduler:svs_run_timers").expect("a valid name"),
    };
    catalog_test(
        stack,
        51,
        "T1059.005",
        "A reviewed run's test",
        &["windows"],
        "command_prompt",
        false,
    )
    .await;
    let guid = catalog_guid(51);
    const RULE: &str = "22222222-bbbb-4bbb-8bbb-222222222222";
    let run_path = |route: &str, run: &str| route.replace("{run_id}", run);

    // a started run on a host of its own
    let mut hosts = 0;
    let mut started = async |client: &mut Client<'_>| -> String {
        hosts += 1;
        let host = format!("review-{hosts}");
        client
            .json(
                M::POST,
                TEST_HOSTS,
                TEST_HOSTS,
                a,
                Send::Json(json!({"hostname": host, "platform": "windows"})),
                S::CREATED,
            )
            .await;
        let run = client
            .json(
                M::POST,
                RUNS,
                RUNS,
                l,
                Send::Json(json!({
                    "test_guid": guid, "targets": [{"hostname": host}], "launcher": "reviewart",
                })),
                S::CREATED,
            )
            .await;
        let run = run["run_id"].as_str().expect("a run").to_owned();
        client
            .json(
                M::POST,
                RUN_START,
                &RUN_START.replace("{run_id}", &run),
                l,
                Send::Nothing,
                S::OK,
            )
            .await;
        run
    };
    // an alert as the core leaves it: one detection, attributed to the run by `confidence` when given
    let new_alert = async |run: &str,
                           title: &str,
                           signature: Option<&str>,
                           confidence: Option<&str>|
           -> Uuid {
        let alert = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO analysis.roots (id, analysis_mode, description, event_time_source, alerted_at, tags)
             VALUES ($1, 'correlation', $2, 'unset', now(),
                     CASE WHEN $3 THEN '{svs_test}'::text[] ELSE '{}' END)",
        )
        .bind(alert)
        .bind(title)
        .bind(confidence == Some("marker"))
        .execute(db.pool())
        .await
        .expect("an alert");
        sqlx::query(
            "INSERT INTO analysis.detections (root_id, description, signature_uuid, signature_family)
             VALUES ($1, 'hunt hit', $2, 'hunt')",
        )
        .bind(alert)
        .bind(signature)
        .execute(db.pool())
        .await
        .expect("a detection");
        if let Some(confidence) = confidence {
            sqlx::query(
                "INSERT INTO svs.attributions
                     (run_id, root_id, detection_id, confidence, source, actor, event_time,
                      event_time_source)
                 SELECT (SELECT id FROM svs.runs WHERE uuid = $1::uuid), d.root_id, d.id,
                        $3::svs.attribution_confidence, 'router',
                        '{\"kind\": \"internal\", \"id\": \"svs\"}', now(), 'insert_time'
                 FROM analysis.detections d WHERE d.root_id = $2",
            )
            .bind(run)
            .bind(alert)
            .bind(confidence)
            .execute(db.pool())
            .await
            .expect("an attribution");
        }
        alert
    };
    let bulk = |action: &str| format!("/api/svs/v1/runs/bulk/{action}");
    let nowhere = Uuid::new_v4();

    //
    // TestAlerts: a run's alerts
    //
    let run = started(client).await;
    let other = started(client).await;
    new_alert(&other, "another run's", None, Some("marker")).await;
    let marked = new_alert(&run, "<b>marked</b> hit", None, Some("marker")).await;
    let context = new_alert(&run, "context hit", None, Some("context")).await;
    let manual = new_alert(&run, "manual hit", None, None).await;
    let removed = new_alert(&run, "removed hit", None, None).await;
    let on = |route: &str, alert: &Uuid| {
        route
            .replace("{run_id}", &run)
            .replace("{uuid}", &alert.to_string())
    };
    for alert in [&manual, &removed] {
        client
            .json(
                M::POST,
                RUN_ASSOCIATE,
                &on(RUN_ASSOCIATE, alert),
                v,
                Send::Json(json!({})),
                S::OK,
            )
            .await;
    }
    client
        .json(
            M::POST,
            RUN_DISASSOCIATE,
            &on(RUN_DISASSOCIATE, &removed),
            v,
            Send::Json(json!({"reason": "wrong"})),
            S::OK,
        )
        .await;

    // test_the_alerts
    let alerts = run_path(RUN_ALERTS, &run);
    let body = client
        .json(M::GET, RUN_ALERTS, &alerts, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(body["next"], Value::Null);
    let rows = body["alerts"].as_array().expect("alerts");
    // in the order they were first attributed
    assert_eq!(
        rows.iter()
            .map(|row| &row["alert_uuid"])
            .collect::<Vec<_>>(),
        [
            &json!(marked),
            &json!(context),
            &json!(manual),
            &json!(removed)
        ]
    );
    let row = |alert: &Uuid| {
        rows.iter()
            .find(|row| row["alert_uuid"] == json!(alert))
            .expect("its row")
    };
    let m = row(&marked);
    assert_eq!(
        (
            &m["holds"],
            &m["confidence"],
            &m["late"],
            &m["manual"],
            &m["kept"],
            &m["undecided_context"]
        ),
        (
            &json!(true),
            &json!("marker"),
            &json!(false),
            &json!(false),
            &json!(false),
            &json!(false)
        )
    );
    assert_eq!(
        (
            &m["alert"]["id"],
            &m["alert"]["title"],
            &m["alert"]["svs_status"],
            &m["alert"]["svs_runs"],
            &m["alert"]["tags"]
        ),
        (
            &json!(marked),
            &json!("<b>marked</b> hit"),
            &json!("test"),
            &json!([run]),
            &json!(["svs_test"])
        )
    );
    let detections = m["detections"].as_array().expect("detections");
    assert_eq!(detections.len(), 1);
    assert_eq!(
        (
            &detections[0]["description"],
            &detections[0]["attribution"]["confidence"],
            &detections[0]["attribution"]["source"]
        ),
        (&json!("hunt hit"), &json!("marker"), &json!("router"))
    );
    let c = row(&context);
    assert_eq!(
        (
            &c["confidence"],
            &c["undecided_context"],
            &c["alert"]["svs_status"]
        ),
        (&json!("context"), &json!(true), &json!("test?"))
    );
    let h = row(&manual);
    assert_eq!(
        (&h["confidence"], &h["manual"]),
        (&json!("marker"), &json!(true))
    );
    let x = row(&removed);
    assert_eq!(
        (&x["holds"], &x["confidence"], &x["alert"]["svs_status"]),
        (&json!(false), &Value::Null, &Value::Null)
    );
    assert_eq!(x["detections"][0]["attribution"]["removal_reason"], "wrong");
    // the alert list says the same of an alert
    let listed = client
        .json(
            M::GET,
            ONE,
            &ONE.replace("{id}", &marked.to_string()),
            v,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &listed["alert"]["svs_status"],
            &listed["alert"]["svs_runs"],
            &listed["alert"]["tags"]
        ),
        (&json!("test"), &json!([run]), &json!(["svs_test"]))
    );

    client
        .json(
            M::POST,
            RUN_KEEP,
            &on(RUN_KEEP, &context),
            v,
            Send::Nothing,
            S::OK,
        )
        .await;
    let body = client
        .json(M::GET, RUN_ALERTS, &alerts, r, Send::Nothing, S::OK)
        .await;
    let kept = body["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .find(|row| row["alert_uuid"] == json!(context))
        .expect("the context alert")
        .clone();
    assert_eq!(
        (&kept["kept"], &kept["undecided_context"]),
        (&json!(true), &json!(false))
    );

    // test_paging_and_export
    let first = client
        .json(
            M::GET,
            RUN_ALERTS,
            &format!("{alerts}?limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let second = client
        .json(
            M::GET,
            RUN_ALERTS,
            &format!("{alerts}?limit=5&after={}", first["next"]),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let paged: Vec<&Value> = first["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .chain(second["alerts"].as_array().expect("alerts"))
        .map(|row| &row["alert_uuid"])
        .collect();
    assert_eq!(
        paged,
        [
            &json!(marked),
            &json!(context),
            &json!(manual),
            &json!(removed)
        ]
    );
    assert_eq!(second["next"], Value::Null);
    for bad in ["after=junk", "limit=0", "limit=1001"] {
        client
            .json(
                M::GET,
                RUN_ALERTS,
                &format!("{alerts}?{bad}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let export = |format: &str, run: &str| {
        RUN_ALERTS_EXPORT
            .replace("{run_id}", run)
            .replace("{format}", format)
    };
    // the other run's one alert, as NDJSON and as CSV
    let response = client
        .call(
            M::GET,
            RUN_ALERTS_EXPORT,
            &export("ndjson", &other),
            r,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    let text = response.text().await.expect("a body");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert_eq!(
        (&lines[0]["alert"]["title"], &lines[0]["confidence"]),
        (&json!("another run's"), &json!("marker"))
    );
    let response = client
        .call(
            M::GET,
            RUN_ALERTS_EXPORT,
            &export("csv", &other),
            r,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let csv = response.text().await.expect("a body");
    assert_eq!(csv.lines().count(), 2, "a header and the row: {csv}");
    assert!(
        csv.starts_with("alert_uuid,title,disposition,queue,svs_status,holds,"),
        "{csv}"
    );
    // more alerts than this stack's exports hold
    client
        .json(
            M::GET,
            RUN_ALERTS_EXPORT,
            &export("ndjson", &run),
            r,
            Send::Nothing,
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::GET,
            RUN_ALERTS_EXPORT,
            &export("xlsx", &other),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // test_unknown_runs
    for (route, path, status) in [
        (
            RUN_ALERTS,
            run_path(RUN_ALERTS, &nowhere.to_string()),
            S::NOT_FOUND,
        ),
        (
            RUN_ALERTS,
            run_path(RUN_ALERTS, "not-a-uuid"),
            S::BAD_REQUEST,
        ),
        (
            RUN_ALERTS_EXPORT,
            export("csv", &nowhere.to_string()),
            S::NOT_FOUND,
        ),
        (
            RUN_ALERTS_EXPORT,
            export("csv", "not-a-uuid"),
            S::BAD_REQUEST,
        ),
    ] {
        client
            .json(M::GET, route, &path, r, Send::Nothing, status)
            .await;
    }

    //
    // test_review_blockers and test_review
    //
    let reviewed_run = started(client).await;
    let hit = new_alert(&reviewed_run, "a hit", Some(RULE), Some("marker")).await;
    let by_context = new_alert(&reviewed_run, "a context hit", None, Some("context")).await;
    let detail = run_path(RUN, &reviewed_run);
    let review = run_path(RUN_REVIEW, &reviewed_run);
    // a started run can't be reviewed: no blockers to show, and a review is refused for its state
    let seen = client
        .json(M::GET, RUN, &detail, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(seen["review_blockers"], Value::Null);
    let refused = client
        .json(
            M::POST,
            RUN_REVIEW,
            &review,
            v,
            Send::Json(json!({})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(refused["state"], "started");
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.ends_with("is started; review does not apply")),
        "{refused}"
    );

    // test_bulk_actions' end: it needs a reason
    let ended = client
        .json(
            M::POST,
            RUN_BULK_END,
            &bulk("end"),
            v,
            Send::Json(json!({"run_ids": [reviewed_run]})),
            S::OK,
        )
        .await;
    assert!(
        ended["conflicts"][&reviewed_run]
            .as_str()
            .is_some_and(|why| why.contains("needs a reason")),
        "{ended}"
    );
    let ended = client
        .json(
            M::POST,
            RUN_BULK_END,
            &bulk("end"),
            v,
            Send::Json(json!({"run_ids": [reviewed_run], "reason": "nothing more will fire"})),
            S::OK,
        )
        .await;
    assert_eq!(
        ended,
        json!({"done": [reviewed_run], "left_alone": {}, "conflicts": {}, "unknown": []})
    );
    let seen = client
        .json(M::GET, RUN, &detail, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (&seen["state"], &seen["end_reason"]),
        (&json!("ended"), &json!("nothing more will fire"))
    );
    assert_eq!(seen["observation_ends_at"], seen["ended_at"]);
    // what the run page shows is what a review answers
    assert_eq!(
        seen["review_blockers"],
        json!({"stale": false, "candidates": [RULE], "context_alerts": [by_context]})
    );
    let refused = client
        .json(
            M::POST,
            RUN_REVIEW,
            &review,
            v,
            Send::Json(json!({})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(
        (
            &refused["stale"],
            &refused["candidates"],
            &refused["context_alerts"]
        ),
        (&json!(false), &json!([RULE]), &json!([by_context]))
    );
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("1 candidate signature(s) are undecided")
                && e.contains("1 context-only alert(s)")),
        "{refused}"
    );

    client
        .json(
            M::PUT,
            EXPECTATION,
            &EXPECTATION
                .replace("{guid}", &guid.to_string())
                .replace("{platform}", "windows")
                .replace("{signature_uuid}", RULE),
            v,
            Send::Json(json!({"state": "expected"})),
            S::OK,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_KEEP,
            &RUN_KEEP
                .replace("{run_id}", &reviewed_run)
                .replace("{uuid}", &by_context.to_string()),
            v,
            Send::Nothing,
            S::OK,
        )
        .await;
    // the result still names the candidate until the timers recompute it
    let seen = client
        .json(M::GET, RUN, &detail, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        seen["review_blockers"],
        json!({"stale": true, "candidates": [RULE], "context_alerts": []})
    );
    let refused = client
        .json(
            M::POST,
            RUN_REVIEW,
            &review,
            v,
            Send::Json(json!({})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(refused["stale"], true);
    stack
        .service
        .recompute_stale_svs_results(&timers, chrono::Utc::now(), None)
        .await
        .expect("recomputes");
    let seen = client
        .json(M::GET, RUN, &detail, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        seen["review_blockers"],
        json!({"stale": false, "candidates": [], "context_alerts": []})
    );

    // a key that belongs to nobody, a body that isn't one, and ids that aren't
    for (path, token, send, status) in [
        (review.clone(), k, Send::Json(json!({})), S::BAD_REQUEST),
        (
            review.clone(),
            v,
            Send::Json(json!({"surprise": 1})),
            S::BAD_REQUEST,
        ),
        (
            run_path(RUN_REVIEW, "not-a-uuid"),
            v,
            Send::Json(json!({})),
            S::BAD_REQUEST,
        ),
        (
            run_path(RUN_REVIEW, &nowhere.to_string()),
            v,
            Send::Json(json!({})),
            S::NOT_FOUND,
        ),
        (review.clone(), v, too_large(), S::PAYLOAD_TOO_LARGE),
        // test_permissions: reading runs isn't managing them
        (review.clone(), r, Send::Json(json!({})), S::FORBIDDEN),
    ] {
        client
            .json(M::POST, RUN_REVIEW, &path, token, send, status)
            .await;
    }

    let done = client
        .json(
            M::POST,
            RUN_REVIEW,
            &review,
            v,
            Send::Json(json!({})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &done["re_review"],
            &done["counts"],
            &done["alerts_closed"],
            &done["fp_verdicts"]
        ),
        (&json!(false), &json!({"hit": 1}), &json!(2), &json!(0))
    );
    assert_eq!(
        (
            &done["run"]["state"],
            &done["run"]["reviewer"],
            &done["run"]["owner"],
            &done["run"]["review_blockers"]
        ),
        (
            &json!("reviewed"),
            &json!("svs-reviewer"),
            &json!("svs-reviewer"),
            &json!({"stale": false, "candidates": [], "context_alerts": []})
        )
    );
    // the component writes the SIMULATED disposition, and the audit row names the person who reviewed
    let (disposition, by): (Option<String>, Value) = sqlx::query_as(
        "SELECT disposition, dispositioned_by::jsonb FROM analysis.roots WHERE id = $1",
    )
    .bind(hit)
    .fetch_one(db.pool())
    .await
    .expect("the alert");
    assert_eq!(disposition.as_deref(), Some("SIMULATED"));
    assert_eq!(by, json!({"kind": "internal", "id": "svs"}));
    let audited: (String, String, String, Value) = sqlx::query_as(
        "SELECT action, target_kind, target_id, actor::jsonb FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(db.pool())
    .await
    .expect("an audit row");
    assert_eq!(
        (audited.0.as_str(), audited.1.as_str(), audited.2),
        ("review_svs_run", "svs_run", reviewed_run.clone())
    );
    assert_eq!(
        (&audited.3["kind"], &audited.3["name"]),
        (&json!("user"), &json!("svs-reviewer"))
    );
    // a reviewed run is reviewed again
    let again = client
        .json(
            M::POST,
            RUN_REVIEW,
            &review,
            v,
            Send::Json(json!({})),
            S::OK,
        )
        .await;
    assert_eq!(
        (&again["re_review"], &again["alerts_closed"]),
        (&json!(true), &json!(0))
    );

    //
    // test_review_takes_from_a_confirmed_owner
    //
    let bobs = started(client).await;
    let taken = client
        .json(
            M::POST,
            RUN_BULK_TAKE,
            &bulk("take-ownership"),
            b,
            Send::Json(json!({"run_ids": [bobs]})),
            S::OK,
        )
        .await;
    assert_eq!(taken["done"], json!([bobs]));
    client
        .json(
            M::POST,
            RUN_BULK_END,
            &bulk("end"),
            b,
            Send::Json(json!({"run_ids": [bobs], "reason": "done"})),
            S::OK,
        )
        .await;
    let bobs_review = run_path(RUN_REVIEW, &bobs);
    let refused = client
        .json(
            M::POST,
            RUN_REVIEW,
            &bobs_review,
            v,
            Send::Json(json!({})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(refused["owner"], "svs-bob");
    let done = client
        .json(
            M::POST,
            RUN_REVIEW,
            &bobs_review,
            v,
            Send::Json(json!({"confirmed_take_from": "svs-bob"})),
            S::OK,
        )
        .await;
    // the test's expected signature didn't fire in this run
    assert_eq!(
        (&done["run"]["owner"], &done["counts"]),
        (&json!("svs-reviewer"), &json!({"missing": 1}))
    );
    let taking: Vec<Value> = sqlx::query_scalar(
        "SELECT e.details FROM svs.run_events e JOIN svs.runs r ON r.id = e.run_id
         WHERE r.uuid = $1::uuid AND e.kind = 'ownership_taken' ORDER BY e.id",
    )
    .bind(&bobs)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(taking, [json!({"from": null}), json!({"from": "svs-bob"})]);

    //
    // test_bulk_actions and test_left_alone_is_a_confirmation
    //
    let ended_run = started(client).await;
    let closing_alert = new_alert(&ended_run, "a closed run's", None, Some("marker")).await;
    let running = started(client).await;
    client
        .json(
            M::POST,
            RUN_BULK_END,
            &bulk("end"),
            v,
            Send::Json(json!({"run_ids": [ended_run], "reason": "enough"})),
            S::OK,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_BULK_TAKE,
            &bulk("take-ownership"),
            b,
            Send::Json(json!({"run_ids": [running]})),
            S::OK,
        )
        .await;
    let taken = client
        .json(
            M::POST,
            RUN_BULK_TAKE,
            &bulk("take-ownership"),
            v,
            Send::Json(json!({"run_ids": [ended_run, running, nowhere]})),
            S::OK,
        )
        .await;
    let mut left_alone = serde_json::Map::new();
    left_alone.insert(running.clone(), json!("svs-bob"));
    assert_eq!(
        taken,
        json!({
            "done": [ended_run], "left_alone": left_alone, "conflicts": {}, "unknown": [nowhere],
        })
    );
    let audited: (String, Value, Value) = sqlx::query_as(
        "SELECT action, after, actor::jsonb FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(db.pool())
    .await
    .expect("an audit row");
    assert_eq!(
        (audited.0.as_str(), &audited.1, &audited.2["name"]),
        (
            "take_svs_runs",
            &json!({"owner": "svs-reviewer"}),
            &json!("svs-reviewer")
        )
    );
    // what a bulk action leaves alone, sent back as it is, confirms taking those runs
    let canceled = client
        .json(
            M::POST,
            RUN_BULK_CANCEL,
            &bulk("cancel"),
            v,
            Send::Json(json!({
                "run_ids": [running, ended_run], "confirmed_takes": taken["left_alone"],
            })),
            S::OK,
        )
        .await;
    assert_eq!(canceled["done"], json!([running]));
    assert!(
        canceled["conflicts"][&ended_run]
            .as_str()
            .is_some_and(|why| why.contains("is ended; cancel does not apply")),
        "{canceled}"
    );
    let closed = client
        .json(
            M::POST,
            RUN_BULK_CLOSE,
            &bulk("close"),
            v,
            Send::Json(json!({"run_ids": [ended_run, running]})),
            S::OK,
        )
        .await;
    assert_eq!(closed["done"], json!([running]));
    assert!(
        closed["conflicts"][&ended_run]
            .as_str()
            .is_some_and(|why| why.contains("needs a reason")),
        "{closed}"
    );
    let closed = client
        .json(
            M::POST,
            RUN_BULK_CLOSE,
            &bulk("close"),
            v,
            Send::Json(json!({"run_ids": [ended_run], "reason": "a bad run"})),
            S::OK,
        )
        .await;
    assert_eq!(closed["done"], json!([ended_run]));
    let seen = client
        .json(
            M::GET,
            RUN,
            &run_path(RUN, &ended_run),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&seen["state"], &seen["close_reason"], &seen["owner"]),
        (
            &json!("closed"),
            &json!("a bad run"),
            &json!("svs-reviewer")
        )
    );
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(closing_alert)
            .fetch_one(db.pool())
            .await
            .expect("the alert");
    assert_eq!(disposition.as_deref(), Some("SIMULATED"));

    // each bulk action's refusals: test_permissions and test_a_config_key_is_refused among them
    for (route, action) in [
        (RUN_BULK_TAKE, "take-ownership"),
        (RUN_BULK_CANCEL, "cancel"),
        (RUN_BULK_END, "end"),
        (RUN_BULK_CLOSE, "close"),
    ] {
        let one = json!({"run_ids": [ended_run]});
        let many: Vec<String> = (0..501).map(|_| Uuid::new_v4().to_string()).collect();
        for (token, send, status) in [
            (
                v,
                Send::Json(json!({"run_ids": ["not-a-uuid"]})),
                S::BAD_REQUEST,
            ),
            (v, Send::Json(json!({"run_ids": []})), S::BAD_REQUEST),
            (v, Send::Json(json!({"run_ids": many})), S::BAD_REQUEST),
            (v, Send::Json(json!({})), S::BAD_REQUEST),
            (
                v,
                Send::Json(json!({"run_ids": [ended_run], "surprise": 1})),
                S::BAD_REQUEST,
            ),
            (
                v,
                Send::Json(json!({
                    "run_ids": [ended_run], "confirmed_takes": {"not-a-uuid": "svs-bob"},
                })),
                S::BAD_REQUEST,
            ),
            // a key that belongs to nobody: the action records who took it
            (k, Send::Json(one.clone()), S::BAD_REQUEST),
            (r, Send::Json(one.clone()), S::FORBIDDEN),
            (v, too_large(), S::PAYLOAD_TOO_LARGE),
        ] {
            let body = client
                .json(M::POST, route, &bulk(action), token, send, status)
                .await;
            if token == k {
                assert!(
                    body["error"]
                        .as_str()
                        .is_some_and(|e| e.contains("records who took it")),
                    "{route}: {body}"
                );
            }
        }
    }
    for (route, action) in [(RUN_BULK_END, "end"), (RUN_BULK_CLOSE, "close")] {
        client
            .json(
                M::POST,
                route,
                &bulk(action),
                v,
                Send::Json(json!({"run_ids": [ended_run], "reason": "x".repeat(4097)})),
                S::BAD_REQUEST,
            )
            .await;
    }
}

/// ace3's `tests/aceapi_v2/svs/test_alert_svs.py` (`test_what_svs_makes_of_an_alert`, `test_disassociate`,
/// `test_not_a_test`, `test_errors`) and `test_association.py` (`test_associate_and_disassociate`,
/// `test_keep_and_not_a_test`, `test_errors`), with every status the routes document.
/// `test_permissions` is the sweep's; `test_a_config_key_is_refused` has no case, since a key that belongs
/// to nobody is an actor here; `test_the_feed_and_exports` and `test_the_feed_waits_for_rows_to_settle` are
/// batch 6's attribution feed.
pub(crate) async fn svs_association(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let launcher = key(stack, &["svs:run_register"]).await;
    let manager = key(stack, &["svs:run_manage"]).await;
    let analyst = key(stack, &["alert:read", "alert:write"]).await;
    let admin = key(stack, &["svs:admin", "svs:run_read"]).await;
    let (l, m, n, a) = (
        Some(launcher.as_str()),
        Some(manager.as_str()),
        Some(analyst.as_str()),
        Some(admin.as_str()),
    );
    catalog_test(
        stack,
        41,
        "T1059.003",
        "An associated run's test",
        &["windows"],
        "command_prompt",
        false,
    )
    .await;
    let guid = catalog_guid(41);
    let mut runs = Vec::new();
    for host in ["assoc-1", "assoc-2"] {
        client
            .json(
                M::POST,
                TEST_HOSTS,
                TEST_HOSTS,
                a,
                Send::Json(json!({"hostname": host, "platform": "windows"})),
                S::CREATED,
            )
            .await;
        let run = client
            .json(
                M::POST,
                RUNS,
                RUNS,
                l,
                Send::Json(json!({
                    "test_guid": guid, "targets": [{"hostname": host}], "launcher": "assocart",
                })),
                S::CREATED,
            )
            .await;
        runs.push(run["run_id"].as_str().expect("a run").to_owned());
    }
    let (run, created) = (runs[0].clone(), runs[1].clone());
    client
        .json(
            M::POST,
            RUN_START,
            &RUN_START.replace("{run_id}", &run),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;

    // alerts as the core leaves them: one nothing holds, one with no detections, and two the run holds by
    // context, which the marker router sent to the test queue
    let new_alert = async |detections: i64, context: bool| -> Uuid {
        let alert = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO analysis.roots (id, analysis_mode, description, event_time_source, alerted_at)
             VALUES ($1, 'correlation', 'an associated alert', 'unset', now())",
        )
        .bind(alert)
        .execute(db.pool())
        .await
        .expect("an alert");
        for d in 0..detections {
            sqlx::query(
                "INSERT INTO analysis.detections (root_id, description) VALUES ($1, 'detection ' || $2)",
            )
            .bind(alert)
            .bind(d.to_string())
            .execute(db.pool())
            .await
            .expect("a detection");
        }
        if context {
            sqlx::query(
                "INSERT INTO svs.attributions
                     (run_id, root_id, detection_id, confidence, source, actor, event_time,
                      event_time_source)
                 SELECT (SELECT id FROM svs.runs WHERE uuid = $1::uuid), d.root_id, d.id, 'context',
                        'router', '{\"kind\": \"internal\", \"id\": \"svs\"}', now(), 'insert_time'
                 FROM analysis.detections d WHERE d.root_id = $2",
            )
            .bind(&run)
            .bind(alert)
            .execute(db.pool())
            .await
            .expect("an attribution");
            sqlx::query("UPDATE analysis.roots SET queue = 'svs' WHERE id = $1")
                .bind(alert)
                .execute(db.pool())
                .await
                .expect("its queue");
            sqlx::query(
                "INSERT INTO analysis.queue_changes
                     (root_id, from_queue, to_queue, reason, router, moved_by)
                 VALUES ($1, 'default', 'svs', 'attributed', 'svs_marker',
                         '{\"kind\": \"internal\", \"id\": \"alert_routing\"}')",
            )
            .bind(alert)
            .execute(db.pool())
            .await
            .expect("its move");
        }
        alert
    };
    let free = new_alert(1, false).await;
    let bare = new_alert(0, false).await;
    let kept = new_alert(1, true).await;
    let context = new_alert(1, true).await;
    let nowhere = Uuid::new_v4();
    let svs = |alert: &dyn std::fmt::Display| ALERT_SVS.replace("{id}", &alert.to_string());
    let on = |route: &str, run: &dyn std::fmt::Display, alert: &dyn std::fmt::Display| {
        route
            .replace("{run_id}", &run.to_string())
            .replace("{uuid}", &alert.to_string())
    };

    // test_what_svs_makes_of_an_alert
    let nothing = client
        .json(M::GET, ALERT_SVS, &svs(&free), n, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        nothing,
        json!({"status": null, "runs": [], "detections": {}, "mismatches": []})
    );
    let held = client
        .json(M::GET, ALERT_SVS, &svs(&context), n, Send::Nothing, S::OK)
        .await;
    assert_eq!(held["status"], "test?");
    assert_eq!(
        (
            &held["runs"][0]["uuid"],
            &held["runs"][0]["state"],
            &held["runs"][0]["test_name"]
        ),
        (
            &json!(run),
            &json!("started"),
            &json!("An associated run's test")
        )
    );
    assert_eq!(held["detections"].as_object().map(|d| d.len()), Some(1));
    client
        .json(
            M::GET,
            ALERT_SVS,
            &svs(&nowhere),
            n,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            ALERT_SVS,
            &svs(&"nope"),
            n,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // test_associate_and_disassociate
    let associated = client
        .json(
            M::POST,
            RUN_ASSOCIATE,
            &on(RUN_ASSOCIATE, &run, &free),
            m,
            Send::Json(json!({"reason": "seen on the console"})),
            S::OK,
        )
        .await;
    assert_eq!(
        associated,
        json!({
            "alert_uuid": free, "svs_status": "test", "queue": "svs", "moved": true,
            "reopened": false,
        })
    );
    let audited: (String, String, String, Value) = sqlx::query_as(
        "SELECT action, target_kind, target_id, actor::jsonb FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(db.pool())
    .await
    .expect("an audit row");
    assert_eq!(
        (audited.0.as_str(), audited.1.as_str(), audited.2),
        ("change_svs_association", "root", free.to_string())
    );
    assert_eq!(audited.3["kind"], "api_key");
    for (route, path, body, status) in [
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &"nope", &free),
            json!({}),
            S::BAD_REQUEST,
        ),
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &run, &"nope"),
            json!({}),
            S::BAD_REQUEST,
        ),
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &run, &free),
            json!({"surprise": 1}),
            S::BAD_REQUEST,
        ),
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &run, &free),
            json!({"reason": "x".repeat(513)}),
            S::BAD_REQUEST,
        ),
        // an alert with no detections has nothing to attribute
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &run, &bare),
            json!({}),
            S::BAD_REQUEST,
        ),
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &nowhere, &free),
            json!({}),
            S::NOT_FOUND,
        ),
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &run, &nowhere),
            json!({}),
            S::NOT_FOUND,
        ),
        // a run that never started
        (
            RUN_ASSOCIATE,
            on(RUN_ASSOCIATE, &created, &free),
            json!({}),
            S::CONFLICT,
        ),
        (
            RUN_DISASSOCIATE,
            on(RUN_DISASSOCIATE, &"nope", &free),
            json!({}),
            S::BAD_REQUEST,
        ),
        (
            RUN_DISASSOCIATE,
            on(RUN_DISASSOCIATE, &run, &free),
            json!({"surprise": 1}),
            S::BAD_REQUEST,
        ),
        (
            RUN_DISASSOCIATE,
            on(RUN_DISASSOCIATE, &nowhere, &free),
            json!({}),
            S::NOT_FOUND,
        ),
        // the run doesn't hold it
        (
            RUN_DISASSOCIATE,
            on(RUN_DISASSOCIATE, &created, &free),
            json!({}),
            S::CONFLICT,
        ),
    ] {
        client
            .json(M::POST, route, &path, m, Send::Json(body), status)
            .await;
    }
    for route in [RUN_ASSOCIATE, RUN_DISASSOCIATE] {
        client
            .json(
                M::POST,
                route,
                &on(route, &run, &free),
                m,
                too_large(),
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
    }

    // test_keep_and_not_a_test
    let keep = client
        .json(
            M::POST,
            RUN_KEEP,
            &on(RUN_KEEP, &run, &kept),
            m,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&keep["svs_status"], &keep["moved"]),
        (&json!("test?"), &json!(false))
    );
    for (route, path, status) in [
        // a person's association is more than context: nothing to keep, and not a test doesn't apply
        (RUN_KEEP, on(RUN_KEEP, &run, &free), S::CONFLICT),
        (RUN_KEEP, on(RUN_KEEP, &"nope", &free), S::BAD_REQUEST),
        (RUN_KEEP, on(RUN_KEEP, &run, &nowhere), S::NOT_FOUND),
        (RUN_NOT_A_TEST, on(RUN_NOT_A_TEST, &run, &free), S::CONFLICT),
        (
            RUN_NOT_A_TEST,
            on(RUN_NOT_A_TEST, &run, &"nope"),
            S::BAD_REQUEST,
        ),
        (
            RUN_NOT_A_TEST,
            on(RUN_NOT_A_TEST, &nowhere, &kept),
            S::NOT_FOUND,
        ),
    ] {
        client
            .json(M::POST, route, &path, m, Send::Nothing, status)
            .await;
    }
    let rejected = client
        .json(
            M::POST,
            RUN_NOT_A_TEST,
            &on(RUN_NOT_A_TEST, &run, &kept),
            m,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        rejected,
        json!({
            "alert_uuid": kept, "svs_status": null, "queue": "default", "moved": true,
            "reopened": false,
        })
    );
    let disassociated = client
        .json(
            M::POST,
            RUN_DISASSOCIATE,
            &on(RUN_DISASSOCIATE, &run, &free),
            m,
            Send::Json(json!({})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &disassociated["svs_status"],
            &disassociated["queue"],
            &disassociated["moved"]
        ),
        (&Value::Null, &json!("default"), &json!(true))
    );

    // test_alert_svs.py's test_not_a_test, test_disassociate and test_errors: from the alert's side
    let not_a_test =
        |alert: &dyn std::fmt::Display| ALERT_NOT_A_TEST.replace("{id}", &alert.to_string());
    let release = |alert: &dyn std::fmt::Display| ALERT_RELEASE.replace("{id}", &alert.to_string());
    let rejected = client
        .json(
            M::POST,
            ALERT_NOT_A_TEST,
            &not_a_test(&context),
            n,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        rejected,
        json!({
            "alert_uuid": context, "runs": [run], "svs_status": null, "queue": "default",
            "moved": true, "reopened": false,
        })
    );
    for (path, status) in [
        (not_a_test(&context), S::CONFLICT),
        (not_a_test(&"nope"), S::BAD_REQUEST),
        (not_a_test(&nowhere), S::NOT_FOUND),
    ] {
        client
            .json(M::POST, ALERT_NOT_A_TEST, &path, n, Send::Nothing, status)
            .await;
    }
    client
        .json(
            M::POST,
            RUN_ASSOCIATE,
            &on(RUN_ASSOCIATE, &run, &free),
            m,
            Send::Json(json!({})),
            S::OK,
        )
        .await;
    let released = client
        .json(
            M::POST,
            ALERT_RELEASE,
            &release(&free),
            n,
            Send::Json(json!({"reason": "a real attack"})),
            S::OK,
        )
        .await;
    assert_eq!(
        released,
        json!({
            "alert_uuid": free, "runs": [run], "svs_status": null, "queue": "default",
            "moved": true, "reopened": false,
        })
    );
    for (path, body, status) in [
        (release(&free), json!({}), S::CONFLICT),
        (release(&"nope"), json!({}), S::BAD_REQUEST),
        (release(&free), json!({"surprise": 1}), S::BAD_REQUEST),
        (release(&nowhere), json!({}), S::NOT_FOUND),
    ] {
        client
            .json(M::POST, ALERT_RELEASE, &path, n, Send::Json(body), status)
            .await;
    }
    client
        .json(
            M::POST,
            ALERT_RELEASE,
            &release(&free),
            n,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    // the alert's routes don't take the run's permission, nor the run's the alert's
    client
        .json(
            M::POST,
            ALERT_RELEASE,
            &release(&free),
            m,
            Send::Json(json!({})),
            S::FORBIDDEN,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_KEEP,
            &on(RUN_KEEP, &run, &free),
            n,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
}

/// ace3's `search` router (PLAN.md 7.11): `tests/aceapi_v2/search/test_router.py`'s cases, each named
/// where it's asserted. Its `test_requires_auth` is `refuses_without_a_credential_or_a_permission`'s, and
/// `TestNodeScoping` has no counterpart: ace-rs has one node. The index behind the stack finds a text in
/// the alerts' titles (`TitleIndex`); the real one is `ace-search`'s to test.
pub(crate) async fn search_router(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let reader = key(stack, &["alert:read"]).await;
    let r = Some(reader.as_str());
    let hostile = "<script>alert(1)</script> docusign invoice";
    let first = alert(stack, hostile, &[(ObservableKind::Ipv4, "10.77.30.40")]).await;
    let second = alert(
        stack,
        "docusign reminder",
        &[(ObservableKind::Ipv4, "10.77.30.41")],
    )
    .await;
    let test_run = alert(
        stack,
        "docusign test run",
        &[(ObservableKind::Ipv4, "10.77.30.40")],
    )
    .await;
    sqlx::query("UPDATE analysis.roots SET queue = 'svs' WHERE id = $1")
        .bind(test_run)
        .execute(stack.test_db.db().pool())
        .await
        .expect("moved");
    let ids = |body: &Value| -> Vec<String> {
        body["results"]
            .as_array()
            .expect("results")
            .iter()
            .map(|result| result["alert"]["id"].as_str().expect("an id").to_owned())
            .collect()
    };

    // test_requires_alert_read
    let other = key(stack, &["monitoring:read"]).await;
    for (route, body) in [
        (SEARCH_ALERTS, json!({"query": "docusign"})),
        (SEARCH_SIMILAR, json!({"alert_uuid": first})),
    ] {
        let refused = client
            .json(
                M::POST,
                route,
                route,
                Some(other.as_str()),
                Send::Json(body),
                S::FORBIDDEN,
            )
            .await;
        assert_eq!(refused["error"], "this needs alert:read");
    }

    // test_response_shape_and_filter_translation, test_left_out_by_default_and_counted
    let found = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign"})),
            S::OK,
        )
        .await;
    assert_eq!(ids(&found), vec![first.to_string(), second.to_string()]);
    assert_eq!(found["query"], "docusign");
    assert_eq!(
        (
            found["total"].as_u64(),
            found["offset"].as_u64(),
            found["limit"].as_u64()
        ),
        (Some(2), Some(0), Some(20))
    );
    assert_eq!(found["lanes_used"], json!(["semantic"]));
    assert_eq!(found["excluded_test_alerts"], 1);
    assert_eq!(found["errors"], json!([]));
    assert_eq!(found["warnings"], json!([]));
    assert_eq!(found["hint"], Value::Null);
    assert!(found["timings_ms"]["semantic"].is_u64());
    let result = &found["results"][0];
    assert_eq!(
        (result["rank"].as_u64(), &result["tier"], &result["lanes"]),
        (Some(1), &json!("strong"), &json!(["semantic"]))
    );
    assert!(result["score"].as_f64().expect("a score") > 0.0);
    // the alert is the alert list's own body, its title as it was stored
    assert_eq!(result["alert"]["title"], hostile, "as it was stored");
    assert_eq!(result["alert"]["queue"], "default");
    assert_eq!(result["alert"]["disposition"], Value::Null);
    assert_eq!(
        result["hits"],
        json!([{"lane": "semantic", "kind": "alert", "title": hostile, "text": hostile, "score": 0.9}])
    );
    // an exact term's matches come first, with the term's own hit
    let exact = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign ipv4:10.77.30.41", "limit": 1})),
            S::OK,
        )
        .await;
    assert_eq!(
        (ids(&exact), exact["total"].as_u64()),
        (vec![second.to_string()], Some(2))
    );
    assert_eq!(exact["results"][0]["tier"], "exact");
    assert_eq!(exact["results"][0]["lanes"], json!(["lexical", "semantic"]));
    assert_eq!(
        exact["results"][0]["hits"][0],
        json!({"lane": "lexical", "kind": "observable", "title": "ipv4", "text": "10.77.30.41", "score": 1.0})
    );
    assert_eq!(exact["lanes_used"], json!(["lexical", "semantic"]));
    let page = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign", "limit": 1, "offset": 1, "include_hits": false, "lanes": ["semantic"]})),
            S::OK,
        )
        .await;
    assert_eq!(
        (ids(&page), page["results"][0]["rank"].as_u64()),
        (vec![second.to_string()], Some(2))
    );
    assert_eq!(page["results"][0]["hits"], json!([]));
    // a bare indicator comes back with how to name it
    let hinted = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "10.77.30.40"})),
            S::OK,
        )
        .await;
    assert!(
        hinted["hint"]
            .as_str()
            .expect("a hint")
            .contains("ipv4:10.77.30.40")
    );

    // test_include_test_alerts, and a queue named either way
    let included = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign", "include_test_alerts": true})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            included["total"].as_u64(),
            &included["excluded_test_alerts"]
        ),
        (Some(3), &Value::Null)
    );
    let queued = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign", "filters": {"queues": ["svs"]}})),
            S::OK,
        )
        .await;
    assert_eq!(
        (ids(&queued), &queued["excluded_test_alerts"]),
        (vec![test_run.to_string()], &Value::Null)
    );

    // test_filters_alone_are_enough: a listing, newest first, every tier null
    let listed = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(
                json!({"filters": {"observables": [{"type": "ipv4", "value": "10.77.30.40"}]}}),
            ),
            S::OK,
        )
        .await;
    assert_eq!(ids(&listed), vec![first.to_string()]);
    assert_eq!(
        (
            &listed["results"][0]["tier"],
            &listed["lanes_used"],
            listed["excluded_test_alerts"].as_u64()
        ),
        (&Value::Null, &json!([]), Some(1))
    );
    // each typed filter is one of the alert screen's
    // the stack holds other routers' alerts, so each is narrowed to these by their titles
    let titled = json!([{"name": "Description", "values": ["docusign"]}]);
    for (filters, expected) in [
        (
            json!({"dispositions": ["OPEN"], "queues": ["default"], "exclude_alert_uuids": [first], "filters": titled}),
            vec![second],
        ),
        (
            json!({"filters": [{"name": "Description", "values": ["docusign reminder"]}]}),
            vec![second],
        ),
        (
            json!({"insert_date_start": "2020-01-01T00:00:00Z", "queues": ["svs"], "filters": titled}),
            vec![test_run],
        ),
        (
            json!({"insert_date_end": "2020-01-01T00:00:00+00:00", "queues": ["svs"], "filters": titled}),
            vec![],
        ),
        (
            json!({"tags": ["nothing-has-this"], "queues": ["default"]}),
            vec![],
        ),
    ] {
        let listed = client
            .json(
                M::POST,
                SEARCH_ALERTS,
                SEARCH_ALERTS,
                r,
                Send::Json(json!({"filters": filters})),
                S::OK,
            )
            .await;
        let expected: Vec<String> = expected.iter().map(Uuid::to_string).collect();
        assert_eq!(ids(&listed), expected, "{filters}");
    }
    // test_detection_points_filter
    let signature = "4c3c8330-545d-4673-9a7c-7bd4597d00aa";
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, description, signature_uuid, signature_version, signature_family)
         SELECT $1, min(id), 'a rule matched', $2, 'v1', 'yara' FROM analysis.observables WHERE root_id = $1",
    )
    .bind(second)
    .bind(signature)
    .execute(stack.test_db.db().pool())
    .await
    .expect("a detection");
    for (points, expected) in [
        (json!([signature]), vec![second.to_string()]),
        (json!([format!("{signature}:v1")]), vec![second.to_string()]),
        (json!([format!("{signature}:v2")]), vec![]),
    ] {
        let listed = client
            .json(
                M::POST,
                SEARCH_ALERTS,
                SEARCH_ALERTS,
                r,
                Send::Json(json!({"filters": {"detection_points": points}})),
                S::OK,
            )
            .await;
        assert_eq!(ids(&listed), expected);
    }

    // test_query_language_errors_are_returned: 200, with nothing searched
    let wrong = client
        .json(
            M::POST,
            SEARCH_ALERTS,
            SEARCH_ALERTS,
            r,
            Send::Json(json!({"query": "docusign alert_date:-7dd"})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            wrong["total"].as_u64(),
            wrong["results"].as_array().map(Vec::len)
        ),
        (Some(0), Some(0))
    );
    assert_eq!(wrong["errors"].as_array().map(Vec::len), Some(1));

    // test_validation, test_detection_points_filter_rejects_a_bad_value,
    // test_observable_filter_rejects_an_impossible_value: 400 where ace3 answers 422
    for (body, status) in [
        (Send::Json(json!({})), S::BAD_REQUEST),
        (Send::Json(json!({"query": "   "})), S::BAD_REQUEST),
        (
            Send::Json(json!({"query": "x", "limit": 0})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "limit": 101})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "offset": -1})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "lanes": []})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "lanes": ["psychic"]})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "tz": "Mars/Olympus"})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x".repeat(2001)})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "bogus": 1})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"query": "x", "filters": {"alert_types": ["mailbox"]}})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"filters": {"detection_points": ["not-a-uuid"]}})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(
                json!({"filters": {"observables": [{"type": "file", "value": "not-a-hash"}]}}),
            ),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"filters": {"observables": [{"type": "made_up", "value": "x"}]}})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(
                json!({"filters": {"filters": [{"name": "No Such Filter", "values": ["x"]}]}}),
            ),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"filters": {"filters": "not a list"}})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"filters": {"insert_date_start": "2026-01-01T00:00:00"}})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"filters": {"queues": ["default"]}, "offset": 10001})),
            S::BAD_REQUEST,
        ),
        (too_large(), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::POST, SEARCH_ALERTS, SEARCH_ALERTS, r, body, status)
            .await;
    }

    // TestSimilarAlerts: test_similar, with the test alerts left out and counted (TestTestAlerts' test_similar)
    let similar = client
        .json(
            M::POST,
            SEARCH_SIMILAR,
            SEARCH_SIMILAR,
            r,
            Send::Json(json!({"alert_uuid": second})),
            S::OK,
        )
        .await;
    assert_eq!(
        ids(&similar),
        Vec::<String>::new(),
        "only the test run shares its first word"
    );
    assert_eq!(similar["excluded_test_alerts"], 1);
    assert_eq!(similar["query"], format!("similar:{second}"));
    assert_eq!(similar["limit"], 10);
    let similar = client
        .json(
            M::POST,
            SEARCH_SIMILAR,
            SEARCH_SIMILAR,
            r,
            Send::Json(json!({"alert_uuid": second, "include_test_alerts": true, "limit": 5})),
            S::OK,
        )
        .await;
    assert_eq!(ids(&similar), vec![test_run.to_string()]);
    assert_eq!(similar["results"][0]["tier"], "strong");
    assert_eq!(similar["lanes_used"], json!(["semantic"]));
    // test_invalid_and_missing_alert
    client
        .json(
            M::POST,
            SEARCH_SIMILAR,
            SEARCH_SIMILAR,
            r,
            Send::Json(json!({"alert_uuid": Uuid::new_v4()})),
            S::NOT_FOUND,
        )
        .await;
    for (body, status) in [
        (
            Send::Json(json!({"alert_uuid": "not-a-uuid"})),
            S::BAD_REQUEST,
        ),
        (Send::Json(json!({})), S::BAD_REQUEST),
        (
            Send::Json(json!({"alert_uuid": second, "limit": 51})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(json!({"alert_uuid": second, "tz": "Mars/Olympus"})),
            S::BAD_REQUEST,
        ),
        (
            Send::Json(
                json!({"alert_uuid": second, "filters": {"filters": [{"name": "No Such Filter", "values": ["x"]}]}}),
            ),
            S::BAD_REQUEST,
        ),
        (too_large(), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::POST, SEARCH_SIMILAR, SEARCH_SIMILAR, r, body, status)
            .await;
    }
    // neither route writes anything
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM service.audit WHERE action LIKE '%search%' OR action LIKE '%similar%'",
    )
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("counts");
    assert_eq!(audited, 0);
}
