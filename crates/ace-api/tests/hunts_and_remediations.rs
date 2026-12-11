use crate::common::*;

/// A Splunk hunt of the test's own, as a compiled package's assets.
fn hunt_package(rule: &str) -> Value {
    json!({
        "version": 2,
        "target": "hunts/splunk/case.yaml",
        "package_root": "/home/someone/signatures",
        "assets": [
            {"kind": "yaml", "path": "hunts/splunk/case.yaml", "content": rule},
            {"kind": "query", "path": "hunts/splunk/case.spl", "content": "index=auth action=failure"},
        ],
    })
}

const HUNT_RULE: &str = "rule:
  uuid: 00000000-0000-0000-0000-0000000000a1
  name: \"{{ user }} failed\"
  type: splunk
  enabled: true
  description: a hunt for the router's test
  alert_type: hunter - splunk
  frequency: \"00:10:00\"
  time_range: \"00:10:00\"
  full_coverage: false
  use_index_time: false
  search: __pkg__/hunts/splunk/case.spl
  observable_mapping:
    - field: user
      type: user
";

/// ace3's `hunt` router and the loaded hunts (PLAN.md 6.4).
pub(crate) async fn hunts_router(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let reader = key(stack, &["hunt:read"]).await;
    let r = Some(reader.as_str());
    let writer = key(stack, &["hunt:write"]).await;
    let w = Some(writer.as_str());

    sqlx::query(
        "INSERT INTO hunts.hunts (type, path, name, uuid, enabled, frequency, error, loaded_at) VALUES
         ('splunk', 'hunts/splunk/a.yaml', '<b>a</b>', 'uuid-a', true, '00:10:00', NULL, now()),
         ('splunk', 'hunts/splunk/b.yaml', NULL, NULL, NULL, NULL, 'ValueError: nope', now())",
    )
    .execute(db.pool())
    .await
    .expect("hunts");
    sqlx::query(
        "INSERT INTO hunts.state (type, name, last_executed_time, last_end_time, last_alert_times)
         VALUES ('splunk', '<b>a</b>', '2026-11-01T12:00:00Z', '2026-11-01T12:00:00Z', '{\"10.1.1.1\": \"2026-11-01T12:00:00Z\"}')",
    )
    .execute(db.pool())
    .await
    .expect("state");

    let listed = client
        .json(M::GET, HUNTS, HUNTS, r, Send::Nothing, S::OK)
        .await;
    let hunts = listed["hunts"].as_array().expect("hunts");
    assert_eq!(hunts.len(), 2);
    assert_eq!(hunts[0]["name"], "<b>a</b>", "as the hunt names itself");
    assert_eq!(hunts[0]["state"]["last_end_time"], "2026-11-01T12:00:00Z");
    assert_eq!(
        hunts[0]["state"]["last_alert_times"]["10.1.1.1"],
        "2026-11-01T12:00:00Z"
    );
    assert_eq!(hunts[1]["error"], "ValueError: nope");
    assert_eq!(hunts[1]["state"], Value::Null);
    let one = client
        .json(
            M::GET,
            HUNT,
            &HUNT.replace("{uuid}", "uuid-a"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["path"], "hunts/splunk/a.yaml");
    client
        .json(
            M::GET,
            HUNT,
            &HUNT.replace("{uuid}", "no-such"),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    // the hits a hunt dropped (PLAN.md 6.5), newest first, a page at a time
    sqlx::query(
        "INSERT INTO hunts.suppressions
             (type, name, uuid, reason, key, group_value, description, event_time, events,
              window_start, window_end, cause_root, search_start, search_end, decided_at)
         VALUES
             ('splunk', '<b>a</b>', 'uuid-a', 'duplicate', 'uuid-a:alice', NULL, '<script>alice</script>',
              '2026-11-01T11:59:00Z', 1, '2026-11-01T11:00:00Z', '2026-11-01T15:00:00Z',
              '00000000-0000-0000-0000-0000000000c1', '2026-11-01T11:50:00Z', '2026-11-01T12:00:00Z',
              '2026-11-01T12:00:00Z'),
             ('splunk', '<b>a</b>', 'uuid-a', 'group', '10.1.1.1', '\"10.1.1.1\"', 'a: 10.1.1.1',
              '2026-11-01T12:05:00Z', 3, '2026-11-01T12:00:00Z', '2026-11-01T13:00:00Z', NULL,
              '2026-11-01T12:00:00Z', '2026-11-01T12:10:00Z', '2026-11-01T12:10:00Z')",
    )
    .execute(db.pool())
    .await
    .expect("suppressions");
    let path = SUPPRESSIONS.replace("{uuid}", "uuid-a");
    let page = client
        .json(
            M::GET,
            SUPPRESSIONS,
            &format!("{path}?limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let rows = page["suppressions"].as_array().expect("suppressions");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["reason"], "group");
    assert_eq!(rows[0]["group_value"], "10.1.1.1");
    assert_eq!(rows[0]["events"], 3);
    assert_eq!(rows[0]["window_end"], "2026-11-01T13:00:00Z");
    assert_eq!(rows[0]["cause_root"], Value::Null);
    let next = page["next"].as_i64().expect("another page");
    let page = client
        .json(
            M::GET,
            SUPPRESSIONS,
            &format!("{path}?limit=1&after={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let rows = page["suppressions"].as_array().expect("suppressions");
    assert_eq!(rows[0]["reason"], "duplicate");
    assert_eq!(rows[0]["key"], "uuid-a:alice");
    assert_eq!(rows[0]["description"], "<script>alice</script>", "as data");
    assert_eq!(
        rows[0]["cause_root"],
        "00000000-0000-0000-0000-0000000000c1"
    );
    assert_eq!(page["next"], Value::Null);
    for query in ["?limit=0", "?limit=501", "?after=999999", "?limit=x"] {
        client
            .json(
                M::GET,
                SUPPRESSIONS,
                &format!("{path}{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::GET,
            SUPPRESSIONS,
            &SUPPRESSIONS.replace("{uuid}", "no-such"),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::GET, SUPPRESSIONS, &path, w, Send::Nothing, S::FORBIDDEN)
        .await;

    // a reader can't validate, and a validator can't list
    client
        .json(
            M::POST,
            VALIDATE,
            VALIDATE,
            r,
            good_body(VALIDATE),
            S::FORBIDDEN,
        )
        .await;
    client
        .json(M::GET, HUNTS, HUNTS, w, Send::Nothing, S::FORBIDDEN)
        .await;

    let rows = audit_count(stack).await;
    let valid = client
        .json(
            M::POST,
            VALIDATE,
            VALIDATE,
            w,
            Send::Json(json!({"compiled_hunt": hunt_package(HUNT_RULE)})),
            S::OK,
        )
        .await;
    assert_eq!(valid, json!({"valid": true}));
    assert_eq!(
        audit_count(stack).await,
        rows + 1,
        "a validation is audited"
    );
    let (action, target): (String, String) =
        sqlx::query_as("SELECT action, target_id FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        (action.as_str(), target.as_str()),
        ("validate_hunt", "splunk")
    );

    let ran = client
        .json(
            M::POST,
            VALIDATE,
            VALIDATE,
            w,
            Send::Json(json!({
                "compiled_hunt": hunt_package(HUNT_RULE),
                "execution_arguments": {"query_results": [
                    {"_time": "2026-11-01T11:55:00.000+00:00", "user": "CORP\\alice"},
                    {"user": "<script>"},
                ]},
            })),
            S::OK,
        )
        .await;
    let roots = ran["roots"].as_array().expect("roots");
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0]["description"], "CORP\\alice failed");
    assert_eq!(roots[0]["event_time"], "2026-11-01T11:55:00+00:00");
    assert_eq!(roots[0]["observables"][0]["value"], "alice");
    assert_eq!(
        roots[0]["details"]["query"],
        Value::Null,
        "nothing was searched"
    );
    assert_eq!(
        roots[1]["description"], "<script> failed",
        "as the row had it"
    );

    for (body, why) in [
        (
            json!({"compiled_hunt": hunt_package("rule: [")}),
            "invalid hunt config",
        ),
        (
            json!({"compiled_hunt": {"target": "../x.yaml", "assets": []}}),
            "outside the package root",
        ),
        (
            json!({"compiled_hunt": hunt_package(HUNT_RULE), "execution_arguments": {"start_time": "11/01/2026:11:50:00"}}),
            "only ace hunter holds",
        ),
        (
            json!({"compiled_hunt": hunt_package(HUNT_RULE), "execution_arguments": {"query_results": [], "create_alerts": true}}),
            "create_alerts",
        ),
    ] {
        let refused = client
            .json(
                M::POST,
                VALIDATE,
                VALIDATE,
                w,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
        assert_eq!(refused["valid"], false);
        assert!(
            refused["error"].as_str().is_some_and(|e| e.contains(why)),
            "{why}: {refused}"
        );
    }
    client
        .json(
            M::POST,
            VALIDATE,
            VALIDATE,
            w,
            Send::Json(json!({"compiled": 1})),
            S::UNPROCESSABLE_ENTITY,
        )
        .await;

    // a correlated hunt (PLAN.md 6.6): checked as ace3's validation checks one, and run over the
    // rows sent, its saved queries replayed, a query it can't replay failing its step
    let rows = audit_count(stack).await;
    let correlated = client
        .json(
            M::POST,
            VALIDATE,
            VALIDATE,
            w,
            Send::Json(json!({
                "compiled_hunt": hunt_package(&format!("{HUNT_RULE}{CORRELATE}")),
                "execution_arguments": {
                    "query_results": [
                        {"_time": "2026-11-01T11:55:00.000+00:00", "user": "alice"},
                        {"_time": "2026-11-01T11:56:00.000+00:00", "user": "bob"},
                        {"_time": "2026-11-01T11:57:00.000+00:00", "user": "carol"},
                    ],
                    "correlate_results": {"version": 1, "queries": [
                        {"source": "splunk", "query": "search ctx user=alice", "results": [{"seen": "1"}]},
                    ]},
                },
            })),
            S::OK,
        )
        .await;
    assert_eq!(audit_count(stack).await, rows + 1, "audited");
    let roots = correlated["roots"].as_array().expect("roots");
    // bob is filtered
    assert_eq!(roots.len(), 2);
    assert_eq!(
        roots[0]["details"]["events"][0]["ctx"],
        json!([{"seen": "1"}])
    );
    assert!(
        roots[0]["tags"]
            .as_array()
            .is_some_and(|t| t.contains(&json!("correlated")))
    );
    let trace = &correlated["correlation_trace"]["event_traces"];
    assert_eq!(trace[1]["outcome"], "filter");
    // carol's query wasn't saved and this process has no data source: her event alerts
    assert_eq!(trace[2]["outcome"], "error");
    assert!(
        trace[2]["steps"][1]["step"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("query source not registered")),
        "{trace}"
    );
    assert!(
        roots[1]["tags"]
            .as_array()
            .is_some_and(|t| t.contains(&json!("warning:hunt_error")))
    );
    assert_eq!(
        correlated["original_events"].as_array().map(Vec::len),
        Some(3)
    );
    assert_eq!(
        correlated["correlate_results"],
        json!({"version": 1, "queries": [
            {"source": "splunk", "query": "search ctx user=alice", "results": [{"seen": "1"}]},
        ]})
    );
    // a hunt that doesn't correlate has none
    assert_eq!(ran["correlation_trace"], Value::Null);
    assert_eq!(ran["correlate_results"], Value::Null);
    for (correlate, why) in [
        (
            CORRELATE.replace("{{ _event.user }}", "{{ _secrets.key }}"),
            "references _secrets",
        ),
        (
            "  correlate:\n    logic:\n      - transform:\n          property_name: x\n          command: {type: wiz_lookup}\n".to_owned(),
            "unknown command type 'wiz_lookup'",
        ),
    ] {
        let refused = client
            .json(
                M::POST,
                VALIDATE,
                VALIDATE,
                w,
                Send::Json(json!({"compiled_hunt": hunt_package(&format!("{HUNT_RULE}{correlate}"))})),
                S::BAD_REQUEST,
            )
            .await;
        assert!(
            refused["error"].as_str().is_some_and(|e| e.contains(why)),
            "{why}: {refused}"
        );
    }
}

/// A correlation for the router's test: bob filtered, each other row's context from a query.
const CORRELATE: &str = "  correlate:
    logic:
      - when: {type: equals, property: user, value: bob}
        execute:
          - action: filter
      - transform:
          property_name: ctx
          property_type: list
          command:
            type: query
            source: splunk
            query: \"search ctx user={{ _event.user }}\"
";

/// PLAN.md 7.9: ace3's `remediation` and `file_collection` routers. Each status the document lists, the
/// writes audited and attributed, and a key with no owner refused a remediation.
pub(crate) async fn remediation_routers(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let db = stack.test_db.db();
    let (_, analyst) = session_of(
        stack,
        "remediator",
        &[
            "remediation:read",
            "remediation:write",
            "file_collection:read",
            "file_collection:write",
            "file_collection:create",
        ],
    )
    .await;
    let a = Some(analyst.as_str());
    let ownerless = key(stack, &["remediation:read", "remediation:write"]).await;
    let o = Some(ownerless.as_str());
    let at = |route: &str, id: &Value| route.replace("{id}", &id.to_string().replace('"', ""));
    let rows = audit_count(stack).await;

    // queueing: attributed to the analyst, audited once, and refused a key with no owner
    let queued = client
        .json(
            M::POST,
            REMEDIATIONS,
            REMEDIATIONS,
            a,
            json(json!({"action": "remove", "targets": [
                {"remediator": "test", "observable_type": "test", "observable_value": "SUCCESS"},
                {"remediator": "test", "observable_type": "test", "observable_value": "<b>DELAYED</b>"},
                {"remediator": "test", "observable_type": "test", "observable_value": "=FAILED"},
            ]})),
            S::CREATED,
        )
        .await;
    let ids: Vec<Value> = queued["remediations"]
        .as_array()
        .expect("remediations")
        .iter()
        .map(|r| r["id"].clone())
        .collect();
    assert_eq!(queued["remediations"][0]["status"], "NEW");
    assert_eq!(audit_count(stack).await, rows + 1);
    let refused = client
        .json(
            M::POST,
            REMEDIATIONS,
            REMEDIATIONS,
            o,
            good_body_json(REMEDIATIONS),
            S::FORBIDDEN,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("analyst's")),
        "{refused}"
    );
    for body in [
        json!({"action": "remove", "targets": []}),
        json!({"action": "remove", "targets": [
            {"remediator": "office365_email", "observable_type": "test", "observable_value": "x"}]}),
        json!({"action": "remove", "targets": [
            {"remediator": "test", "observable_type": "fqdn", "observable_value": "x"}]}),
        json!({"action": "explode", "targets": []}),
    ] {
        client
            .json(
                M::POST,
                REMEDIATIONS,
                REMEDIATIONS,
                a,
                json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    let response = client
        .call(M::POST, REMEDIATIONS, REMEDIATIONS, a, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);
    assert_eq!(
        audit_count(stack).await,
        rows + 1,
        "nothing refused has a row"
    );

    // targets of observables and of alerts
    let targets = client
        .json(
            M::POST,
            TARGETS,
            TARGETS,
            a,
            json(json!({"observables": [{"type": "test", "value": "SUCCESS"}]})),
            S::OK,
        )
        .await;
    assert_eq!(
        targets["targets"][0]["remediator_display_name"],
        "Test Remediator"
    );
    assert_eq!(targets["targets"][0]["current"]["id"], ids[0]);
    let alert_id = alert(stack, "with targets", &[(ObservableKind::Test, "NEW_ONE")]).await;
    let of_alert = client
        .json(
            M::POST,
            TARGETS,
            TARGETS,
            a,
            json(json!({"alerts": [alert_id]})),
            S::OK,
        )
        .await;
    assert_eq!(of_alert["targets"][0]["observable_value"], "NEW_ONE");
    assert_eq!(of_alert["targets"][0]["current"], Value::Null);
    for body in [
        json!({}),
        json!({"alerts": [alert_id], "observables": [{"type": "test", "value": "x"}]}),
        json!({"observables": [{"type": "no_such_type", "value": "x"}]}),
    ] {
        client
            .json(M::POST, TARGETS, TARGETS, a, json(body), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::POST,
            TARGETS,
            TARGETS,
            a,
            json(json!({"alerts": [Uuid::nil()]})),
            S::NOT_FOUND,
        )
        .await;
    let response = client.call(M::POST, TARGETS, TARGETS, a, too_large()).await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);

    // the list, one, the exports
    let page = client
        .json(
            M::GET,
            REMEDIATIONS,
            &format!("{REMEDIATIONS}?limit=2"),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["remediations"][0]["id"], ids[2], "newest first");
    assert_eq!(page["remediations"][0]["analyst"], "remediator");
    assert_eq!(page["next"], ids[1]);
    let filtered = client
        .json(
            M::GET,
            REMEDIATIONS,
            &format!("{REMEDIATIONS}?f=value:DELAYED"),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        filtered["remediations"][0]["observable_value"], "<b>DELAYED</b>",
        "as stored"
    );
    for bad in [
        "?f=nope:x",
        "?f=result:HOST_OFFLINE",
        "?limit=0",
        "?after=x",
    ] {
        client
            .json(
                M::GET,
                REMEDIATIONS,
                &format!("{REMEDIATIONS}{bad}"),
                a,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let one = client
        .json(
            M::GET,
            REMEDIATION,
            &at(REMEDIATION, &ids[0]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["action"], "remove");
    client
        .json(
            M::GET,
            REMEDIATION,
            &at(REMEDIATION, &json!("x")),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            REMEDIATION,
            &at(REMEDIATION, &json!(i64::MAX)),
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    for (route, kind) in [
        (REMEDIATIONS_CSV, "text/csv"),
        (REMEDIATIONS_NDJSON, "application/x-ndjson"),
    ] {
        let (status, content, body) = client
            .text(route, &format!("{route}?f=value:SUCCESS"), &analyst)
            .await;
        assert_eq!(status, S::OK, "{body}");
        assert!(content.starts_with(kind), "{content}");
        assert!(body.contains("SUCCESS"), "{body}");
        let (status, _, _) = client.text(route, route, &analyst).await;
        assert_eq!(
            status,
            S::PAYLOAD_TOO_LARGE,
            "three is past the export's two"
        );
        let (status, _, _) = client
            .text(route, &format!("{route}?f=nope:x"), &analyst)
            .await;
        assert_eq!(status, S::BAD_REQUEST);
    }
    let (_, _, csv) = client
        .text(
            REMEDIATIONS_CSV,
            &format!("{REMEDIATIONS_CSV}?f=value:FAILED"),
            &analyst,
        )
        .await;
    assert!(csv.contains(",'=FAILED,"), "a formula is guarded: {csv}");

    // cancel, retry, restore, history, delete
    let cancelled = client
        .json(
            M::POST,
            REMEDIATION_CANCEL,
            &at(REMEDIATION_CANCEL, &ids[1]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(cancelled["result"], "CANCELLED");
    client
        .json(
            M::POST,
            REMEDIATION_CANCEL,
            &at(REMEDIATION_CANCEL, &ids[1]),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    let retried = client
        .json(
            M::POST,
            REMEDIATION_RETRY,
            &at(REMEDIATION_RETRY, &ids[1]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(retried["status"], "NEW");
    client
        .json(
            M::POST,
            REMEDIATION_RETRY,
            &at(REMEDIATION_RETRY, &ids[1]),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    client
        .json(
            M::POST,
            REMEDIATION_RESTORE,
            &at(REMEDIATION_RESTORE, &ids[0]),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS', attempts = 1,
                updated_at = now(), restore_key = 'moved' WHERE id = $1",
    )
    .bind(ids[0].as_i64().expect("an id"))
    .execute(db.pool())
    .await
    .expect("completes");
    let restore = client
        .json(
            M::POST,
            REMEDIATION_RESTORE,
            &at(REMEDIATION_RESTORE, &ids[0]),
            a,
            Send::Nothing,
            S::CREATED,
        )
        .await;
    assert_eq!(restore["action"], "restore");
    let history = client
        .json(
            M::GET,
            REMEDIATION_HISTORY,
            &at(REMEDIATION_HISTORY, &ids[1]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(history["attempts"][0]["message"], "cancelled by remediator");
    client
        .json(
            M::GET,
            REMEDIATION_HISTORY,
            &format!("{}?limit=0", at(REMEDIATION_HISTORY, &ids[1])),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    for (route, method) in [
        (REMEDIATION_HISTORY, M::GET),
        (REMEDIATION_CANCEL, M::POST),
        (REMEDIATION_RETRY, M::POST),
        (REMEDIATION_RESTORE, M::POST),
    ] {
        client
            .json(
                method.clone(),
                route,
                &at(route, &json!(i64::MAX)),
                a,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
        client
            .json(
                method,
                route,
                &at(route, &json!("x")),
                a,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let response = client
        .call(
            M::DELETE,
            REMEDIATION,
            &at(REMEDIATION, &ids[2]),
            a,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    let response = client
        .call(
            M::DELETE,
            REMEDIATION,
            &at(REMEDIATION, &ids[2]),
            a,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::NOT_FOUND);
    let response = client
        .call(
            M::DELETE,
            REMEDIATION,
            &at(REMEDIATION, &json!("x")),
            a,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::BAD_REQUEST);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM service.audit WHERE action LIKE '%remediation%' ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        actions,
        [
            "queue_remediations",
            "cancel_remediation",
            "retry_remediation",
            "restore_remediation",
            "delete_remediation"
        ]
    );

    // the file collections: two alerts share one, which belongs to each
    let other = alert(stack, "also asks", &[(ObservableKind::Fqdn, "x.example")]).await;
    let catalog = test_actions();
    let mut made = Vec::new();
    for (root, value) in [
        (Some(alert_id), "h@C:\\a.exe"),
        (Some(other), "h@C:\\a.exe"),
        (None, "h@C:\\b.exe"),
        (None, "=h@C:\\c.exe"),
    ] {
        let mut tx = db.begin().await.expect("begins");
        let requested = match root {
            Some(root) => {
                let mut locked = ace_core::queue::lock_root(&mut tx, root)
                    .await
                    .expect("locks");
                ace_core::actions::request_collection(
                    &mut locked,
                    &catalog,
                    &ace_core::actions::NewCollection {
                        handler: "edr",
                        observable_type: "file_location",
                        observable_value: value,
                        requested_by: None,
                        user: None,
                    },
                )
                .await
                .expect("requests")
            }
            None => {
                let caller = json!({"kind": "user", "id": uuid::Uuid::nil()});
                ace_core::actions::ask_for_collection(
                    &mut tx,
                    &catalog,
                    &ace_core::actions::CollectionRequest {
                        handler: "edr",
                        observable_type: "file_location",
                        observable_value: value,
                        roots: &[],
                        requested_by: &caller,
                        user: None,
                    },
                )
                .await
                .expect("requests")
                .0
            }
        };
        tx.commit().await.expect("commits");
        made.push(json!(requested.id()));
    }
    assert_eq!(made[0], made[1], "joined");
    let page = client
        .json(M::GET, COLLECTIONS, COLLECTIONS, a, Send::Nothing, S::OK)
        .await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["collections"][2]["alerts"], json!([alert_id, other]));
    assert_eq!(page["collections"][2]["collector_display_name"], "Test EDR");
    for bad in ["?f=alert:x", "?f=remediator:x", "?limit=x"] {
        client
            .json(
                M::GET,
                COLLECTIONS,
                &format!("{COLLECTIONS}{bad}"),
                a,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let one = client
        .json(
            M::GET,
            COLLECTION,
            &at(COLLECTION, &made[0]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["status"], "NEW");
    client
        .json(
            M::GET,
            COLLECTION,
            &at(COLLECTION, &json!("x")),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            COLLECTION,
            &at(COLLECTION, &ids[0]),
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    for route in [COLLECTIONS_CSV, COLLECTIONS_NDJSON] {
        let (status, _, body) = client
            .text(route, &format!("{route}?f=value:c.exe"), &analyst)
            .await;
        assert_eq!(status, S::OK, "{body}");
        let (status, _, _) = client.text(route, route, &analyst).await;
        assert_eq!(status, S::PAYLOAD_TOO_LARGE);
        let (status, _, _) = client
            .text(route, &format!("{route}?f=nope:x"), &analyst)
            .await;
        assert_eq!(status, S::BAD_REQUEST);
    }
    client
        .json(
            M::POST,
            COLLECTION_CANCEL,
            &at(COLLECTION_CANCEL, &made[2]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    client
        .json(
            M::POST,
            COLLECTION_CANCEL,
            &at(COLLECTION_CANCEL, &made[2]),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    let retried = client
        .json(
            M::POST,
            COLLECTION_RETRY,
            &at(COLLECTION_RETRY, &made[2]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(retried["status"], "NEW");
    let history = client
        .json(
            M::GET,
            COLLECTION_HISTORY,
            &at(COLLECTION_HISTORY, &made[2]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(history["attempts"][0]["result"], "CANCELLED");
    client
        .json(
            M::GET,
            COLLECTION_HISTORY,
            &format!("{}?limit=x", at(COLLECTION_HISTORY, &made[2])),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    for (route, method) in [
        (COLLECTION_HISTORY, M::GET),
        (COLLECTION_CANCEL, M::POST),
        (COLLECTION_RETRY, M::POST),
    ] {
        client
            .json(
                method.clone(),
                route,
                &at(route, &json!(i64::MAX)),
                a,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
        client
            .json(
                method,
                route,
                &at(route, &json!("x")),
                a,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    for (path, status) in [
        (at(COLLECTION, &made[3]), S::NO_CONTENT),
        (at(COLLECTION, &made[3]), S::NOT_FOUND),
        (at(COLLECTION, &json!("x")), S::BAD_REQUEST),
    ] {
        let response = client
            .call(M::DELETE, COLLECTION, &path, a, Send::Nothing)
            .await;
        assert_eq!(response.status(), status, "{path}");
    }

    // asking for a file (the owner's decision of 2026-11-13): a new collection, 201, and a request for a
    // file a pending collection is fetching joins it, 200, its alerts belonging to it as well (#1101)
    let asker = key(stack, &["file_collection:create"]).await;
    let rows = audit_count(stack).await;
    let ask = |value: &str, alerts: &[Uuid]| {
        json!({
            "collector": "edr", "observable_type": "file_location", "observable_value": value,
            "alerts": alerts,
        })
    };
    let asked = client
        .json(
            M::POST,
            COLLECTIONS,
            COLLECTIONS,
            a,
            json(ask("h@C:\\d.exe", &[])),
            S::CREATED,
        )
        .await;
    assert_eq!(
        (&asked["queued"], &asked["status"], &asked["alerts"]),
        (&json!(true), &json!("NEW"), &json!([]))
    );
    let third = alert(stack, "asks as well", &[]).await;
    let joined = client
        .json(
            M::POST,
            COLLECTIONS,
            COLLECTIONS,
            a,
            json(ask("h@C:\\a.exe", &[third])),
            S::OK,
        )
        .await;
    assert_eq!(
        (&joined["id"], &joined["queued"]),
        (&made[0], &json!(false))
    );
    assert_eq!(joined["alerts"], json!([alert_id, other, third]));
    let one = client
        .json(
            M::GET,
            COLLECTION,
            &at(COLLECTION, &asked["id"]),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["requested_by"], "remediator");
    // a key with no owner may ask: the request is the key's
    let by_key = client
        .json(
            M::POST,
            COLLECTIONS,
            COLLECTIONS,
            Some(asker.as_str()),
            json(ask("h@C:\\e.exe", &[])),
            S::CREATED,
        )
        .await;
    assert_eq!(by_key["queued"], true);
    assert_eq!(audit_count(stack).await, rows + 3);
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM service.audit WHERE action = 'request_file_collection' ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(actions.len(), 3);
    for body in [
        json!({"collector": "unknown", "observable_type": "file_location", "observable_value": "h@C:\\x"}),
        json!({"collector": "edr", "observable_type": "hostname", "observable_value": "h"}),
        json!({"collector": "edr", "observable_type": "file_location", "observable_value": "no host"}),
        json!({"collector": "edr", "observable_type": "file_location", "observable_value": "h@C:\\x", "extra": 1}),
        json!({"collector": "edr", "observable_type": "file_location"}),
        json!({"collector": "edr", "observable_type": "file_location", "observable_value": "h@C:\\x", "alerts": ["x"]}),
    ] {
        client
            .json(
                M::POST,
                COLLECTIONS,
                COLLECTIONS,
                a,
                json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            COLLECTIONS,
            COLLECTIONS,
            a,
            json(ask("h@C:\\x.exe", &[Uuid::nil()])),
            S::NOT_FOUND,
        )
        .await;
    let response = client
        .call(M::POST, COLLECTIONS, COLLECTIONS, a, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);
    assert_eq!(
        audit_count(stack).await,
        rows + 3,
        "nothing refused has a row"
    );
    // a collection's file (PLAN.md decision 49): a conflict until it has one, the file in a zip with
    // ace3's password once it does, under the name its collector gave it, audited, and gone once
    // nothing holds it
    client
        .json(
            M::GET,
            COLLECTION_FILE,
            &at(COLLECTION_FILE, &made[0]),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    let collected = b"collected from h";
    let object = stack
        .bucket
        .put_bytes(ace_core::bucket::ALERT_FILES, collected, None)
        .await
        .expect("puts")
        .object;
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS', file_sha256 = $2,
                file_size = $3, file_name = 'a.exe'
         WHERE id = $1",
    )
    .bind(made[0].as_i64())
    .bind(object.sha256.to_hex())
    .bind(i64::try_from(object.size).expect("a size"))
    .execute(db.pool())
    .await
    .expect("collects it");
    sqlx::query(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id)
         VALUES ('alert_files', $1, 'file_collection', $2)",
    )
    .bind(object.sha256.to_hex())
    .bind(made[0].to_string())
    .execute(db.pool())
    .await
    .expect("its hold");
    let rows = audit_count(stack).await;
    let response = client
        .call(
            M::GET,
            COLLECTION_FILE,
            &at(COLLECTION_FILE, &made[0]),
            a,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    assert_eq!(response.headers()["content-type"], "application/zip");
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"file-collection-{}.zip\"", made[0])
    );
    let zipped = response.bytes().await.expect("the zip");
    let (names, mut read) = unzip(&zipped);
    assert_eq!(names, BTreeSet::from(["a.exe".to_owned()]));
    assert_eq!(read("a.exe"), collected);
    assert_eq!(audit_count(stack).await, rows + 1);
    for (path, status) in [
        (at(COLLECTION_FILE, &json!(i64::MAX)), S::NOT_FOUND),
        (at(COLLECTION_FILE, &json!("x")), S::BAD_REQUEST),
    ] {
        client
            .json(M::GET, COLLECTION_FILE, &path, a, Send::Nothing, status)
            .await;
    }
    sqlx::query("DELETE FROM store.holds WHERE sha256 = $1")
        .bind(object.sha256.to_hex())
        .execute(db.pool())
        .await
        .expect("lets go of it");
    client
        .json(
            M::GET,
            COLLECTION_FILE,
            &at(COLLECTION_FILE, &made[0]),
            a,
            Send::Nothing,
            S::GONE,
        )
        .await;
}
