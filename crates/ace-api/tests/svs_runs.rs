use crate::common::*;

/// Coverage, the worklist and a test's state (PLAN.md 7.10 batch 8): ace3's
/// `tests/aceapi_v2/svs/test_coverage.py` and `test_worklist.py`, and `test_catalog.py`'s
/// `test_each_tests_state_and_runs`, which batch 4 left here. The stack's service is pinned to ace3's test
/// release, v99.0. One database holds every router's rows, so each case reads what this function made: a
/// hunt tagged T1547, T1059 and T1059.001, expected of a test of T1059.002 on macos.
///
/// `test_ordered_by_*`, `test_filters`, `test_a_bad_filter_is_422` (400 here), `test_pages`,
/// `test_changed_since`, `test_exports`, `test_a_bad_filter_fails_before_the_stream`, `test_counts`,
/// `test_before_any_refresh`, `test_drill_down`, `test_a_sub_technique`,
/// `test_a_revoked_id_answers_for_its_successor`, `test_errors`, the history's `test_list`, `test_filters`,
/// `test_exports`, `test_counts_per_day`, `test_counts_per_month_take_the_last_snapshot` and
/// `test_counts_errors`, and the worklist's `test_a_stale_resolution_is_refused`,
/// `test_a_malformed_precondition`, `test_set_and_clear`, `test_refusals`,
/// `test_a_conflict_names_the_status`, `test_bulk` and `test_rows_and_what_is_measured_now` are here, with
/// each documented status; `ace-service`'s `svs_results_tests::coverage` has every filter, the settled
/// changed-since pull and the worked example's counts in full. `test_permissions` is the sweep's.
/// `test_unreadable_tags` has no case: the tags are read from the database, so there's no
/// `manual_signatures_error`. `test_a_config_key_is_refused` has none either: a key that belongs to nobody
/// is an actor here and resolves, as it decides (batch 5b).
pub(crate) async fn svs_coverage(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let reader = key(stack, &["svs:run_read"]).await;
    let manager = key(stack, &["svs:run_manage", "svs:run_read"]).await;
    let (r, m) = (Some(reader.as_str()), Some(manager.as_str()));
    let component = |name: &str| Actor::Internal {
        id: Component::new(name).expect("a valid name"),
    };
    const HUNT: &str = "c0c0c0c0-1111-4111-8111-111111111111";

    // test_before_any_refresh: nothing refreshed, so nothing is counted
    let empty = client
        .json(
            M::GET,
            COVERAGE_SUMMARY,
            COVERAGE_SUMMARY,
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&empty["rows"], &empty["refresh"], &empty["states"]["none"]),
        (&json!(0), &Value::Null, &json!(0))
    );
    assert_eq!(empty["platforms"], json!([]));

    // a test of T1059.002 on macos that expects the hunt, and one nothing ran
    catalog_test(
        stack,
        60,
        "T1059.002",
        "AppleScript run",
        &["macos"],
        "sh",
        false,
    )
    .await;
    catalog_test(
        stack,
        61,
        "T1059.002",
        "Never run",
        &["linux", "macos"],
        "sh",
        false,
    )
    .await;
    let guid = catalog_guid(60);
    client
        .json(
            M::PUT,
            EXPECTATION,
            &EXPECTATION
                .replace("{guid}", &guid.to_string())
                .replace("{platform}", "macos")
                .replace("{signature_uuid}", HUNT),
            m,
            Send::Json(json!({"state": "expected"})),
            S::OK,
        )
        .await;
    let recorded: ace_core::svs::windows::RecordedHunt = serde_json::from_value(json!({
        "uuid": HUNT, "name": "coverage hunt", "enabled": true, "latency_seconds": 3600,
        "suppression_seconds": null, "per_group": false, "content_hash": "c".repeat(64),
        "tags": ["mitre:T1547", "mitre:T1059", "mitre:T1059.001"],
    }))
    .expect("a recorded hunt");
    stack
        .service
        .sync_hunts(
            &component("hunter"),
            "coverage",
            &[ace_service::LoadedHuntRow {
                kind: "coverage".to_owned(),
                path: "coverage.yaml".to_owned(),
                name: Some("coverage hunt".to_owned()),
                uuid: Some(HUNT.to_owned()),
                enabled: Some(true),
                frequency: Some("00:10:00".to_owned()),
                error: None,
                svs: Some(recorded),
            }],
        )
        .await
        .expect("records the hunt");
    let snapshotter = component("scheduler:svs_coverage_snapshot");
    for day in ["2026-09-30", "2026-10-16"] {
        stack
            .service
            .write_svs_coverage_snapshot(
                &snapshotter,
                Some(day.parse().expect("a day")),
                chrono::Utc::now(),
            )
            .await
            .expect("files a snapshot");
    }
    let refreshed = stack
        .service
        .refresh_svs_coverage(
            &component("scheduler:svs_coverage_refresh"),
            chrono::Utc::now(),
        )
        .await
        .expect("refreshes");
    assert_eq!(refreshed.attack_release, "v99.0");

    // test_each_tests_state_and_runs (test_catalog.py): the state and history a test carries
    let run = Uuid::from_u128(0xc0c0_0001);
    sqlx::query(
        "INSERT INTO svs.runs
             (uuid, test_guid, platform, test_content_hash, catalog_commit, state, marker, launcher,
              observation_seconds, attribution_seconds)
         VALUES ($1, $2, 'macos', repeat('0', 64), repeat('a', 40), 'ended',
                 'svs-' || repeat('c', 26), 'art', 3600, 3600)",
    )
    .bind(run)
    .bind(guid)
    .execute(db.pool())
    .await
    .expect("adds a run");
    let tests = client
        .json(
            M::GET,
            CATALOG_TESTS,
            &format!("{CATALOG_TESTS}?f=technique%3AT1059.002"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let of = |n: u128| -> &Value {
        tests["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .find(|test| test["guid"] == json!(catalog_guid(n)))
            .expect("the test")
    };
    let ran = of(60);
    assert_eq!(
        (
            &ran["test_state"],
            &ran["run_count"],
            &ran["last_run_id"],
            &ran["recent_runs"],
            &ran["recent_runs_missing"],
            &ran["expected_signatures"],
            &ran["last_reviewed_run_id"]
        ),
        (
            &json!("awaiting_review"),
            &json!(1),
            &json!(run),
            &json!(1),
            &json!(0),
            &json!(1),
            &Value::Null
        )
    );
    assert!(ran["last_run_at"].is_string());
    assert_eq!(
        (&of(61)["test_state"], &of(61)["run_count"]),
        (&json!("never_run"), &json!(0))
    );
    // the list carries the roll-up only
    assert!(ran.get("platform_states").is_none());
    let test_at = |n: u128| CATALOG_TEST.replace("{guid}", &catalog_guid(n).to_string());
    let detail = client
        .json(M::GET, CATALOG_TEST, &test_at(60), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(detail["test_state"], "awaiting_review");
    assert_eq!(
        detail["platform_states"],
        json!([{"platform": "macos", "test_state": "awaiting_review", "last_reviewed_run_id": null,
                "last_reviewed_at": null, "expected_signatures": 1}])
    );
    // one state per supported platform, never_run where it has no run or decision
    let detail = client
        .json(M::GET, CATALOG_TEST, &test_at(61), r, Send::Nothing, S::OK)
        .await;
    let states: Vec<(&str, &str)> = detail["platform_states"]
        .as_array()
        .expect("states")
        .iter()
        .map(|state| {
            (
                state["platform"].as_str().expect("a platform"),
                state["test_state"].as_str().expect("a state"),
            )
        })
        .collect();
    assert_eq!(states, [("linux", "never_run"), ("macos", "never_run")]);
    let (status, _, csv) = client
        .text(
            CATALOG_TESTS_CSV,
            &format!("{CATALOG_TESTS_CSV}?f=technique%3AT1059.002"),
            &reader,
        )
        .await;
    assert_eq!(status, S::OK);
    // counted from the end, since a test's platforms are one quoted cell with commas in it
    let header: Vec<&str> = csv.lines().next().expect("a header").split(',').collect();
    let from_end = header
        .iter()
        .rev()
        .position(|name| *name == "test_state")
        .expect("the test_state column");
    let exported: BTreeSet<&str> = csv
        .lines()
        .skip(1)
        .map(|line| line.rsplit(',').nth(from_end).expect("a cell"))
        .collect();
    assert_eq!(exported, BTreeSet::from(["awaiting_review", "never_run"]));

    // test_ordered_by_technique_then_platform, and what a row carries
    let keys = |body: &Value| -> Vec<(String, String)> {
        body["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row["technique"].as_str().expect("a technique").to_owned(),
                    row["platform"].as_str().expect("a platform").to_owned(),
                )
            })
            .collect()
    };
    let all = client
        .json(
            M::GET,
            COVERAGE,
            &format!("{COVERAGE}?limit=1000"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let listed = keys(&all);
    assert!(listed.is_sorted(), "{listed:?}");
    assert!(listed.len() >= 5 && all["next"].is_null());
    let one = client
        .json(
            M::GET,
            COVERAGE,
            &format!("{COVERAGE}?f=technique%3At1547"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(keys(&one), [("T1547".to_owned(), "windows".to_owned())]);
    let row = &one["rows"][0];
    assert_eq!(
        (
            &row["parent"],
            &row["is_subtechnique"],
            &row["technique_name"],
            &row["tactics"],
            &row["catalog_status"],
            &row["attack_platform"],
            &row["state"],
            &row["own_state"],
            &row["tests_total"],
            &row["manual_signatures"],
            &row["retired_at"]
        ),
        (
            &Value::Null,
            &json!(false),
            &json!("Boot or Logon Autostart Execution"),
            &json!(["TA0003", "TA0002"]),
            &json!("active"),
            &json!(true),
            &json!("manual"),
            &json!("manual"),
            &json!(0),
            &json!(1),
            &Value::Null
        )
    );
    for field in ["state_changed_at", "first_seen_at", "updated_at"] {
        assert!(row[field].is_string(), "{field}");
    }

    // test_filters, as the share links spell them
    for (query, expected) in [
        ("?f=tactic%3Apersistence", vec![("T1547", "windows")]),
        (
            "?f=has_manual%3Atrue&f=level%3Atechnique&f=platform%3Awindows",
            vec![("T1059", "windows"), ("T1547", "windows")],
        ),
        ("?f=technique%3AT1547&f=!state%3Amanual", vec![]),
        (
            "?f=technique%3AT1547&changed_since=2000-01-01T00%3A00%3A00Z",
            vec![("T1547", "windows")],
        ),
        (
            "?f=technique%3AT1547&changed_since=2999-01-01T00%3A00%3A00Z",
            vec![],
        ),
        (
            "?f=technique%3AT1547&f=state_changed%3A-1d&tz=Europe%2FLondon",
            vec![("T1547", "windows")],
        ),
    ] {
        let body = client
            .json(
                M::GET,
                COVERAGE,
                &format!("{COVERAGE}{query}"),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        let expected: Vec<(String, String)> = expected
            .into_iter()
            .map(|(t, p)| (t.to_owned(), p.to_owned()))
            .collect();
        assert_eq!(keys(&body), expected, "{query}");
    }

    // test_pages
    let mut paged = Vec::new();
    let mut cursor = String::new();
    loop {
        let body = client
            .json(
                M::GET,
                COVERAGE,
                &format!("{COVERAGE}?limit=2{cursor}"),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        paged.extend(keys(&body));
        match body["next"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(paged, listed);

    // test_a_bad_filter_is_422, and the other parameters that aren't ones
    for query in [
        "?f=state%3Agreat",
        "?f=technique%3Apowershell",
        "?f=tactic%3ATA9999",
        "?f=nope%3Ax",
        "?limit=0",
        "?limit=1001",
        "?cursor=zz",
        "?tz=Nowhere",
        "?changed_since=yesterday",
    ] {
        let refused = client
            .json(
                M::GET,
                COVERAGE,
                &format!("{COVERAGE}{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        assert!(refused["error"].is_string(), "{query}");
    }

    // test_exports: every row the filters match, the tactics joined; test_a_bad_filter_fails_before_the_stream
    let export = |format: &str| COVERAGE_EXPORT.replace("{format}", format);
    let (status, kind, csv) = client
        .text(
            COVERAGE_EXPORT,
            &format!("{}?f=technique%3AT1547", export("csv")),
            &reader,
        )
        .await;
    assert_eq!((status, kind.as_str()), (S::OK, "text/csv; charset=utf-8"));
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(
            "technique,platform,parent,is_subtechnique,technique_name,tactics,catalog_status,\
             attack_platform,state,own_state,tests_total,tests_validated,tests_failing,tests_stale,\
             manual_signatures,measured_signatures,last_reviewed_at,state_changed_at,first_seen_at,\
             retired_at,updated_at"
        )
    );
    let line = lines.next().expect("a row");
    assert!(
        line.starts_with(
            "T1547,windows,,false,Boot or Logon Autostart Execution,\"TA0003,TA0002\",active,true,\
             manual,manual,0,0,0,0,1,0,,"
        ),
        "{line}"
    );
    assert_eq!(lines.next(), None);
    let (status, kind, ndjson) = client
        .text(
            COVERAGE_EXPORT,
            &format!("{}?f=technique%3AT1547", export("ndjson")),
            &reader,
        )
        .await;
    assert_eq!((status, kind.as_str()), (S::OK, "application/x-ndjson"));
    let exported: Value = serde_json::from_str(ndjson.trim()).expect("one row");
    assert_eq!(&exported, row);
    for (path, status) in [
        (export("xml"), S::BAD_REQUEST),
        (format!("{}?f=state%3Agreat", export("csv")), S::BAD_REQUEST),
        // every row is more than the test's export holds
        (export("csv"), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::GET, COVERAGE_EXPORT, &path, r, Send::Nothing, status)
            .await;
    }

    // test_counts: every state named, per platform, with what the last refresh did
    let summary = client
        .json(
            M::GET,
            COVERAGE_SUMMARY,
            &format!("{COVERAGE_SUMMARY}?f=technique%3AT1547"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&summary["rows"], &summary["states"], &summary["own_states"]),
        (
            &json!(1),
            &json!({"failing": 0, "stale": 0, "validated": 0, "manual": 1, "untested": 0, "none": 0}),
            &json!({"failing": 0, "stale": 0, "validated": 0, "manual": 1, "untested": 0, "none": 0})
        )
    );
    assert_eq!(
        (
            &summary["platforms"][0]["platform"],
            &summary["platforms"][0]["rows"],
            &summary["platforms"][0]["states"]["manual"]
        ),
        (&json!("windows"), &json!(1), &json!(1))
    );
    let refresh = &summary["refresh"];
    assert_eq!(
        (&refresh["attack_release"], &refresh["error"]),
        (&json!("v99.0"), &Value::Null)
    );
    assert!(refresh["refreshed_at"].is_string() && refresh["rows"].as_i64() >= Some(5));
    client
        .json(
            M::GET,
            COVERAGE_SUMMARY,
            &format!("{COVERAGE_SUMMARY}?f=level%3Atactic"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // test_drill_down and test_a_sub_technique
    let technique = |id: &str| COVERAGE_TECHNIQUE.replace("{technique}", id);
    let detail = client
        .json(
            M::GET,
            COVERAGE_TECHNIQUE,
            &technique("t1059"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &detail["requested"],
            &detail["technique"],
            &detail["name"],
            &detail["is_subtechnique"],
            &detail["catalog_status"],
            &detail["attack_release"],
            &detail["tactics"]
        ),
        (
            &json!("t1059"),
            &json!("T1059"),
            &json!("Command and Scripting Interpreter"),
            &json!(false),
            &json!("active"),
            &json!("v99.0"),
            &json!(["TA0002"])
        )
    );
    assert!(detail["refreshed_at"].is_string());
    assert!(
        detail["rows"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["technique"] == "T1059"))
    );
    assert!(
        detail["sub_technique_rows"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["technique"] == "T1059.002"))
    );
    let counted = detail["tests"]
        .as_array()
        .expect("tests")
        .iter()
        .find(|test| test["guid"] == json!(guid))
        .expect("the test that expects the hunt");
    assert_eq!(
        (
            &counted["name"],
            &counted["test_technique"],
            &counted["technique"],
            &counted["platform"],
            &counted["test_state"],
            &counted["contribution"],
            &counted["expected_signatures"]
        ),
        (
            &json!("AppleScript run"),
            &json!("T1059.002"),
            &json!("T1059.002"),
            &json!("macos"),
            &json!("awaiting_review"),
            &json!("untested"),
            &json!([HUNT])
        )
    );
    let measured = detail["measured_signatures"]
        .as_array()
        .expect("measured")
        .iter()
        .find(|signature| signature["signature_uuid"] == HUNT)
        .expect("the hunt is measured");
    assert_eq!(
        (&measured["name"], &measured["family"], &measured["tests"]),
        (
            &json!("coverage hunt"),
            &json!("hunt"),
            &json!([{"guid": guid, "platform": "macos"}])
        )
    );
    let manual: Vec<(&str, &str, bool)> = detail["manual_signatures"]
        .as_array()
        .expect("manual")
        .iter()
        .filter(|mapping| mapping["signature_uuid"] == HUNT)
        .map(|mapping| {
            (
                mapping["declared"].as_str().expect("an id"),
                mapping["technique"].as_str().expect("a technique"),
                mapping["counts"].as_bool().expect("counts"),
            )
        })
        .collect();
    assert_eq!(
        manual,
        [("T1059", "T1059", true), ("T1059.001", "T1059.001", true)]
    );
    assert!(detail.get("manual_signatures_error").is_none());
    // the catalog's removed test of T1059.003 doesn't count, and is listed
    assert!(detail["removed_tests"].as_array().is_some_and(|tests| {
        tests
            .iter()
            .any(|test| test["guid"] == json!(catalog_guid(4)))
    }));
    let sub = client
        .json(
            M::GET,
            COVERAGE_TECHNIQUE,
            &technique("T1059.002"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &sub["parent"],
            &sub["is_subtechnique"],
            &sub["sub_technique_rows"]
        ),
        (&json!("T1059"), &json!(true), &json!([]))
    );
    // test_a_revoked_id_answers_for_its_successor
    let revoked = client
        .json(
            M::GET,
            COVERAGE_TECHNIQUE,
            &technique("T1086"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&revoked["requested"], &revoked["technique"]),
        (&json!("T1086"), &json!("T1059.001"))
    );
    // test_errors
    let invalid = client
        .json(
            M::GET,
            COVERAGE_TECHNIQUE,
            &technique("powershell"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        invalid["error"],
        "invalid technique \"powershell\" (expected an ATT&CK id such as T1059 or T1059.001)"
    );
    let unknown = client
        .json(
            M::GET,
            COVERAGE_TECHNIQUE,
            &technique("T9999"),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    assert_eq!(unknown["error"], "no coverage of technique T9999");

    // the history: test_list, test_filters and test_exports
    let snapshot_keys = |body: &Value| -> Vec<(String, String, String)> {
        body["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row["snapshot_date"].as_str().expect("a day").to_owned(),
                    row["technique"].as_str().expect("a technique").to_owned(),
                    row["platform"].as_str().expect("a platform").to_owned(),
                )
            })
            .collect()
    };
    let history = client
        .json(
            M::GET,
            COVERAGE_HISTORY,
            &format!("{COVERAGE_HISTORY}?limit=1000"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let snapshots = snapshot_keys(&history);
    assert!(snapshots.is_sorted() && snapshots.len() >= 10);
    let of_technique = client
        .json(
            M::GET,
            COVERAGE_HISTORY,
            &format!("{COVERAGE_HISTORY}?f=technique%3AT1547"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        snapshot_keys(&of_technique),
        [
            (
                "2026-09-30".to_owned(),
                "T1547".to_owned(),
                "windows".to_owned()
            ),
            (
                "2026-10-16".to_owned(),
                "T1547".to_owned(),
                "windows".to_owned()
            )
        ]
    );
    let snapshot = &of_technique["rows"][0];
    assert_eq!(
        (
            &snapshot["attack_release"],
            &snapshot["state"],
            &snapshot["own_state"],
            &snapshot["manual_signatures"],
            &snapshot["is_subtechnique"],
            &snapshot["parent"]
        ),
        (
            &json!("v99.0"),
            &json!("manual"),
            &json!("manual"),
            &json!(1),
            &json!(false),
            &Value::Null
        )
    );
    assert!(snapshot["updated_at"].is_string());
    let october = "date%3A10-01-2026%2000%3A00%20-%2010-31-2026%2023%3A59";
    let dated = client
        .json(
            M::GET,
            COVERAGE_HISTORY,
            &format!("{COVERAGE_HISTORY}?f=technique%3AT1547&f={october}&limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        snapshot_keys(&dated),
        [(
            "2026-10-16".to_owned(),
            "T1547".to_owned(),
            "windows".to_owned()
        )]
    );
    let first_page = client
        .json(
            M::GET,
            COVERAGE_HISTORY,
            &format!("{COVERAGE_HISTORY}?f=technique%3AT1547&limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let next = first_page["next"].as_str().expect("more");
    let second_page = client
        .json(
            M::GET,
            COVERAGE_HISTORY,
            &format!("{COVERAGE_HISTORY}?f=technique%3AT1547&limit=1&cursor={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &second_page["rows"][0]["snapshot_date"],
            &second_page["next"]
        ),
        (&json!("2026-10-16"), &Value::Null)
    );
    for query in [
        "?f=name%3Ax",
        "?f=date%3Awhenever",
        "?limit=0",
        "?cursor=zz",
    ] {
        client
            .json(
                M::GET,
                COVERAGE_HISTORY,
                &format!("{COVERAGE_HISTORY}{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let history_export = |format: &str| COVERAGE_HISTORY_EXPORT.replace("{format}", format);
    let (status, _, csv) = client
        .text(
            COVERAGE_HISTORY_EXPORT,
            &format!("{}?f=technique%3AT1547", history_export("csv")),
            &reader,
        )
        .await;
    assert_eq!(status, S::OK);
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(
            "snapshot_date,technique,platform,attack_release,parent,is_subtechnique,state,own_state,\
             tests_total,tests_validated,tests_failing,tests_stale,manual_signatures,\
             measured_signatures,updated_at"
        )
    );
    assert!(lines.next().is_some_and(|line| {
        line.starts_with("2026-09-30,T1547,windows,v99.0,,false,manual,manual,0,0,0,0,1,0,")
    }));
    assert_eq!(csv.lines().count(), 3);
    let (status, _, ndjson) = client
        .text(
            COVERAGE_HISTORY_EXPORT,
            &format!("{}?f=technique%3AT1547", history_export("ndjson")),
            &reader,
        )
        .await;
    assert_eq!((status, ndjson.lines().count()), (S::OK, 2));
    for (path, status) in [
        (history_export("xml"), S::BAD_REQUEST),
        (history_export("ndjson"), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(
                M::GET,
                COVERAGE_HISTORY_EXPORT,
                &path,
                r,
                Send::Nothing,
                status,
            )
            .await;
    }

    // test_counts_per_day, test_counts_per_month_take_the_last_snapshot and test_counts_errors
    let per_day = client
        .json(
            M::GET,
            COVERAGE_HISTORY_COUNTS,
            &format!("{COVERAGE_HISTORY_COUNTS}?f=technique%3AT1547"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&per_day["group"], &per_day["truncated"]),
        (&json!("day"), &json!(false))
    );
    let periods: Vec<(&str, &str, i64, i64)> = per_day["periods"]
        .as_array()
        .expect("periods")
        .iter()
        .map(|p| {
            (
                p["period"].as_str().expect("a period"),
                p["snapshot_date"].as_str().expect("a day"),
                p["rows"].as_i64().expect("rows"),
                p["states"]["manual"].as_i64().expect("a count"),
            )
        })
        .collect();
    assert_eq!(
        periods,
        [
            ("2026-09-30", "2026-09-30", 1, 1),
            ("2026-10-16", "2026-10-16", 1, 1)
        ]
    );
    assert_eq!(
        per_day["periods"][0]["own_states"]
            .as_object()
            .map(|states| states.len()),
        Some(6)
    );
    let per_month = client
        .json(
            M::GET,
            COVERAGE_HISTORY_COUNTS,
            &format!("{COVERAGE_HISTORY_COUNTS}?group=month&f={october}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(per_month["group"], "month");
    let months: Vec<(&str, &str)> = per_month["periods"]
        .as_array()
        .expect("periods")
        .iter()
        .map(|p| {
            (
                p["period"].as_str().expect("a period"),
                p["snapshot_date"].as_str().expect("a day"),
            )
        })
        .collect();
    assert_eq!(months, [("2026-10", "2026-10-16")]);
    for query in ["?group=year", "?f=name%3Ax", "?tz=Nowhere"] {
        client
            .json(
                M::GET,
                COVERAGE_HISTORY_COUNTS,
                &format!("{COVERAGE_HISTORY_COUNTS}{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // the worklist: test_ordered_by_signature_then_technique, test_filters and test_pages
    let mine = format!("{WORKLIST}?f=signature%3A{HUNT}");
    let rows = client
        .json(M::GET, WORKLIST, &mine, r, Send::Nothing, S::OK)
        .await;
    let statuses = |body: &Value| -> Vec<(String, String)> {
        body["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row["technique"].as_str().expect("a technique").to_owned(),
                    row["status"].as_str().expect("a status").to_owned(),
                )
            })
            .collect()
    };
    let expect = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(technique, status)| ((*technique).to_owned(), (*status).to_owned()))
            .collect()
    };
    assert_eq!(
        statuses(&rows),
        expect(&[
            ("T1059", "confirmed"),
            ("T1059.001", "open"),
            ("T1547", "open")
        ])
    );
    let open = &rows["rows"][2];
    assert_eq!(open["signature_counts"], true);
    assert_eq!(
        (
            &open["signature_uuid"],
            &open["technique_name"],
            &open["kind"],
            &open["declared_as"],
            &open["tag_present"],
            &open["counts"],
            &open["measured"],
            &open["measured_techniques"],
            &open["signature_family"],
            &open["signature_name"],
            &open["resolution"],
            &open["resolved_by"]
        ),
        (
            &json!(HUNT),
            &json!("Boot or Logon Autostart Execution"),
            &json!("declared"),
            &json!(["T1547"]),
            &json!(true),
            &json!(true),
            &json!(true),
            &json!(["T1059.002"]),
            &json!("hunt"),
            &json!("coverage hunt"),
            &Value::Null,
            &Value::Null
        )
    );
    for (query, expected) in [
        (
            "&f=status%3Aopen",
            vec![("T1059.001", "open"), ("T1547", "open")],
        ),
        (
            "&f=technique%3AT1059",
            vec![("T1059", "confirmed"), ("T1059.001", "open")],
        ),
        ("&f=!kind%3Adeclared", vec![]),
        (
            "&f=resolution%3Anone&f=family%3Ahunt&limit=1",
            vec![("T1059", "confirmed")],
        ),
        ("&changed_since=2999-01-01T00%3A00%3A00Z", vec![]),
    ] {
        let body = client
            .json(
                M::GET,
                WORKLIST,
                &format!("{mine}{query}"),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        assert_eq!(statuses(&body), expect(&expected), "{query}");
    }
    let by_name = client
        .json(
            M::GET,
            WORKLIST,
            &format!("{WORKLIST}?f=signature%3Acoverage%2520hunt&limit=2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(by_name["rows"].as_array().map(Vec::len), Some(2));
    let next = by_name["next"].as_str().expect("more");
    let rest = client
        .json(
            M::GET,
            WORKLIST,
            &format!("{WORKLIST}?f=signature%3Acoverage%2520hunt&limit=2&cursor={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (statuses(&rest), &rest["next"]),
        (expect(&[("T1547", "open")]), &Value::Null)
    );
    for query in [
        "?f=status%3Adone",
        "?f=nope%3Ax",
        "?limit=0",
        "?cursor=zz",
        "?tz=Nowhere",
    ] {
        client
            .json(
                M::GET,
                WORKLIST,
                &format!("{WORKLIST}{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // test_exports
    let worklist_export = |format: &str| WORKLIST_EXPORT.replace("{format}", format);
    let (status, _, csv) = client
        .text(
            WORKLIST_EXPORT,
            &format!(
                "{}?f=signature%3A{HUNT}&f=status%3Aopen",
                worklist_export("csv")
            ),
            &reader,
        )
        .await;
    assert_eq!(status, S::OK);
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(
            "signature_uuid,technique,technique_name,kind,status,declared_as,tag_present,\
             signature_counts,counts,measured,measured_techniques,signature_family,signature_name,\
             resolution,reason,reference,resolved_by,resolved_at,first_seen_at,status_changed_at,\
             updated_at"
        )
    );
    assert!(
        lines.next().is_some_and(|line| line.starts_with(&format!(
            "{HUNT},T1059.001,PowerShell,declared,open,T1059.001,true,true,true,true,T1059.002,hunt,\
             coverage hunt,,,,,,"
        ))),
        "{csv}"
    );
    assert_eq!(csv.lines().count(), 3);
    let (status, _, ndjson) = client
        .text(
            WORKLIST_EXPORT,
            &format!(
                "{}?f=signature%3A{HUNT}&f=status%3Aconfirmed",
                worklist_export("ndjson")
            ),
            &reader,
        )
        .await;
    assert_eq!(status, S::OK);
    let exported: Value = serde_json::from_str(ndjson.trim()).expect("one row");
    assert_eq!(exported, rows["rows"][0]);
    for (path, status) in [
        (worklist_export("xml"), S::BAD_REQUEST),
        (
            format!("{}?f=status%3Adone", worklist_export("csv")),
            S::BAD_REQUEST,
        ),
        // three rows are more than the test's export holds
        (worklist_export("csv"), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::GET, WORKLIST_EXPORT, &path, r, Send::Nothing, status)
            .await;
    }

    // test_rows_and_what_is_measured_now
    let signature = |uuid: &str| WORKLIST_SIGNATURE.replace("{signature_uuid}", uuid);
    let detail = client
        .json(
            M::GET,
            WORKLIST_SIGNATURE,
            &signature(HUNT),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &detail["signature_uuid"],
            &detail["signature_family"],
            &detail["signature_name"]
        ),
        (&json!(HUNT), &json!("hunt"), &json!("coverage hunt"))
    );
    assert_eq!(detail["rows"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        detail["measured"],
        json!([{"technique": "T1059.002", "technique_name": "AppleScript",
                "tests": [{"guid": guid, "name": "AppleScript run", "platform": "macos"}]}])
    );
    client
        .json(
            M::GET,
            WORKLIST_SIGNATURE,
            &signature("no-such-signature"),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // test_set_and_clear: a resolution set, then cleared, each with its audit row
    let resolution = |technique: &str| {
        WORKLIST_RESOLUTION
            .replace("{signature_uuid}", HUNT)
            .replace("{technique}", technique)
    };
    let audited = audit_count(stack).await;
    let kept = client
        .json(
            M::PUT,
            WORKLIST_RESOLUTION,
            &resolution("t1547"),
            m,
            Send::Json(json!({
                "resolution": "remove", "reason": " it never fires on T1547 ",
                "reference": "https://git.example/rules/pull/7",
            })),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &kept["status"],
            &kept["counts"],
            &kept["resolution"],
            &kept["reason"],
            &kept["reference"],
            &kept["resolved_by"]["kind"]
        ),
        (
            &json!("remove_pending"),
            &json!(false),
            &json!("remove"),
            &json!("it never fires on T1547"),
            &json!("https://git.example/rules/pull/7"),
            &json!("api_key")
        )
    );
    assert!(kept["resolved_at"].is_string());
    assert_eq!(audit_count(stack).await, audited + 1);

    // test_a_stale_resolution_is_refused and test_a_malformed_precondition
    let seen = kept["updated_at"].as_str().expect("a time").to_owned();
    let body = json!({"resolution": "keep", "reason": "from a page"});
    let (status, stale) = with_headers(
        client,
        M::PUT,
        WORKLIST_RESOLUTION,
        &resolution("T1547"),
        &manager,
        &[("If-Match", "2020-01-01T00:00:00Z")],
        body.clone(),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED, "{stale}");
    assert!(stale["error"].is_string());
    let (status, _) = with_headers(
        client,
        M::PUT,
        WORKLIST_RESOLUTION,
        &resolution("T1547"),
        &manager,
        &[("If-None-Match", "*")],
        body.clone(),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED);
    for headers in [
        vec![("If-Match", "yesterday")],
        vec![("If-Match", seen.as_str()), ("If-None-Match", "*")],
    ] {
        for method in [M::PUT, M::DELETE] {
            let (status, _) = with_headers(
                client,
                method,
                WORKLIST_RESOLUTION,
                &resolution("T1547"),
                &manager,
                &headers,
                body.clone(),
            )
            .await;
            assert_eq!(status, S::BAD_REQUEST, "{headers:?}");
        }
    }
    let (status, _) = with_headers(
        client,
        M::DELETE,
        WORKLIST_RESOLUTION,
        &resolution("T1547"),
        &manager,
        &[("If-Match", "2020-01-01T00:00:00Z")],
        json!({}),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED);
    let (status, current) = with_headers(
        client,
        M::PUT,
        WORKLIST_RESOLUTION,
        &resolution("T1547"),
        &manager,
        &[("If-Match", seen.as_str())],
        body,
    )
    .await;
    assert_eq!((status, &current["status"]), (S::OK, &json!("kept")));
    let seen = current["updated_at"].as_str().expect("a time");
    let (status, cleared) = with_headers(
        client,
        M::DELETE,
        WORKLIST_RESOLUTION,
        &resolution("T1547"),
        &manager,
        &[("If-Match", seen)],
        json!({}),
    )
    .await;
    assert_eq!(
        (
            status,
            &cleared["status"],
            &cleared["resolution"],
            &cleared["counts"]
        ),
        (S::OK, &json!("open"), &Value::Null, &json!(true))
    );

    // test_refusals and test_a_conflict_names_the_status
    for (path, body, status) in [
        (
            resolution("T1547"),
            json!({"resolution": "maybe", "reason": "why"}),
            S::BAD_REQUEST,
        ),
        (
            resolution("T1547"),
            json!({"resolution": "keep", "reason": "  "}),
            S::BAD_REQUEST,
        ),
        (
            resolution("T1547"),
            json!({"resolution": "remove", "reason": "why", "reference": "ftp://x.example/1"}),
            S::BAD_REQUEST,
        ),
        (
            resolution("T1547"),
            json!({"resolution": "keep", "reason": "why", "extra": 1}),
            S::BAD_REQUEST,
        ),
        (
            resolution("T1547"),
            json!({"resolution": "keep"}),
            S::BAD_REQUEST,
        ),
        (
            resolution("T9999"),
            json!({"resolution": "keep", "reason": "why"}),
            S::NOT_FOUND,
        ),
        (
            WORKLIST_RESOLUTION
                .replace("{signature_uuid}", "no-such-signature")
                .replace("{technique}", "T1547"),
            json!({"resolution": "keep", "reason": "why"}),
            S::NOT_FOUND,
        ),
    ] {
        client
            .json(
                M::PUT,
                WORKLIST_RESOLUTION,
                &path,
                m,
                Send::Json(body),
                status,
            )
            .await;
    }
    let conflict = client
        .json(
            M::PUT,
            WORKLIST_RESOLUTION,
            &resolution("T1059"),
            m,
            Send::Json(json!({"resolution": "keep", "reason": "why"})),
            S::CONFLICT,
        )
        .await;
    assert!(
        conflict["error"]
            .as_str()
            .is_some_and(|e| e
                .contains("is confirmed; only open, kept, remove_pending rows can be resolved")),
        "{conflict}"
    );
    client
        .json(
            M::PUT,
            WORKLIST_RESOLUTION,
            &resolution("T1547"),
            m,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    // nothing to clear, and no such row
    for technique in ["T1547", "T9999"] {
        client
            .json(
                M::DELETE,
                WORKLIST_RESOLUTION,
                &resolution(technique),
                m,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }
    // a reader may not resolve
    client
        .json(
            M::PUT,
            WORKLIST_RESOLUTION,
            &resolution("T1547"),
            r,
            Send::Json(json!({"resolution": "keep", "reason": "why"})),
            S::FORBIDDEN,
        )
        .await;

    // test_bulk: each row is done, in the way, or unknown
    let audited = audit_count(stack).await;
    let bulk = client
        .json(
            M::POST,
            WORKLIST_BULK,
            WORKLIST_BULK,
            m,
            Send::Json(json!({
                "resolution": "keep", "reason": "bulk",
                "rows": [
                    {"signature_uuid": HUNT, "technique": "T1547"},
                    {"signature_uuid": HUNT, "technique": "T1059"},
                    {"signature_uuid": "no-such-signature", "technique": "T1547"},
                    {"signature_uuid": HUNT, "technique": "T1547"},
                ],
            })),
            S::OK,
        )
        .await;
    assert_eq!(
        bulk,
        json!({
            "done": [{"signature_uuid": HUNT, "technique": "T1547"}],
            "conflicts": [{"signature_uuid": HUNT, "technique": "T1059", "status": "confirmed"}],
            "unknown": [{"signature_uuid": "no-such-signature", "technique": "T1547"}],
        })
    );
    assert_eq!(audit_count(stack).await, audited + 1);
    let after = client
        .json(M::GET, WORKLIST, &mine, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        statuses(&after),
        expect(&[
            ("T1059", "confirmed"),
            ("T1059.001", "open"),
            ("T1547", "kept")
        ])
    );
    for body in [
        json!({"resolution": "keep", "reason": "why", "rows": []}),
        json!({"resolution": "maybe", "reason": "why",
               "rows": [{"signature_uuid": HUNT, "technique": "T1547"}]}),
        json!({"resolution": "keep", "reason": "",
               "rows": [{"signature_uuid": HUNT, "technique": "T1547"}]}),
        json!({"resolution": "keep", "reason": "why"}),
    ] {
        client
            .json(
                M::POST,
                WORKLIST_BULK,
                WORKLIST_BULK,
                m,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            WORKLIST_BULK,
            WORKLIST_BULK,
            m,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
}

/// The runs' launcher calls and the test hosts with their maintenance windows (PLAN.md 7.10 batch 5, part
/// 5a): ace3's `tests/aceapi_v2/svs/test_runs.py` and `test_test_hosts.py`, each case named where it's
/// ported. `test_a_change_from_a_stale_form_is_refused`, `test_the_listing_pages_by_hostname` and
/// `test_exports` are `svs_run_reads`', with part 5b's preconditions, paging and exports.
pub(crate) async fn svs_runs(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let launcher = key(stack, &["svs:run_register"]).await;
    let reader = key(stack, &["svs:run_read"]).await;
    let admin = key(stack, &["svs:admin", "svs:run_read"]).await;
    let (l, r, a) = (
        Some(launcher.as_str()),
        Some(reader.as_str()),
        Some(admin.as_str()),
    );
    catalog_test(
        stack,
        21,
        "T1105",
        "A run's test",
        &["windows"],
        "powershell",
        false,
    )
    .await;
    catalog_test(stack, 22, "T1105", "A linux test", &["linux"], "sh", false).await;
    let guid = catalog_guid(21);
    let at = |route: &str, id: &dyn std::fmt::Display| {
        route
            .replace("{run_id}", &id.to_string())
            .replace("{host}", &id.to_string())
    };

    // test_create_read_update_delete
    let made = client
        .json(
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS,
            a,
            Send::Json(json!({
                "hostname": "WIN10-01.lab.example", "usernames": ["LAB\\svc_art"],
                "ips": ["10.0.0.5"], "platform": "Windows", "notes": "lab 3",
            })),
            S::CREATED,
        )
        .await;
    let host_id = made["id"].as_i64().expect("an id");
    assert_eq!(
        (
            &made["hostname"],
            &made["fqdn"],
            &made["usernames"],
            &made["ips"],
            &made["platform"],
            &made["notes"],
            &made["created_by"]["kind"]
        ),
        (
            &json!("win10-01"),
            &json!("win10-01.lab.example"),
            &json!(["svc_art"]),
            &json!(["10.0.0.5"]),
            &json!("windows"),
            &json!("lab 3"),
            &json!("api_key")
        )
    );
    let host = at(TEST_HOST, &host_id);
    let read = client
        .json(M::GET, TEST_HOST, &host, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, made);
    let any = client
        .json(
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS,
            a,
            Send::Json(json!({"hostname": "anyuser-01"})),
            S::CREATED,
        )
        .await;
    let any_id = any["id"].as_i64().expect("an id");
    let changed = client
        .json(
            M::PUT,
            TEST_HOST,
            &at(TEST_HOST, &any_id),
            a,
            Send::Json(json!({"hostname": "anyuser-01", "notes": "any user"})),
            S::OK,
        )
        .await;
    assert_eq!(
        (&changed["notes"], &changed["usernames"]),
        (&json!("any user"), &json!([]))
    );
    let listed = client
        .json(M::GET, TEST_HOSTS, TEST_HOSTS, r, Send::Nothing, S::OK)
        .await;
    let names: Vec<&str> = listed["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .map(|h| h["hostname"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, ["anyuser-01", "win10-01"]);
    assert_eq!(listed["next"], Value::Null);
    let srv = client
        .json(
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS,
            a,
            Send::Json(json!({"hostname": "srv-01"})),
            S::CREATED,
        )
        .await;
    let srv_id = srv["id"].as_i64().expect("an id");

    // test_errors
    let taken = client
        .json(
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS,
            a,
            Send::Json(json!({"hostname": "win10-01.other.example"})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(taken["error"], "win10-01 is already a test host");
    for body in [
        json!({"hostname": "not a host"}),
        json!({"hostname": "ok", "platform": "amiga"}),
        json!({"hostname": "ok", "surprise": 1}),
    ] {
        client
            .json(
                M::POST,
                TEST_HOSTS,
                TEST_HOSTS,
                a,
                Send::Json(body.clone()),
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::PUT,
                TEST_HOST,
                &host,
                a,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS,
            a,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PUT,
            TEST_HOST,
            &host,
            a,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PUT,
            TEST_HOST,
            &host,
            a,
            Send::Json(json!({"hostname": "anyuser-01"})),
            S::CONFLICT,
        )
        .await;
    let nowhere = at(TEST_HOST, &999_999);
    let not_a_number = at(TEST_HOST, &"win10-01");
    client
        .json(M::GET, TEST_HOST, &nowhere, r, Send::Nothing, S::NOT_FOUND)
        .await;
    client
        .json(
            M::GET,
            TEST_HOST,
            &not_a_number,
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            TEST_HOST,
            &nowhere,
            a,
            Send::Json(json!({"hostname": "gone"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            TEST_HOST,
            &nowhere,
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            TEST_HOST,
            &not_a_number,
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // test_reading_needs_run_read_and_writing_needs_admin
    for (method, route, path, token, body) in [
        (M::GET, TEST_HOSTS, TEST_HOSTS.to_owned(), l, Send::Nothing),
        (M::GET, TEST_HOST, host.clone(), l, Send::Nothing),
        (
            M::POST,
            TEST_HOSTS,
            TEST_HOSTS.to_owned(),
            r,
            Send::Json(json!({"hostname": "nope"})),
        ),
        (
            M::PUT,
            TEST_HOST,
            host.clone(),
            r,
            Send::Json(json!({"hostname": "nope"})),
        ),
        (M::DELETE, TEST_HOST, host.clone(), l, Send::Nothing),
    ] {
        client
            .json(method, route, &path, token, body, S::FORBIDDEN)
            .await;
    }

    // test_the_request_is_validated
    let body = |targets: Value| {
        json!({"test_guid": guid, "targets": targets, "launcher": "art",
                                        "batch_id": "batch-1", "extra": {"ticket": 42}})
    };
    let on = |host: &str, user: Option<&str>| body(json!([{"hostname": host, "username": user}]));
    for bad in [
        json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}]}),
        json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}], "launcher": ""}),
        json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}], "launcher": "art",
               "batch_id": "x".repeat(257)}),
        json!({"test_guid": guid, "targets": "anyuser-01", "launcher": "art"}),
        json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}], "launcher": "art",
               "surprise": true}),
    ] {
        for route in [RUNS, RUNS_VALIDATE] {
            client
                .json(
                    M::POST,
                    route,
                    route,
                    l,
                    Send::Json(bad.clone()),
                    S::BAD_REQUEST,
                )
                .await;
        }
    }
    for route in [RUNS, RUNS_VALIDATE] {
        client
            .json(M::POST, route, route, l, too_large(), S::PAYLOAD_TOO_LARGE)
            .await;
    }

    // test_invalid_registrations
    for (bad, expected) in [
        (
            json!({"test_guid": catalog_guid(99), "targets": [{"hostname": "anyuser-01"}], "launcher": "art"}),
            "is not in the catalog",
        ),
        (
            json!({"test_guid": catalog_guid(22), "targets": [{"hostname": "win10-01", "username": "svc_art"}],
                   "launcher": "art"}),
            "test host win10-01 is windows",
        ),
        (body(json!([])), "at least one target"),
        (
            json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}], "launcher": "art",
                   "extra": {"blob": "x".repeat(20000)}}),
            "larger than 16384 bytes",
        ),
        (
            json!({"test_guid": guid, "targets": [{"hostname": "anyuser-01"}], "launcher": "art",
                   "extra": ["not", "an", "object"]}),
            "must be a JSON object",
        ),
    ] {
        let error = client
            .json(
                M::POST,
                RUNS,
                RUNS,
                l,
                Send::Json(bad.clone()),
                S::BAD_REQUEST,
            )
            .await;
        assert!(
            error["error"]
                .as_str()
                .is_some_and(|e| e.contains(expected)),
            "{expected}: {error}"
        );
        // a dry run says the same, as a decision
        let decision = client
            .json(
                M::POST,
                RUNS_VALIDATE,
                RUNS_VALIDATE,
                l,
                Send::Json(bad),
                S::OK,
            )
            .await;
        assert_eq!(
            (&decision["decision"], &decision["status_code"]),
            (&json!("invalid"), &json!(400))
        );
        assert_eq!(decision["message"], error["error"]);
    }

    // test_validate_answers_what_registering_would_and_writes_nothing
    let run_count = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM svs.runs")
            .fetch_one(db.pool())
            .await
            .expect("counts")
    };
    let (audited, roots) = (audit_count(stack).await, root_count(stack).await);
    let decision = client
        .json(
            M::POST,
            RUNS_VALIDATE,
            RUNS_VALIDATE,
            l,
            Send::Json(on("WIN10-01", Some("svc_art@lab.example"))),
            S::OK,
        )
        .await;
    assert_eq!(
        decision,
        json!({
            "decision": "accepted", "status_code": 201, "message": null,
            "targets": [{"hostname": "WIN10-01", "username": "svc_art@lab.example", "accepted": true,
                         "reason": null, "test_host": "win10-01", "platform": "windows", "held_by": []}],
            "platform": "windows", "observation_seconds": 3600, "observation_source": "all_hunts",
            "attribution_seconds": 90000, "holds_host": false,
            // no hunter has recorded its hunts in this stack, so the answer says the window is the floor
            "warnings": [ace_core::svs::runs::no_hunts_warning(chrono::TimeDelta::hours(1))],
        })
    );
    let refused = client
        .json(
            M::POST,
            RUNS_VALIDATE,
            RUNS_VALIDATE,
            l,
            Send::Json(body(
                json!([{"hostname": "anyuser-01"}, {"hostname": "prod-dc-01"}]),
            )),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &refused["decision"],
            &refused["status_code"],
            &refused["platform"]
        ),
        (&json!("refused"), &json!(403), &Value::Null)
    );
    assert_eq!(
        refused["targets"][1],
        json!({"hostname": "prod-dc-01", "username": null, "accepted": false,
               "reason": "prod-dc-01 is not a test host", "test_host": null, "platform": null,
               "held_by": []})
    );
    assert_eq!(run_count().await, 0);
    assert_eq!(
        (audit_count(stack).await, root_count(stack).await),
        (audited, roots),
        "a dry run writes nothing and alerts nobody"
    );

    // test_the_lifecycle
    let run = client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(on("WIN10-01", Some("svc_art@lab.example"))),
            S::CREATED,
        )
        .await;
    let run_id: Uuid = run["run_id"]
        .as_str()
        .expect("an id")
        .parse()
        .expect("a uuid");
    assert_eq!(
        (
            &run["state"],
            &run["test_guid"],
            &run["platform"],
            &run["observation_seconds"],
            &run["attribution_seconds"],
            &run["holds_host"],
            &run["started_at"]
        ),
        (
            &json!("created"),
            &json!(guid),
            &json!("windows"),
            &json!(3600),
            &json!(90000),
            &json!(false),
            &Value::Null
        )
    );
    assert!(ace_core::svs::markers::is_marker(
        run["marker"].as_str().expect("a marker")
    ));
    // the registration's answer says its window fell back to the floor, as its dry run did
    assert_eq!(
        run["warnings"],
        json!([ace_core::svs::runs::no_hunts_warning(
            chrono::TimeDelta::hours(1)
        )])
    );
    assert_eq!(
        run["targets"],
        json!([{"hostname": "WIN10-01", "username": "svc_art@lab.example", "host": "win10-01",
                "fqdn": "win10-01.lab.example", "user": "svc_art"}])
    );
    let start = at(RUN_START, &run_id);
    let started = client
        .json(M::POST, RUN_START, &start, l, Send::Nothing, S::OK)
        .await;
    assert_eq!(started["state"], "started");
    assert!(started["started_at"].is_string() && started["observation_ends_at"].is_string());
    assert_eq!(started["marker"], run["marker"]);

    // test_a_host_held_by_another_run_is_409
    let busy = client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(on("win10-01", Some("svc_art"))),
            S::CONFLICT,
        )
        .await;
    assert!(
        busy["error"]
            .as_str()
            .is_some_and(|e| e.starts_with(&format!(
                "test host win10-01 is held by run {run_id} (started, until "
            ))),
        "{busy}"
    );
    let decision = client
        .json(
            M::POST,
            RUNS_VALIDATE,
            RUNS_VALIDATE,
            l,
            Send::Json(on("win10-01", Some("svc_art"))),
            S::OK,
        )
        .await;
    assert_eq!(
        (&decision["decision"], &decision["status_code"]),
        (&json!("host_busy"), &json!(409))
    );
    let held = &decision["targets"][0]["held_by"][0];
    assert_eq!(
        (
            &held["host"],
            &held["run_id"],
            &held["state"],
            &held["maintenance_id"]
        ),
        (
            &json!("win10-01"),
            &json!(run_id),
            &json!("started"),
            &Value::Null
        )
    );
    assert_eq!(held["until"], started["observation_ends_at"]);

    // test_start_answers_409_when_another_run_holds_the_host: a run no registration decided
    let undecided = Uuid::new_v4();
    sqlx::query(
        "WITH run AS (
             INSERT INTO svs.runs
                 (uuid, test_guid, platform, test_content_hash, catalog_commit, state, marker, launcher,
                  observation_seconds, attribution_seconds)
             VALUES ($1, $2, 'windows', repeat('0', 64), repeat('a', 40), 'created', $3, 'art', 3600, 90000)
             RETURNING id)
         INSERT INTO svs.run_targets (run_id, hostname, host, test_host_id)
         SELECT run.id, 'win10-01', 'win10-01', $4 FROM run",
    )
    .bind(undecided)
    .bind(guid)
    .bind(ace_core::svs::markers::new_marker())
    .bind(host_id)
    .execute(db.pool())
    .await
    .expect("adds a run");
    let refused = client
        .json(
            M::POST,
            RUN_START,
            &at(RUN_START, &undecided),
            l,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains(&format!("is held by run {run_id}"))),
        "{refused}"
    );
    client
        .json(
            M::POST,
            RUN_CANCEL,
            &at(RUN_CANCEL, &undecided),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;

    // test_conflicts_and_unknown_runs
    let conflict = client
        .json(M::POST, RUN_START, &start, l, Send::Nothing, S::CONFLICT)
        .await;
    assert_eq!(
        conflict["error"],
        format!("run {run_id} is started; start does not apply")
    );
    let unknown = Uuid::new_v4();
    for route in [RUN_START, RUN_CLEANUP, RUN_CANCEL] {
        client
            .json(
                M::POST,
                route,
                &at(route, &unknown),
                l,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
        client
            .json(
                M::POST,
                route,
                &at(route, &"not-a-uuid"),
                l,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let executed_body = Send::Json(json!({"exit_code": 0}));
    client
        .json(
            M::POST,
            RUN_EXECUTED,
            &at(RUN_EXECUTED, &unknown),
            l,
            executed_body,
            S::NOT_FOUND,
        )
        .await;
    for route in [RUN, RUN_EVENTS] {
        client
            .json(
                M::GET,
                route,
                &at(route, &unknown),
                r,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
        client
            .json(
                M::GET,
                route,
                &at(route, &"not-a-uuid"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // test_cleanup
    let cleanup = at(RUN_CLEANUP, &run_id);
    let cleaned = client
        .json(M::POST, RUN_CLEANUP, &cleanup, l, Send::Nothing, S::OK)
        .await;
    assert!(cleaned["cleanup_at"].is_string());
    client
        .json(
            M::POST,
            RUN_CLEANUP,
            &cleanup,
            l,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;

    // the rest of test_the_lifecycle: executed, with what the test printed
    let executed = at(RUN_EXECUTED, &run_id);
    for bad in [
        json!({}),
        json!({"exit_code": "zero"}),
        json!({"exit_code": 0, "error": "x".repeat(8193)}),
    ] {
        client
            .json(
                M::POST,
                RUN_EXECUTED,
                &executed,
                l,
                Send::Json(bad),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            RUN_EXECUTED,
            &at(RUN_EXECUTED, &"not-a-uuid"),
            l,
            Send::Json(json!({"exit_code": 0})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_EXECUTED,
            &executed,
            l,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let reported = client
        .json(
            M::POST,
            RUN_EXECUTED,
            &executed,
            l,
            Send::Json(json!({"exit_code": 0, "output": "<b>Executing</b> test\n"})),
            S::OK,
        )
        .await;
    assert_eq!(
        (&reported["state"], &reported["error_reason"]),
        (&json!("started"), &Value::Null)
    );
    let detail = client
        .json(M::GET, RUN, &at(RUN, &run_id), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (
            &detail["run_id"],
            &detail["state"],
            &detail["launcher"],
            &detail["batch_id"],
            &detail["extra"],
            &detail["exit_code"],
            &detail["launcher_output"],
            &detail["registered_by"]["kind"],
            &detail["catalog_commit"]
        ),
        (
            &json!(run_id),
            &json!("started"),
            &json!("art"),
            &json!("batch-1"),
            &json!({"ticket": 42}),
            &json!(0),
            &json!("<b>Executing</b> test\n"),
            &json!("api_key"),
            &json!("a".repeat(40))
        )
    );
    let events = client
        .json(
            M::GET,
            RUN_EVENTS,
            &at(RUN_EVENTS, &run_id),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let kinds: Vec<(&str, Option<&str>)> = events["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|e| {
            (
                e["kind"].as_str().expect("a kind"),
                e["details"]["outcome"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("registered", None),
            ("transition", None),
            ("launcher_call", Some("started")),
            ("launcher_call", Some("conflict")),
            ("launcher_call", Some("recorded")),
            ("launcher_call", Some("conflict")),
            ("launcher_call", Some("recorded")),
        ]
    );
    assert_eq!(events["next"], Value::Null);
    let page = client
        .json(
            M::GET,
            RUN_EVENTS,
            &format!("{}?limit=2", at(RUN_EVENTS, &run_id)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["events"].as_array().map(Vec::len), Some(2));
    let rest = client
        .json(
            M::GET,
            RUN_EVENTS,
            &format!(
                "{}?limit=1000&after={}",
                at(RUN_EVENTS, &run_id),
                page["next"]
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(rest["events"].as_array().map(Vec::len), Some(5));
    for bad in ["limit=0", "limit=1001", "after=x", "limit=1&limit=2"] {
        client
            .json(
                M::GET,
                RUN_EVENTS,
                &format!("{}?{bad}", at(RUN_EVENTS, &run_id)),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let cancel = at(RUN_CANCEL, &run_id);
    let canceled = client
        .json(M::POST, RUN_CANCEL, &cancel, l, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (&canceled["state"], &canceled["close_reason"]),
        (&json!("canceled"), &Value::Null)
    );
    client
        .json(M::POST, RUN_CANCEL, &cancel, l, Send::Nothing, S::CONFLICT)
        .await;
    client
        .json(
            M::POST,
            RUN_EXECUTED,
            &executed,
            l,
            Send::Json(json!({"exit_code": 0})),
            S::CONFLICT,
        )
        .await;

    // test_a_reported_failure_and_a_cancel_before_start
    let second = client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(on("anyuser-01", None)),
            S::CREATED,
        )
        .await;
    let second_id = second["run_id"].as_str().expect("an id").to_owned();
    client
        .json(
            M::POST,
            RUN_START,
            &at(RUN_START, &second_id),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;
    let failed = client
        .json(
            M::POST,
            RUN_EXECUTED,
            &at(RUN_EXECUTED, &second_id),
            l,
            Send::Json(json!({"exit_code": 1, "error": "Access is denied."})),
            S::OK,
        )
        .await;
    assert_eq!(
        (&failed["state"], &failed["error_reason"]),
        (
            &json!("error"),
            &json!("the launcher reported a failure (exit code 1: Access is denied.)")
        )
    );

    // test_every_call_needs_run_register: a reader's key makes none of the launcher's calls, and a
    // launcher's reads nothing
    for (method, route, path, token, body) in [
        (
            M::POST,
            RUNS,
            RUNS.to_owned(),
            r,
            Send::Json(on("prod-dc-01", None)),
        ),
        (
            M::POST,
            RUNS_VALIDATE,
            RUNS_VALIDATE.to_owned(),
            r,
            Send::Json(on("anyuser-01", None)),
        ),
        (M::POST, RUN_START, start.clone(), r, Send::Nothing),
        (
            M::POST,
            RUN_EXECUTED,
            executed.clone(),
            r,
            Send::Json(json!({"exit_code": 0})),
        ),
        (M::POST, RUN_CLEANUP, cleanup.clone(), r, Send::Nothing),
        (M::POST, RUN_CANCEL, cancel.clone(), a, Send::Nothing),
        (M::GET, RUN, at(RUN, &run_id), l, Send::Nothing),
        (
            M::GET,
            RUN_EVENTS,
            at(RUN_EVENTS, &run_id),
            l,
            Send::Nothing,
        ),
    ] {
        let refused = client
            .json(method, route, &path, token, body, S::FORBIDDEN)
            .await;
        assert!(
            refused["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("this needs svs:run_re")),
            "{route}: {refused}"
        );
    }

    // test_a_registration_against_a_non_test_host_is_refused_and_alerts
    let (audited, roots) = (audit_count(stack).await, root_count(stack).await);
    let refused = client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(body(
                json!([{"hostname": "ubuntu-77"}, {"hostname": "PROD-DC-01.corp.example"}]),
            )),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(
        refused["error"],
        "registration refused: ubuntu-77 is not a test host; prod-dc-01 is not a test host"
    );
    assert_eq!(
        root_count(stack).await,
        roots + 2,
        "an alert for each refused host"
    );
    assert_eq!(audit_count(stack).await, audited + 1);
    let alert: (String, String, Value, Value) = sqlx::query_as(
        "SELECT r.description, r.queue, r.origin, r.submitted_by::jsonb
         FROM svs.registration_refusals f JOIN analysis.roots r ON r.id = f.root_id
         WHERE f.host = 'prod-dc-01.corp.example'",
    )
    .fetch_one(db.pool())
    .await
    .expect("the refusal's alert");
    assert_eq!(
        (alert.0.as_str(), alert.1.as_str(), &alert.3),
        (
            "SVS test run registration refused: test targeted PROD-DC-01.corp.example",
            "default",
            &json!({"kind": "internal", "id": "svs"})
        )
    );
    assert_eq!(
        (
            &alert.2["alert_type"],
            &alert.2["details"]["caller_address"],
            &alert.2["details"]["launcher"]
        ),
        (
            &json!("svs - registration refused"),
            &json!("127.0.0.1"),
            &json!("art")
        )
    );
    // again this hour: refused, and no second alert
    client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(body(json!([{"hostname": "prod-dc-01.corp.example"}]))),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(root_count(stack).await, roots + 2);

    // test_maintenance_windows
    let window_of = |host: &dyn std::fmt::Display| at(MAINTENANCE, host);
    let opened = client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&"SRV-01"),
            l,
            Send::Json(json!({"minutes": 30, "reason": " staging mimikatz "})),
            S::CREATED,
        )
        .await;
    assert_eq!(
        (
            &opened["host"],
            &opened["test_host_id"],
            &opened["reason"],
            &opened["ended_at"],
            &opened["end_reason"],
            &opened["opened_by"]["name"]
        ),
        (
            &json!("srv-01"),
            &json!(srv_id),
            &json!("staging mimikatz"),
            &Value::Null,
            &Value::Null,
            &json!("test")
        )
    );
    // a window holds the host for runs and windows alike
    let again = client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&srv_id),
            l,
            Send::Json(json!({"minutes": 30, "reason": "again"})),
            S::CONFLICT,
        )
        .await;
    assert!(
        again["error"].as_str().is_some_and(|e| e.contains(&format!(
            "is in maintenance window {}",
            opened["maintenance_id"].as_str().expect("an id")
        ))),
        "{again}"
    );
    let busy = client
        .json(
            M::POST,
            RUNS,
            RUNS,
            l,
            Send::Json(on("srv-01", None)),
            S::CONFLICT,
        )
        .await;
    assert!(
        busy["error"]
            .as_str()
            .is_some_and(|e| e.contains("is in maintenance window"))
    );
    for bad in [
        json!({"minutes": 0, "reason": "staging"}),
        json!({"minutes": 241, "reason": "staging"}),
        json!({"minutes": 30, "reason": "  "}),
        json!({"minutes": 30}),
    ] {
        client
            .json(
                M::POST,
                MAINTENANCE,
                &window_of(&"win10-01"),
                l,
                Send::Json(bad),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&"win10-01"),
            l,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&999_999),
            l,
            Send::Json(json!({"minutes": 30, "reason": "staging"})),
            S::NOT_FOUND,
        )
        .await;
    // a host that isn't a test host is refused, which alerts
    let roots = root_count(stack).await;
    let refused = client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&"prod-web-01"),
            l,
            Send::Json(json!({"minutes": 30, "reason": "staging"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "prod-web-01 is not a test host");
    let refused = client
        .json(
            M::DELETE,
            MAINTENANCE,
            &window_of(&"prod-web-02"),
            l,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "prod-web-02 is not a test host");
    assert_eq!(root_count(stack).await, roots + 2);
    let ended = client
        .json(
            M::DELETE,
            MAINTENANCE,
            &window_of(&"srv-01"),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &ended["maintenance_id"],
            &ended["end_reason"],
            &ended["ended_by"]["name"]
        ),
        (&opened["maintenance_id"], &json!("ended"), &json!("test"))
    );
    assert!(ended["ended_at"].is_string());
    let none = client
        .json(
            M::DELETE,
            MAINTENANCE,
            &window_of(&"srv-01"),
            l,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    assert_eq!(
        none["error"],
        "test host srv-01 has no open maintenance window"
    );

    // test_maintenance_listing_pages_by_window
    for reason in ["second", "third"] {
        client
            .json(
                M::POST,
                MAINTENANCE,
                &window_of(&srv_id),
                l,
                Send::Json(json!({"minutes": 5, "reason": reason})),
                S::CREATED,
            )
            .await;
        client
            .json(
                M::DELETE,
                MAINTENANCE,
                &window_of(&srv_id),
                l,
                Send::Nothing,
                S::OK,
            )
            .await;
    }
    let first = client
        .json(
            M::GET,
            MAINTENANCE,
            &format!("{}?limit=2", window_of(&"srv-01")),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let reasons = |page: &Value| -> Vec<String> {
        page["windows"]
            .as_array()
            .expect("windows")
            .iter()
            .map(|w| w["reason"].as_str().expect("a reason").to_owned())
            .collect()
    };
    assert_eq!(reasons(&first), ["third", "second"]);
    let rest = client
        .json(
            M::GET,
            MAINTENANCE,
            &format!("{}?limit=2&before={}", window_of(&srv_id), first["next"]),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(reasons(&rest), ["staging mimikatz"]);
    assert_eq!(rest["next"], Value::Null);
    for bad in ["limit=0", "before=x"] {
        client
            .json(
                M::GET,
                MAINTENANCE,
                &format!("{}?{bad}", window_of(&srv_id)),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    for host in ["999999", "win10%2001"] {
        client
            .json(
                M::GET,
                MAINTENANCE,
                &window_of(&host),
                r,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }

    // test_maintenance_permissions
    for (method, token, body) in [
        (
            M::POST,
            r,
            Send::Json(json!({"minutes": 30, "reason": "staging"})),
        ),
        (
            M::POST,
            a,
            Send::Json(json!({"minutes": 30, "reason": "staging"})),
        ),
        (M::DELETE, r, Send::Nothing),
        (M::GET, l, Send::Nothing),
    ] {
        client
            .json(
                method,
                MAINTENANCE,
                &window_of(&"prod-web-03"),
                token,
                body,
                S::FORBIDDEN,
            )
            .await;
    }
    assert_eq!(
        root_count(stack).await,
        roots + 2,
        "a refused permission alerts nobody"
    );

    // test_removing_a_test_host_ends_its_maintenance_window
    let window = client
        .json(
            M::POST,
            MAINTENANCE,
            &window_of(&srv_id),
            l,
            Send::Json(json!({"minutes": 30, "reason": "its host goes"})),
            S::CREATED,
        )
        .await;
    let removed = client
        .call(
            M::DELETE,
            TEST_HOST,
            &at(TEST_HOST, &srv_id),
            a,
            Send::Nothing,
        )
        .await;
    assert_eq!(removed.status(), S::NO_CONTENT);
    let after = client
        .json(
            M::GET,
            MAINTENANCE,
            &window_of(&"srv-01"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let last = &after["windows"][0];
    assert_eq!(
        (
            &last["maintenance_id"],
            &last["end_reason"],
            &last["test_host_id"]
        ),
        (&window["maintenance_id"], &json!("ended"), &Value::Null)
    );
    assert!(last["ended_at"].is_string());
    client
        .json(
            M::GET,
            TEST_HOST,
            &at(TEST_HOST, &srv_id),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
}

/// The runs' lists, feeds, results, history and comments, the decisions, and the test hosts' paging and
/// exports (PLAN.md 7.10 batch 5, part 5b): ace3's `tests/aceapi_v2/svs/test_run_reads.py`,
/// `test_run_results.py`, `test_run_page_reads.py` (its detail and history), `test_expectations.py`, and
/// `test_test_hosts.py`'s `test_a_change_from_a_stale_form_is_refused`,
/// `test_the_listing_pages_by_hostname` and `test_exports`, each case named where it's ported. What
/// isn't here: `TestAlerts` and `test_review_blockers` (batches 6 and 7), and
/// `test_a_config_key_is_refused`, since a key that belongs to nobody is an actor here and decides. The
/// stack's exports hold two rows, so each export is read narrowed to that and refused wider.
pub(crate) async fn svs_run_reads(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let db = stack.test_db.db();
    let reader = key(stack, &["svs:run_read"]).await;
    let launcher = key(stack, &["svs:run_register"]).await;
    let manager = key(stack, &["svs:run_manage", "svs:run_read"]).await;
    let admin = key(stack, &["svs:admin", "svs:run_read"]).await;
    let (r, l, m, a) = (
        Some(reader.as_str()),
        Some(launcher.as_str()),
        Some(manager.as_str()),
        Some(admin.as_str()),
    );
    let (_, author) = session_of(stack, "svs-author", &["svs:run_manage", "svs:run_read"]).await;
    let (_, other) = session_of(stack, "svs-other", &["svs:run_manage", "svs:run_read"]).await;
    let (author, other) = (Some(author.as_str()), Some(other.as_str()));
    catalog_test(
        stack,
        31,
        "T1566.001",
        "A read run's test",
        &["windows", "linux"],
        "powershell",
        false,
    )
    .await;
    let guid = catalog_guid(31);
    let since = chrono::Utc::now();

    // three hosts and a run on each, in one batch, by one launcher; the first started
    let mut runs = Vec::new();
    for (n, platform) in [(1, "windows"), (2, "windows"), (3, "linux")] {
        let host = format!("feed-{n}");
        client
            .json(
                M::POST,
                TEST_HOSTS,
                TEST_HOSTS,
                a,
                Send::Json(json!({"hostname": host, "platform": platform})),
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
                    "test_guid": guid, "targets": [{"hostname": host}], "launcher": "feedart",
                    "batch_id": format!("feed-batch-{}", n.min(2)),
                })),
                S::CREATED,
            )
            .await;
        runs.push(run["run_id"].as_str().expect("a run").to_owned());
    }
    let (first, second, third) = (runs[0].as_str(), runs[1].as_str(), runs[2].as_str());
    let run_path = |route: &str, run: &str| route.replace("{run_id}", run);
    client
        .json(
            M::POST,
            RUN_START,
            &run_path(RUN_START, first),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;
    // its cleanup, so its log has more events than an export of the stack holds
    client
        .json(
            M::POST,
            RUN_CLEANUP,
            &run_path(RUN_CLEANUP, first),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;
    let mine = "f=launcher:feedart";

    // test_newest_first_in_pages, test_a_row
    let page = client
        .json(
            M::GET,
            RUNS,
            &format!("{RUNS}?{mine}&limit=2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let listed: Vec<&str> = page["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .map(|run| run["run_id"].as_str().expect("an id"))
        .collect();
    assert_eq!(listed, [third, second]);
    let next = page["next"].as_str().expect("a next page");
    let rest = client
        .json(
            M::GET,
            RUNS,
            &format!("{RUNS}?{mine}&limit=2&cursor={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let row = &rest["runs"][0];
    assert_eq!(rest["next"], Value::Null);
    assert_eq!(
        (
            &row["run_id"],
            &row["state"],
            &row["test_name"],
            &row["technique"],
            &row["platform"],
            &row["launcher"],
            &row["batch_id"],
            &row["owner"],
            &row["needs_attention"],
            &row["result_hit"],
            &row["alerts"],
            &row["targets"][0]["hostname"]
        ),
        (
            &json!(first),
            &json!("started"),
            &json!("A read run's test"),
            &json!("T1566.001"),
            &json!("windows"),
            &json!("feedart"),
            &json!("feed-batch-1"),
            &Value::Null,
            &json!(false),
            &json!(0),
            &json!(0),
            &json!("feed-1")
        )
    );

    // a run's result, which batch 6's attribution will give rows through the computation: here its rows
    // are written as a computation leaves them
    for (run, signature, status, alerts) in [
        (first, "sig-hit", "hit", 2),
        (first, "sig-missing", "missing", 0),
        (first, "sig-candidate", "candidate", 1),
        (second, "sig-hit", "candidate", 1),
    ] {
        sqlx::query(
            "INSERT INTO svs.run_results
                 (run_id, signature_uuid, signature_family, signature_name, status, alert_count)
             VALUES ((SELECT id FROM svs.runs WHERE uuid = $1::uuid), $2, 'yara', '<b>rule</b>', $3, $4)",
        )
        .bind(run)
        .bind(signature)
        .bind(status)
        .bind(alerts)
        .execute(db.pool())
        .await
        .expect("a result row");
    }

    // test_a_rows_result_and_alerts, test_detail
    let detail = client
        .json(M::GET, RUN, &run_path(RUN, first), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (
            &detail["result_hit"],
            &detail["result_expected"],
            &detail["result_missing"],
            &detail["result_candidate"],
            &detail["result_stale"],
            &detail["test_name"],
            &detail["needs_attention"],
            &detail["log_search_url"]
        ),
        (
            &json!(1),
            &json!(2),
            &json!(1),
            &json!(1),
            &json!(false),
            &json!("A read run's test"),
            &json!(false),
            &Value::Null
        )
    );

    // test_filters, test_count, test_a_bad_filter_is_422, test_a_bad_cursor_is_400
    for (filter, expected) in [
        ("f=state:started", 1),
        ("f=!state:started", 2),
        ("f=platform:linux", 1),
        ("f=batch:FEED-BATCH-2", 2),
        ("f=has_missing:true", 1),
        ("f=has_candidates:true", 2),
        ("f=technique:T1566", 3),
        ("f=target:feed-2", 1),
        ("f=needs_attention:true", 0),
    ] {
        let counted = client
            .json(
                M::GET,
                RUN_COUNT,
                &format!("{RUN_COUNT}?{mine}&{filter}"),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        assert_eq!(counted, json!({"count": expected}), "{filter}");
    }
    for bad in [
        "f=state:finished",
        "f=surprise:1",
        "f=created:soon",
        "tz=Mars/Olympus",
        "changed_since=yesterday",
    ] {
        for route in [
            RUNS,
            RUN_COUNT,
            RUN_BATCHES,
            RUN_EVENT_FEED,
            RUN_RESULT_FEED,
            RUN_ATTRIBUTION_FEED,
        ] {
            // a count takes no changed_since, and so refuses nothing about it
            if route == RUN_COUNT && bad.starts_with("changed_since") {
                continue;
            }
            client
                .json(
                    M::GET,
                    route,
                    &format!("{route}?{bad}"),
                    r,
                    Send::Nothing,
                    S::BAD_REQUEST,
                )
                .await;
        }
    }
    for route in [
        RUNS,
        RUN_BATCHES,
        RUN_EVENT_FEED,
        RUN_RESULT_FEED,
        RUN_ATTRIBUTION_FEED,
    ] {
        for bad in ["cursor=garbage", "limit=0", "limit=1001"] {
            client
                .json(
                    M::GET,
                    route,
                    &format!("{route}?{bad}"),
                    r,
                    Send::Nothing,
                    S::BAD_REQUEST,
                )
                .await;
        }
    }
    // a cursor of one order doesn't page the other
    let error = client
        .json(
            M::GET,
            RUNS,
            &format!("{RUNS}?{mine}&changed_since=2020-01-01T00:00:00Z&cursor={next}"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|e| e.contains("ordered by created, not updated_at")),
        "{error}"
    );

    // test_a_changed_run_comes_back, test_the_future_is_empty
    let changed = client
        .json(
            M::GET,
            RUNS,
            &format!("{RUNS}?{mine}&changed_since=2020-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let order: Vec<&str> = changed["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .map(|run| run["run_id"].as_str().expect("an id"))
        .collect();
    assert_eq!(
        order,
        [second, third, first],
        "the started run changed last"
    );
    let future = client
        .json(
            M::GET,
            RUNS,
            &format!("{RUNS}?changed_since=2099-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(future["runs"], json!([]));

    // TestBatches
    let batches = client
        .json(
            M::GET,
            RUN_BATCHES,
            &format!("{RUN_BATCHES}?{mine}&limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let batch = &batches["batches"][0];
    assert_eq!(
        (
            &batch["batch_id"],
            &batch["runs"],
            &batch["states"]["created"],
            &batch["states"]["closed"],
            &batch["result_candidate"]
        ),
        (
            &json!("feed-batch-2"),
            &json!(2),
            &json!(2),
            &json!(0),
            &json!(1)
        )
    );
    let older = client
        .json(
            M::GET,
            RUN_BATCHES,
            &format!(
                "{RUN_BATCHES}?{mine}&limit=1&cursor={}",
                batches["next"].as_str().expect("a next page")
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &older["batches"][0]["batch_id"],
            &older["batches"][0]["result_hit"],
            &older["batches"][0]["result_expected"],
            &older["next"]
        ),
        (&json!("feed-batch-1"), &json!(1), &json!(2), &Value::Null)
    );

    // TestEvents: the feed, in (updated_at, id) order
    let feed = client
        .json(
            M::GET,
            RUN_EVENT_FEED,
            &format!("{RUN_EVENT_FEED}?{mine}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let events = feed["events"].as_array().expect("events");
    assert!(events.len() >= 4, "{feed}");
    assert_eq!(events[0]["kind"], "registered");
    assert!(events.iter().all(|event| event["updated_at"].is_string()));
    let of_third = client
        .json(
            M::GET,
            RUN_EVENT_FEED,
            &format!("{RUN_EVENT_FEED}?{mine}&f=platform:linux"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        of_third["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| (event["run_id"].as_str(), event["kind"].as_str()))
            .collect::<Vec<_>>(),
        [(Some(third), Some("registered"))]
    );

    // test_the_feed_takes_the_runs_filters
    let results = client
        .json(
            M::GET,
            RUN_RESULT_FEED,
            &format!("{RUN_RESULT_FEED}?{mine}&f=batch:feed-batch-2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        results["results"]
            .as_array()
            .expect("results")
            .iter()
            .map(|row| (row["run_id"].as_str(), row["status"].as_str()))
            .collect::<Vec<_>>(),
        [(Some(second), Some("candidate"))]
    );

    // test_a_runs_result, test_a_run_without_a_result
    let result = client
        .json(
            M::GET,
            RUN_RESULTS,
            &format!("{}?limit=2", run_path(RUN_RESULTS, first)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(result["results"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        (
            &result["results"][0]["signature_uuid"],
            &result["results"][0]["signature_name"],
            &result["results"][0]["alert_count"],
            &result["stale"],
            &result["computed_at"]
        ),
        (
            &json!("sig-hit"),
            &json!("<b>rule</b>"),
            &json!(2),
            &json!(false),
            &Value::Null
        )
    );
    let after = result["next"].as_i64().expect("a next page");
    let last = client
        .json(
            M::GET,
            RUN_RESULTS,
            &format!("{}?after={after}", run_path(RUN_RESULTS, first)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&last["results"][0]["status"], &last["next"]),
        (&json!("candidate"), &Value::Null)
    );
    let none = client
        .json(
            M::GET,
            RUN_RESULTS,
            &run_path(RUN_RESULTS, third),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        none,
        json!({"results": [], "next": null, "stale": false, "computed_at": null})
    );

    // TestHistory: test_a_first_run, test_bad_requests
    let history = client
        .json(
            M::GET,
            RUN_HISTORY,
            &run_path(RUN_HISTORY, second),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        history,
        json!({"runs": [], "signatures": [{"signature_uuid": "sig-hit", "statuses": []}]})
    );
    for bad in ["runs=0", "runs=51", "runs=many"] {
        client
            .json(
                M::GET,
                RUN_HISTORY,
                &format!("{}?{bad}", run_path(RUN_HISTORY, second)),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::GET,
            RUN_RESULTS,
            &format!("{}?limit=0", run_path(RUN_RESULTS, first)),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // TestSuppressionShare's test_nothing_reviewed
    let share = client
        .json(
            M::GET,
            RUN_SUPPRESSION,
            RUN_SUPPRESSION,
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        share,
        json!({
            "missing": 0, "possibly_suppressed": 0, "share": null, "reviewed_runs": 0,
            "first_reviewed_at": null, "trigger_reached": false, "reconsider": false,
        })
    );

    // a run's own routes: an id that isn't one, and a run that isn't there
    let nowhere = Uuid::from_u128(0xFEED).to_string();
    for route in [RUN_RESULTS, RUN_ATTRIBUTIONS, RUN_HISTORY, RUN_COMMENTS] {
        client
            .json(
                M::GET,
                route,
                &run_path(route, "not-a-run"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::GET,
                route,
                &run_path(route, &nowhere),
                r,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }

    // the attributions (PLAN.md 7.10 batch 6): the rows the core's SVS hook writes at the end of an
    // alert's pass, here as it leaves them: three of the first run's, one of the second's
    let alert = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, description, event_time_source, alerted_at)
         VALUES ($1, 'correlation', 'a test''s alert', 'unset', now())",
    )
    .bind(alert)
    .execute(db.pool())
    .await
    .expect("an alert");
    for (run, detections) in [(first, 3), (second, 1)] {
        for n in 0..detections {
            sqlx::query(
                "WITH d AS (
                     INSERT INTO analysis.detections
                         (root_id, description, signature_uuid, signature_family)
                     VALUES ($2, 'detection ' || $3, 'sig-hit', 'yara') RETURNING id)
                 INSERT INTO svs.attributions
                     (run_id, root_id, detection_id, confidence, source, scan_point, actor,
                      event_time, event_time_source)
                 SELECT (SELECT id FROM svs.runs WHERE uuid = $1::uuid), $2, d.id, 'marker', 'router',
                        'root_details', '{\"kind\": \"internal\", \"id\": \"svs\"}', now(),
                        'query_time'
                 FROM d",
            )
            .bind(run)
            .bind(alert)
            .bind(format!("{run}-{n}"))
            .execute(db.pool())
            .await
            .expect("an attribution");
        }
    }
    // the feed takes the runs' filters; a row says how its detection was attributed
    let feed = client
        .json(
            M::GET,
            RUN_ATTRIBUTION_FEED,
            &format!("{RUN_ATTRIBUTION_FEED}?{mine}&f=batch:feed-batch-2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(feed["next"], Value::Null);
    let row = &feed["attributions"][0];
    assert_eq!(feed["attributions"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        (
            &row["run_id"],
            &row["alert"],
            &row["signature_uuid"],
            &row["signature_family"],
            &row["confidence"],
            &row["late"],
            &row["cleanup"],
            &row["event_time_source"],
            &row["fallback_time"],
            &row["source"],
            &row["scan_point"]
        ),
        (
            &json!(second),
            &json!(alert),
            &json!("sig-hit"),
            &json!("yara"),
            &json!("marker"),
            &json!(false),
            &json!(false),
            &json!("query_time"),
            &json!(true),
            &json!("router"),
            &json!("root_details")
        )
    );
    assert_eq!(
        (
            &row["actor"],
            &row["removed_at"],
            &row["removed_by"],
            &row["kept_at"]
        ),
        (
            &json!({"kind": "internal", "id": "svs", "name": null}),
            &Value::Null,
            &Value::Null,
            &Value::Null
        )
    );
    assert!(row["detection"].is_i64() && row["updated_at"].is_string());
    // the feed pages by its cursor
    let page = client
        .json(
            M::GET,
            RUN_ATTRIBUTION_FEED,
            &format!("{RUN_ATTRIBUTION_FEED}?{mine}&limit=3"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["attributions"].as_array().map(Vec::len), Some(3));
    let next = page["next"].as_str().expect("a next page");
    let rest = client
        .json(
            M::GET,
            RUN_ATTRIBUTION_FEED,
            &format!("{RUN_ATTRIBUTION_FEED}?{mine}&limit=3&cursor={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (rest["attributions"].as_array().map(Vec::len), &rest["next"]),
        (Some(1), &Value::Null)
    );
    // one run's, in id order, a page at a time
    let mine_page = client
        .json(
            M::GET,
            RUN_ATTRIBUTIONS,
            &format!("{}?limit=2", run_path(RUN_ATTRIBUTIONS, first)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(mine_page["attributions"].as_array().map(Vec::len), Some(2));
    let after = mine_page["next"].as_i64().expect("a next page");
    let last = client
        .json(
            M::GET,
            RUN_ATTRIBUTIONS,
            &format!("{}?after={after}", run_path(RUN_ATTRIBUTIONS, first)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (last["attributions"].as_array().map(Vec::len), &last["next"]),
        (Some(1), &Value::Null)
    );
    assert!(last["attributions"][0]["id"].as_i64() > Some(after));
    client
        .json(
            M::GET,
            RUN_ATTRIBUTIONS,
            &format!("{}?limit=0", run_path(RUN_ATTRIBUTIONS, first)),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // TestExport: each export, narrowed to what the stack's exports hold, then refused wider
    let export = |route: &str, format: &str, run: &str| {
        route.replace("{format}", format).replace("{run_id}", run)
    };
    let exports: [(&str, &str, String, usize); 8] = [
        // (route, run, the narrow query, its rows)
        (RUNS_EXPORT, "", format!("{mine}&f=batch:feed-batch-2"), 2),
        (RUN_BATCHES_EXPORT, "", mine.to_owned(), 2),
        (
            RUN_EVENT_FEED_EXPORT,
            "",
            format!("{mine}&f=batch:feed-batch-2"),
            2,
        ),
        (
            RUN_RESULT_FEED_EXPORT,
            "",
            format!("{mine}&f=batch:feed-batch-2"),
            1,
        ),
        (
            RUN_ATTRIBUTION_FEED_EXPORT,
            "",
            format!("{mine}&f=batch:feed-batch-2"),
            1,
        ),
        (RUN_EVENTS_EXPORT, third, String::new(), 1),
        (RUN_RESULTS_EXPORT, second, String::new(), 1),
        (RUN_ATTRIBUTIONS_EXPORT, second, String::new(), 1),
    ];
    for (route, run, narrow, rows) in &exports {
        let path = |format: &str, query: &str| format!("{}?{query}", export(route, format, run));
        let response = client
            .call(M::GET, route, &path("ndjson", narrow), r, Send::Nothing)
            .await;
        assert_eq!(response.status(), S::OK, "{route}");
        assert_eq!(
            response.headers()["content-type"],
            "application/x-ndjson",
            "{route}"
        );
        let text = response.text().await.expect("a body");
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of JSON"))
            .collect();
        assert_eq!(lines.len(), *rows, "{route}: {text}");
        let response = client
            .call(M::GET, route, &path("csv", narrow), r, Send::Nothing)
            .await;
        assert_eq!(response.status(), S::OK, "{route}");
        assert!(
            response.headers()["content-type"]
                .to_str()
                .expect("text")
                .starts_with("text/csv"),
            "{route}"
        );
        let csv = response.text().await.expect("a body");
        assert_eq!(
            csv.lines().count(),
            rows + 1,
            "{route}: a header and the rows: {csv}"
        );
        // a format that isn't one, and for a listing a filter that isn't one, before the first byte
        client
            .json(
                M::GET,
                route,
                &path("xlsx", narrow),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        if run.is_empty() {
            client
                .json(
                    M::GET,
                    route,
                    &path("csv", "f=state:finished"),
                    r,
                    Send::Nothing,
                    S::BAD_REQUEST,
                )
                .await;
        }
    }
    // the runs' CSV: test_runs
    let csv = client
        .call(
            M::GET,
            RUNS_EXPORT,
            &format!("{}?{mine}&f=platform:linux", export(RUNS_EXPORT, "csv", "")),
            r,
            Send::Nothing,
        )
        .await
        .text()
        .await
        .expect("a body");
    let mut lines = csv.lines();
    let header: Vec<&str> = lines.next().expect("a header").split(',').collect();
    let cells: Vec<&str> = lines.next().expect("a row").split(',').collect();
    let column = |name: &str| cells[header.iter().position(|h| *h == name).expect(name)];
    assert_eq!(
        (
            column("run_id"),
            column("targets"),
            column("state"),
            column("result_hit")
        ),
        (third, "feed-3", "created", "0")
    );
    // wider than the stack's exports hold: the run with three result rows, and the started run's log
    for (route, run, query) in [
        (RUNS_EXPORT, "", mine),
        (RUN_EVENT_FEED_EXPORT, "", mine),
        (RUN_RESULT_FEED_EXPORT, "", mine),
        (RUN_ATTRIBUTION_FEED_EXPORT, "", mine),
        (RUN_BATCHES_EXPORT, "", ""),
        (RUN_EVENTS_EXPORT, first, ""),
        (RUN_RESULTS_EXPORT, first, ""),
        (RUN_ATTRIBUTIONS_EXPORT, first, ""),
    ] {
        // the batches of every run of the stack: the three of test_runs.py's too
        if route == RUN_BATCHES_EXPORT {
            sqlx::query("UPDATE svs.runs SET batch_id = 'feed-batch-3' WHERE uuid = $1::uuid")
                .bind(third)
                .execute(db.pool())
                .await
                .expect("a third batch");
        }
        client
            .json(
                M::GET,
                route,
                &format!("{}?{query}", export(route, "csv", run)),
                r,
                Send::Nothing,
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
    }
    for route in [
        RUN_EVENTS_EXPORT,
        RUN_RESULTS_EXPORT,
        RUN_ATTRIBUTIONS_EXPORT,
    ] {
        client
            .json(
                M::GET,
                route,
                &export(route, "csv", "not-a-run"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::GET,
                route,
                &export(route, "csv", &nowhere),
                r,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }

    // a run's comments: anyone who manages runs adds one, and only its author changes or deletes it
    let comments = run_path(RUN_COMMENTS, first);
    let added = client
        .json(
            M::POST,
            RUN_COMMENTS,
            &comments,
            author,
            Send::Json(json!({"comment": "  <script>alert(1)</script>\r\nsecond line "})),
            S::CREATED,
        )
        .await;
    assert_eq!(
        (&added["comment"], &added["user"], &added["run_id"]),
        (
            &json!("<script>alert(1)</script>\nsecond line"),
            &json!("svs-author"),
            &json!(first)
        )
    );
    let comment = |id: &Value| {
        RUN_COMMENT
            .replace("{run_id}", first)
            .replace("{id}", &id.to_string())
    };
    let listed = client
        .json(M::GET, RUN_COMMENTS, &comments, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed, json!([added]));
    let edited = client
        .json(
            M::PATCH,
            RUN_COMMENT,
            &comment(&added["id"]),
            author,
            Send::Json(json!({"comment": "edited"})),
            S::OK,
        )
        .await;
    assert_eq!(edited["comment"], "edited");
    // another manager's, a reader's, and a key that belongs to nobody
    for (method, send) in [
        (M::PATCH, Send::Json(json!({"comment": "theirs"}))),
        (M::DELETE, Send::Nothing),
    ] {
        let refused = client
            .json(
                method,
                RUN_COMMENT,
                &comment(&added["id"]),
                other,
                send,
                S::FORBIDDEN,
            )
            .await;
        assert_eq!(
            refused["error"],
            "only its author changes or deletes a comment"
        );
    }
    let nobody = client
        .json(
            M::POST,
            RUN_COMMENTS,
            &comments,
            m,
            Send::Json(json!({"comment": "from a service's key"})),
            S::BAD_REQUEST,
        )
        .await;
    assert!(
        nobody["error"]
            .as_str()
            .is_some_and(|e| e.contains("records who took it")),
        "{nobody}"
    );
    for bad in [
        json!({"comment": ""}),
        json!({"comment": "x".repeat(16385)}),
        json!({"text": "x"}),
    ] {
        client
            .json(
                M::POST,
                RUN_COMMENTS,
                &comments,
                author,
                Send::Json(bad.clone()),
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::PATCH,
                RUN_COMMENT,
                &comment(&added["id"]),
                author,
                Send::Json(bad),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            RUN_COMMENTS,
            &comments,
            author,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PATCH,
            RUN_COMMENT,
            &comment(&added["id"]),
            author,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_COMMENTS,
            &run_path(RUN_COMMENTS, &nowhere),
            author,
            Send::Json(json!({"comment": "x"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::POST,
            RUN_COMMENTS,
            &run_path(RUN_COMMENTS, "not-a-run"),
            author,
            Send::Json(json!({"comment": "x"})),
            S::BAD_REQUEST,
        )
        .await;
    // a comment of another run, and one that isn't there or isn't an id
    let elsewhere = RUN_COMMENT
        .replace("{run_id}", second)
        .replace("{id}", &added["id"].to_string());
    for (path, status) in [
        (elsewhere.as_str(), S::NOT_FOUND),
        (&comment(&json!(999_999_999)), S::NOT_FOUND),
        (&comment(&json!("first")).replace('"', ""), S::BAD_REQUEST),
    ] {
        client
            .json(
                M::PATCH,
                RUN_COMMENT,
                path,
                author,
                Send::Json(json!({"comment": "x"})),
                status,
            )
            .await;
        client
            .json(M::DELETE, RUN_COMMENT, path, author, Send::Nothing, status)
            .await;
    }
    let deleted = client
        .call(
            M::DELETE,
            RUN_COMMENT,
            &comment(&added["id"]),
            author,
            Send::Nothing,
        )
        .await;
    assert_eq!(deleted.status(), S::NO_CONTENT);
    let listed = client
        .json(M::GET, RUN_COMMENTS, &comments, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed, json!([]));

    // test_expectations.py: TestExpectations' test_decide_list_and_remove and test_per_platform
    let signature = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";
    let expectation = |platform: &str, signature: &str| {
        EXPECTATION
            .replace("{guid}", &guid.to_string())
            .replace("{platform}", platform)
            .replace("{signature_uuid}", signature)
    };
    let decided = client
        .json(
            M::PUT,
            EXPECTATION,
            &expectation("Windows", signature),
            m,
            Send::Json(json!({"state": "expected", "reason": "the macro", "run_id": first})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &decided["state"],
            &decided["platform"],
            &decided["reason"],
            &decided["decided_from_run_id"],
            &decided["decided_by"]["kind"],
            &decided["test_guid"]
        ),
        (
            &json!("expected"),
            &json!("windows"),
            &json!("the macro"),
            &json!(first),
            &json!("api_key"),
            &json!(guid)
        )
    );
    // the decision is in the run's log, and the run's result is to recompute
    let log = client
        .json(
            M::GET,
            RUN_EVENTS,
            &run_path(RUN_EVENTS, first),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert!(
        log["events"]
            .as_array()
            .expect("events")
            .iter()
            .any(|event| event["kind"] == "candidate_decision"
                && event["details"]["signature_uuid"] == signature),
        "{log}"
    );
    let stale = client
        .json(M::GET, RUN, &run_path(RUN, first), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(stale["result_stale"], true);
    client
        .json(
            M::PUT,
            EXPECTATION,
            &expectation("linux", signature),
            m,
            Send::Json(json!({"state": "rejected"})),
            S::OK,
        )
        .await;

    // TestConflictingDecisions: test_a_candidate_decided_twice
    let candidate = "8e2d3b5f-6c7a-4d4e-8f90-1b2c3d4e5f6a";
    let (status, first_decision) = with_headers(
        client,
        M::PUT,
        EXPECTATION,
        &expectation("windows", candidate),
        &manager,
        &[("If-None-Match", "*")],
        json!({"state": "expected"}),
    )
    .await;
    assert_eq!(status, S::OK, "{first_decision}");
    let (status, second_decision) = with_headers(
        client,
        M::PUT,
        EXPECTATION,
        &expectation("windows", candidate),
        &manager,
        &[("If-None-Match", "*")],
        json!({"state": "rejected"}),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED);
    assert!(
        second_decision["error"]
            .as_str()
            .is_some_and(|e| e.ends_with("was decided by someone else since you loaded it")),
        "{second_decision}"
    );
    let seen = first_decision["updated_at"].as_str().expect("a time");
    let (status, changed) = with_headers(
        client,
        M::PUT,
        EXPECTATION,
        &expectation("windows", candidate),
        &manager,
        &[("If-Match", &format!("\"{seen}\""))],
        json!({"state": "rejected"}),
    )
    .await;
    assert_eq!((status, &changed["state"]), (S::OK, &json!("rejected")));
    let (status, _) = with_headers(
        client,
        M::PUT,
        EXPECTATION,
        &expectation("windows", candidate),
        &manager,
        &[("If-Match", seen)],
        json!({"state": "expected"}),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED);
    // preconditions that aren't ones
    for headers in [
        vec![("If-Match", "yesterday")],
        vec![("If-None-Match", "\"abc\"")],
        vec![("If-Match", seen), ("If-None-Match", "*")],
    ] {
        for (route, path) in [
            (EXPECTATION, expectation("windows", candidate)),
            (
                TEST_IGNORE,
                TEST_IGNORE
                    .replace("{guid}", &guid.to_string())
                    .replace("{signature_uuid}", candidate),
            ),
            (
                GLOBAL_IGNORE,
                GLOBAL_IGNORE.replace("{signature_uuid}", candidate),
            ),
        ] {
            let token = if route == GLOBAL_IGNORE {
                &admin
            } else {
                &manager
            };
            let (status, body) = with_headers(
                client,
                M::PUT,
                route,
                &path,
                token,
                &headers,
                json!({"state": "expected"}),
            )
            .await;
            assert_eq!(status, S::BAD_REQUEST, "{route}: {body}");
        }
    }

    // test_errors
    for (path, body, status) in [
        (
            expectation("macos", signature),
            json!({"state": "expected"}),
            S::BAD_REQUEST,
        ),
        (
            expectation("windows", "not a uuid"),
            json!({"state": "expected"}),
            S::BAD_REQUEST,
        ),
        (
            expectation("windows", signature),
            json!({"state": "candidate"}),
            S::BAD_REQUEST,
        ),
        (
            expectation("linux", signature),
            json!({"state": "expected", "run_id": first}),
            S::BAD_REQUEST,
        ),
        (
            expectation("windows", signature),
            json!({"state": "expected", "run_id": "not-a-run"}),
            S::BAD_REQUEST,
        ),
        (
            expectation("windows", signature),
            json!({"state": "expected", "surprise": 1}),
            S::BAD_REQUEST,
        ),
        (
            EXPECTATION
                .replace("{guid}", &nowhere)
                .replace("{platform}", "windows")
                .replace("{signature_uuid}", signature),
            json!({"state": "expected"}),
            S::NOT_FOUND,
        ),
    ] {
        client
            .json(M::PUT, EXPECTATION, &path, m, Send::Json(body), status)
            .await;
    }
    client
        .json(
            M::PUT,
            EXPECTATION,
            &expectation("windows", signature),
            m,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;

    // test_paging_changed_since_and_exports
    let of_test = format!("test={guid}");
    let listed = client
        .json(
            M::GET,
            EXPECTATIONS,
            &format!("{EXPECTATIONS}?{of_test}&limit=2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed["expectations"].as_array().map(Vec::len), Some(2));
    let rest = client
        .json(
            M::GET,
            EXPECTATIONS,
            &format!(
                "{EXPECTATIONS}?{of_test}&limit=2&cursor={}",
                listed["next"].as_str().expect("a next page")
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            rest["expectations"].as_array().map(Vec::len),
            &rest["expectations"][0]["signature_uuid"],
            &rest["next"]
        ),
        (Some(1), &json!(candidate), &Value::Null)
    );
    let on_linux = client
        .json(
            M::GET,
            EXPECTATIONS,
            &format!(
                "{EXPECTATIONS}?{of_test}&platform=linux&state=rejected&signature={signature}"
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(on_linux["expectations"].as_array().map(Vec::len), Some(1));
    let changed = client
        .json(
            M::GET,
            EXPECTATIONS,
            &format!("{EXPECTATIONS}?{of_test}&changed_since=2020-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        changed["expectations"]
            .as_array()
            .expect("decisions")
            .last()
            .map(|e| &e["signature_uuid"]),
        Some(&json!(candidate)),
        "the decision changed last comes last"
    );
    for bad in [
        "state=candidate",
        "limit=0",
        "cursor=garbage",
        "changed_since=soon",
    ] {
        client
            .json(
                M::GET,
                EXPECTATIONS,
                &format!("{EXPECTATIONS}?{bad}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // TestIgnores: test_a_tests_and_global_ignores, and test_an_ignore_added_twice_and_a_stale_reason
    let test_ignore = |signature: &str| {
        TEST_IGNORE
            .replace("{guid}", &guid.to_string())
            .replace("{signature_uuid}", signature)
    };
    let global_ignore = |signature: &str| GLOBAL_IGNORE.replace("{signature_uuid}", signature);
    let noise = "9f3e4c60-7d8b-4e5f-9a01-2c3d4e5f6a7b";
    for (route, path, token, scope) in [
        (TEST_IGNORE, test_ignore(noise), &manager, "test"),
        (GLOBAL_IGNORE, global_ignore(noise), &admin, "global"),
    ] {
        let (status, added) = with_headers(
            client,
            M::PUT,
            route,
            &path,
            token,
            &[("If-None-Match", "*")],
            json!({"reason": "winrm"}),
        )
        .await;
        assert_eq!(status, S::OK, "{added}");
        assert_eq!(
            (&added["scope"], &added["reason"], &added["signature_uuid"]),
            (&json!(scope), &json!("winrm"), &json!(noise))
        );
        let (status, _) = with_headers(
            client,
            M::PUT,
            route,
            &path,
            token,
            &[("If-None-Match", "*")],
            json!({"reason": "again"}),
        )
        .await;
        assert_eq!(status, S::PRECONDITION_FAILED, "{route}");
        let seen = added["updated_at"].as_str().expect("a time");
        let (status, replaced) = with_headers(
            client,
            M::PUT,
            route,
            &path,
            token,
            &[("If-Match", seen)],
            json!({"reason": "the launcher's own"}),
        )
        .await;
        assert_eq!(
            (status, &replaced["reason"]),
            (S::OK, &json!("the launcher's own"))
        );
        let (status, _) = with_headers(
            client,
            M::PUT,
            route,
            &path,
            token,
            &[("If-Match", seen)],
            json!({"reason": "stale"}),
        )
        .await;
        assert_eq!(status, S::PRECONDITION_FAILED, "{route}");
        let token = Some(token.as_str());
        for body in [json!({"reason": "x".repeat(4097)}), json!({"why": "x"})] {
            client
                .json(
                    M::PUT,
                    route,
                    &path,
                    token,
                    Send::Json(body),
                    S::BAD_REQUEST,
                )
                .await;
        }
        client
            .json(
                M::PUT,
                route,
                &path.replace(noise, "not%20a%20uuid"),
                token,
                Send::Json(json!({})),
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::PUT,
                route,
                &path,
                token,
                too_large(),
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
    }
    client
        .json(
            M::PUT,
            TEST_IGNORE,
            &TEST_IGNORE
                .replace("{guid}", &nowhere)
                .replace("{signature_uuid}", noise),
            m,
            Send::Json(json!({})),
            S::NOT_FOUND,
        )
        .await;
    // a manager ignores for a test, and only an admin for every test
    client
        .json(
            M::PUT,
            GLOBAL_IGNORE,
            &global_ignore(candidate),
            m,
            Send::Json(json!({})),
            S::FORBIDDEN,
        )
        .await;
    let listed = client
        .json(
            M::GET,
            IGNORES,
            &format!("{IGNORES}?{of_test}&signature={noise}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        listed["ignores"]
            .as_array()
            .expect("ignores")
            .iter()
            .map(|ignore| (ignore["scope"].as_str(), ignore["test_guid"].as_str()))
            .collect::<Vec<_>>(),
        [
            (Some("test"), Some(guid.to_string().as_str())),
            (Some("global"), None)
        ],
        "a test's ignores are its own and the global ones"
    );
    let global_only = client
        .json(
            M::GET,
            IGNORES,
            &format!("{IGNORES}?scope=global&signature={noise}&limit=1&changed_since=2020-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            global_only["ignores"].as_array().map(Vec::len),
            &global_only["next"]
        ),
        (Some(1), &Value::Null)
    );
    for bad in [
        "scope=everywhere",
        "limit=0",
        "cursor=garbage",
        "changed_since=soon",
    ] {
        client
            .json(
                M::GET,
                IGNORES,
                &format!("{IGNORES}?{bad}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // the decisions' exports: test_exports, both
    for (route, narrow, wide, rows) in [
        (
            EXPECTATIONS_EXPORT,
            format!("{of_test}&platform=linux"),
            of_test.clone(),
            1,
        ),
        (
            IGNORES_EXPORT,
            format!("{of_test}&signature={noise}"),
            String::new(),
            2,
        ),
    ] {
        let path = |format: &str, query: &str| format!("{}?{query}", export(route, format, ""));
        let text = client
            .call(M::GET, route, &path("ndjson", &narrow), r, Send::Nothing)
            .await
            .text()
            .await
            .expect("a body");
        assert_eq!(text.lines().count(), rows, "{route}: {text}");
        let csv = client
            .call(M::GET, route, &path("csv", &narrow), r, Send::Nothing)
            .await
            .text()
            .await
            .expect("a body");
        assert_eq!(csv.lines().count(), rows + 1, "{route}: {csv}");
        for bad in ["state=candidate&scope=everywhere", "changed_since=soon"] {
            client
                .json(
                    M::GET,
                    route,
                    &path("csv", bad),
                    r,
                    Send::Nothing,
                    S::BAD_REQUEST,
                )
                .await;
        }
        client
            .json(
                M::GET,
                route,
                &path("xlsx", &narrow),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        // a third ignore, so the ignores are more than an export holds
        if route == IGNORES_EXPORT {
            client
                .json(
                    M::PUT,
                    TEST_IGNORE,
                    &test_ignore(candidate),
                    m,
                    Send::Json(json!({})),
                    S::OK,
                )
                .await;
        }
        client
            .json(
                M::GET,
                route,
                &path("csv", &wide),
                r,
                Send::Nothing,
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
    }

    // removing: a decision, a test's ignore and a global one
    for (route, path, token, missing) in [
        (
            EXPECTATION,
            expectation("windows", candidate),
            m,
            expectation("windows", noise),
        ),
        (TEST_IGNORE, test_ignore(noise), m, test_ignore(signature)),
        (
            GLOBAL_IGNORE,
            global_ignore(noise),
            a,
            global_ignore(signature),
        ),
    ] {
        let removed = client
            .call(M::DELETE, route, &path, token, Send::Nothing)
            .await;
        assert_eq!(removed.status(), S::NO_CONTENT, "{route}");
        for path in [&path, &missing] {
            client
                .json(M::DELETE, route, path, token, Send::Nothing, S::NOT_FOUND)
                .await;
        }
        client
            .json(
                M::DELETE,
                route,
                &path
                    .replace(candidate, "not%20a%20uuid")
                    .replace(noise, "not%20a%20uuid"),
                token,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // TestSettings: test_set_read_and_remove
    let settings = TEST_SETTINGS.replace("{guid}", &guid.to_string());
    client
        .json(
            M::GET,
            TEST_SETTINGS,
            &settings,
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    let set = client
        .json(
            M::PUT,
            TEST_SETTINGS,
            &settings,
            m,
            Send::Json(json!({"observation_minutes": 90, "holds_host": true})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &set["observation_minutes"],
            &set["holds_host"],
            &set["set_by"]["kind"]
        ),
        (&json!(90), &json!(true), &json!("api_key"))
    );
    let read = client
        .json(M::GET, TEST_SETTINGS, &settings, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, set);
    for body in [
        json!({"observation_minutes": 0}),
        json!({"observation_minutes": 100_000}),
        json!({"observation_minutes": "long"}),
        json!({"minutes": 5}),
    ] {
        client
            .json(
                M::PUT,
                TEST_SETTINGS,
                &settings,
                m,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::PUT,
            TEST_SETTINGS,
            &settings,
            m,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let unknown = TEST_SETTINGS.replace("{guid}", &nowhere);
    client
        .json(
            M::PUT,
            TEST_SETTINGS,
            &unknown,
            m,
            Send::Json(json!({})),
            S::NOT_FOUND,
        )
        .await;
    let removed = client
        .call(M::DELETE, TEST_SETTINGS, &settings, m, Send::Nothing)
        .await;
    assert_eq!(removed.status(), S::NO_CONTENT);
    for path in [&settings, &unknown] {
        client
            .json(
                M::DELETE,
                TEST_SETTINGS,
                path,
                m,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }

    // TestExclusions (tests/aceapi_v2/svs/test_expectations.py, batch 10):
    // test_exclude_read_replace_and_bring_back, test_errors and test_permissions' exclusion lines
    let exclusion = TEST_EXCLUSION.replace("{guid}", &guid.to_string());
    let unknown = TEST_EXCLUSION.replace("{guid}", &nowhere);
    client
        .json(
            M::GET,
            TEST_EXCLUSION,
            &exclusion,
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    for body in [
        json!({}),
        json!({"reason": ""}),
        json!({"reason": "   "}),
        json!({"reason": "x".repeat(4097)}),
        json!({"reason": "x", "why": "y"}),
    ] {
        client
            .json(
                M::PUT,
                TEST_EXCLUSION,
                &exclusion,
                m,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    // a reader can't exclude
    client
        .json(
            M::PUT,
            TEST_EXCLUSION,
            &exclusion,
            r,
            Send::Json(json!({"reason": "x"})),
            S::FORBIDDEN,
        )
        .await;
    client
        .json(
            M::PUT,
            TEST_EXCLUSION,
            &exclusion,
            m,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PUT,
            TEST_EXCLUSION,
            &unknown,
            m,
            Send::Json(json!({"reason": "x"})),
            S::NOT_FOUND,
        )
        .await;
    let first = client
        .json(
            M::PUT,
            TEST_EXCLUSION,
            &exclusion,
            m,
            Send::Json(json!({"reason": "  no PowerShell on our endpoints "})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &first["test_guid"],
            &first["reason"],
            &first["excluded_by"]["kind"]
        ),
        (
            &json!(guid),
            &json!("no PowerShell on our endpoints"),
            &json!("api_key")
        )
    );
    let read = client
        .json(M::GET, TEST_EXCLUSION, &exclusion, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, first);
    let detail = client
        .json(
            M::GET,
            CATALOG_TEST,
            &CATALOG_TEST.replace("{guid}", &guid.to_string()),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &detail["test_state"],
            &detail["exclusion_reason"],
            &detail["excluded_at"],
            &detail["excluded_by"]
        ),
        (
            &json!("excluded"),
            &json!("no PowerShell on our endpoints"),
            &first["excluded_at"],
            &first["excluded_by"]
        )
    );
    // test_catalog.py's export of an excluded test carries its reason
    let exported = client
        .call(
            M::GET,
            CATALOG_TESTS_CSV,
            &format!("{CATALOG_TESTS_CSV}?f=excluded%3Atrue"),
            r,
            Send::Nothing,
        )
        .await;
    assert_eq!(exported.status(), S::OK);
    let exported = exported.text().await.expect("a body");
    let rows: Vec<&str> = exported.lines().collect();
    assert_eq!(rows.len(), 2, "{exported}");
    assert!(
        rows[1].starts_with(&guid.to_string())
            && rows[1].ends_with(",no PowerShell on our endpoints"),
        "{exported}"
    );
    // registering a run of it is refused with who, when and why, and a dry run says the same
    for route in [RUNS, RUNS_VALIDATE] {
        let refused = client
            .call(
                M::POST,
                route,
                route,
                l,
                Send::Json(json!({
                    "test_guid": guid, "targets": [{"hostname": "feed-1"}], "launcher": "feedart",
                })),
            )
            .await;
        let status = refused.status();
        let body: Value = refused.json().await.expect("a body");
        let said = body.to_string();
        assert!(
            said.contains(&format!("test {guid} is excluded from SVS: "))
                && said.contains(" UTC: no PowerShell on our endpoints"),
            "{route} {status} {said}"
        );
        if route == RUNS {
            assert_eq!(status, S::BAD_REQUEST, "{said}");
        }
    }
    // excluding it again replaces why; bringing it back is once
    let replaced = client
        .json(
            M::PUT,
            TEST_EXCLUSION,
            &exclusion,
            m,
            Send::Json(json!({"reason": "retired software"})),
            S::OK,
        )
        .await;
    assert_eq!(replaced["reason"], json!("retired software"));
    let removed = client
        .call(M::DELETE, TEST_EXCLUSION, &exclusion, m, Send::Nothing)
        .await;
    assert_eq!(removed.status(), S::NO_CONTENT);
    for path in [&exclusion, &unknown] {
        client
            .json(
                M::DELETE,
                TEST_EXCLUSION,
                path,
                m,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }
    let back = client
        .json(
            M::GET,
            CATALOG_TEST,
            &CATALOG_TEST.replace("{guid}", &guid.to_string()),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&back["excluded_at"], &back["exclusion_reason"]),
        (&Value::Null, &Value::Null)
    );
    assert_ne!(back["test_state"], json!("excluded"));

    // test_test_hosts.py: test_the_listing_pages_by_hostname
    let hosts = client
        .json(
            M::GET,
            TEST_HOSTS,
            &format!(
                "{TEST_HOSTS}?limit=2&changed_since={}",
                since.to_rfc3339().replace('+', "%2B")
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let names = |page: &Value| -> Vec<String> {
        page["hosts"]
            .as_array()
            .expect("hosts")
            .iter()
            .map(|host| host["hostname"].as_str().expect("a name").to_owned())
            .collect()
    };
    assert_eq!(names(&hosts), ["feed-1", "feed-2"]);
    let rest = client
        .json(
            M::GET,
            TEST_HOSTS,
            &format!(
                "{TEST_HOSTS}?limit=2&changed_since={}&cursor={}",
                since.to_rfc3339().replace('+', "%2B"),
                hosts["next"].as_str().expect("a next page")
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (names(&rest), &rest["next"]),
        (vec!["feed-3".to_owned()], &Value::Null)
    );
    let future = client
        .json(
            M::GET,
            TEST_HOSTS,
            &format!("{TEST_HOSTS}?changed_since=2099-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(future["hosts"], json!([]));
    for bad in ["cursor=garbage", "limit=0", "changed_since=soon"] {
        client
            .json(
                M::GET,
                TEST_HOSTS,
                &format!("{TEST_HOSTS}?{bad}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // test_a_change_from_a_stale_form_is_refused
    let host = &hosts["hosts"][0];
    let host_path = TEST_HOST.replace("{host}", &host["id"].to_string());
    let seen = host["updated_at"].as_str().expect("a time");
    let (status, changed) = with_headers(
        client,
        M::PUT,
        TEST_HOST,
        &host_path,
        &admin,
        &[("If-Match", seen)],
        json!({"hostname": "feed-1", "platform": "windows", "notes": "lab 4"}),
    )
    .await;
    assert_eq!((status, &changed["notes"]), (S::OK, &json!("lab 4")));
    let (status, refused) = with_headers(
        client,
        M::PUT,
        TEST_HOST,
        &host_path,
        &admin,
        &[("If-Match", seen)],
        json!({"hostname": "feed-1", "platform": "windows", "usernames": ["svc_art"]}),
    )
    .await;
    assert_eq!(status, S::PRECONDITION_FAILED);
    assert_eq!(
        refused["error"],
        "test host feed-1 was changed by someone else since you loaded it"
    );
    let current = client
        .json(M::GET, TEST_HOST, &host_path, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (&current["notes"], &current["usernames"]),
        (&json!("lab 4"), &json!([]))
    );
    let (status, _) = with_headers(
        client,
        M::PUT,
        TEST_HOST,
        &host_path,
        &admin,
        &[("If-Match", changed["updated_at"].as_str().expect("a time"))],
        json!({"hostname": "feed-1", "platform": "windows", "usernames": ["svc_art"]}),
    )
    .await;
    assert_eq!(status, S::OK);

    // test_exports
    let hosts_export = |format: &str, query: &str| {
        format!("{}?{query}", TEST_HOSTS_EXPORT.replace("{format}", format))
    };
    let recent = format!(
        "changed_since={}",
        chrono::Utc::now().to_rfc3339().replace('+', "%2B")
    );
    // one host changed after now: the one whose users this sets
    client
        .json(
            M::PUT,
            TEST_HOST,
            &host_path,
            a,
            Send::Json(json!({
                "hostname": "feed-1", "platform": "windows", "usernames": ["a", "b"],
                "ips": ["10.0.0.5"],
            })),
            S::OK,
        )
        .await;
    let lines = client
        .call(
            M::GET,
            TEST_HOSTS_EXPORT,
            &hosts_export("ndjson", &recent),
            r,
            Send::Nothing,
        )
        .await
        .text()
        .await
        .expect("a body");
    let exported: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect();
    assert_eq!(
        exported
            .iter()
            .map(|host| host["hostname"].as_str())
            .collect::<Vec<_>>(),
        [Some("feed-1")]
    );
    let csv = client
        .call(
            M::GET,
            TEST_HOSTS_EXPORT,
            &hosts_export("csv", &recent),
            r,
            Send::Nothing,
        )
        .await
        .text()
        .await
        .expect("a body");
    assert!(csv.contains("feed-1,,\"a,b\",10.0.0.5,windows"), "{csv}");
    for bad in [
        hosts_export("xlsx", ""),
        hosts_export("csv", "changed_since=soon"),
    ] {
        client
            .json(
                M::GET,
                TEST_HOSTS_EXPORT,
                &bad,
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::GET,
            TEST_HOSTS_EXPORT,
            &hosts_export("csv", ""),
            r,
            Send::Nothing,
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
}
