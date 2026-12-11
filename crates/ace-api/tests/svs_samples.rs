use crate::common::*;

const SAMPLE_RULE: &str = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";

const SAMPLE_OTHER_RULE: &str = "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b";

/// An alert of `disposition` with a file YARA's rules matched, its detections, and a stored capture of
/// it per rule with its bytes in the samples' pool, as the core's capture leaves them. Returns the alert,
/// the file's sha256 and the bytes.
async fn sample_fixture(
    stack: &Stack,
    disposition: &str,
    rules: &[&str],
) -> (Uuid, String, Vec<u8>) {
    let db = stack.test_db.db();
    let bytes = format!("<b>svs</b> sample {}", Uuid::new_v4()).into_bytes();
    let sha256 = sha256_hex(&bytes);
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let observable = tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::File, sha256.clone()),
    )
    .await
    .expect("adds")
    .id;
    tree::add_file(&mut tx, root.id, observable, "mail/<b>x</b>.doc", &[])
        .await
        .expect("its path");
    tx.commit().await.expect("commits");
    let spooled = stack
        .bucket
        .store()
        .spool_bytes(&bytes)
        .await
        .expect("spools");
    for (index, rule) in rules.iter().enumerate() {
        sqlx::query(
            "INSERT INTO analysis.detections
                 (root_id, observable_id, description, details, signature_uuid, signature_version)
             VALUES ($1, $2, 'matched', $3, $4, 'c')",
        )
        .bind(root.id)
        .bind(observable.0)
        .bind(json!({"sha256": sha256, "rule": format!("rule_{index}"), "namespace": "ns", "rule_uuid": rule}))
        .bind(rule)
        .execute(db.pool())
        .await
        .expect("a detection");
        let capture: i64 = sqlx::query_scalar(
            "INSERT INTO svs.yara_captures
                 (root_id, observable_id, sha256, rule_uuid, rule_name, namespace, signature_version,
                  file_path, file_size, state, record, match_summary, stored_at)
             VALUES ($1, $2, $3, $4, '<i>rule</i>', 'ns', 'c', 'mail/<b>x</b>.doc', $5, 'stored',
                     '{\"rule\": \"<i>rule</i>\"}', '{\"string_match_count\": 1}', now())
             RETURNING id",
        )
        .bind(root.id)
        .bind(observable.0)
        .bind(&sha256)
        .bind(rule)
        .bind(i64::try_from(bytes.len()).expect("small"))
        .fetch_one(db.pool())
        .await
        .expect("a capture");
        let mut tx = db.begin().await.expect("begins");
        stack
            .bucket
            .put_in(
                &mut tx,
                "svs_samples",
                &spooled,
                Some(&ace_core::bucket::Hold::new(
                    "svs_capture",
                    capture.to_string(),
                )),
            )
            .await
            .expect("puts");
        tx.commit().await.expect("commits");
    }
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now(), disposition = $2,
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
         WHERE id = $1",
    )
    .bind(root.id)
    .bind(disposition)
    .execute(db.pool())
    .await
    .expect("dispositions it");
    (root.id, sha256, bytes)
}

fn sample_at(route: &str, sha256: &str, rule: &str) -> String {
    route
        .replace("{sha256}", sha256)
        .replace("{rule_uuid}", rule)
}

/// ace3's `tests/aceapi_v2/svs/test_samples.py`: the list with its label and counts, its filters, sorts,
/// cursors and exports, one sample with its captures and their verdicts, a capture's record, the missing
/// counts, the downloads and their limits, relabel, reset and confirm, retire and unretire, a deletion and
/// its audit, with each documented status.
pub(crate) async fn svs_samples(client: &mut Client<'_>, token: &str) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let admin = key(stack, &["svs:admin"]).await;
    let t = Some(token);
    let (root, sha256, bytes) =
        sample_fixture(stack, "DELIVERY", &[SAMPLE_RULE, SAMPLE_OTHER_RULE]).await;
    let (_, fp_sha, _) = sample_fixture(stack, "FALSE_POSITIVE", &[SAMPLE_RULE]).await;
    let (_, simulated, _) =
        sample_fixture(stack, "SIMULATED", &[SAMPLE_RULE, SAMPLE_OTHER_RULE]).await;

    // the list: rows carry the label and counts
    let page = client
        .json(
            M::GET,
            SAMPLES,
            &format!("{SAMPLES}?sort=sha256&desc=false&limit=10"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let rows = page["samples"].as_array().expect("samples");
    assert_eq!(rows.len(), 5);
    let ours = rows
        .iter()
        .find(|r| r["sha256"] == sha256 && r["rule_uuid"] == SAMPLE_RULE)
        .expect("our sample");
    assert_eq!(ours["label"], "tp");
    assert_eq!(ours["label_source"], "inherited_multi");
    assert_eq!(ours["capture_count"], 1);
    assert_eq!(ours["stored"], 1);
    assert_eq!(ours["votes"]["tp_inherited_multi"], 1);
    assert_eq!(ours["file_path"], "mail/<b>x</b>.doc", "a path is data");
    assert_eq!(ours["rule_name"], "<i>rule</i>");
    assert_eq!(page["next"], Value::Null);
    // a filter, and paging that follows next to the end
    let filtered = client
        .json(
            M::GET,
            SAMPLES,
            &format!("{SAMPLES}?f=label%3Afp"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(filtered["samples"].as_array().expect("samples").len(), 1);
    assert_eq!(filtered["samples"][0]["sha256"], fp_sha);
    let first = client
        .json(
            M::GET,
            SAMPLES,
            &format!("{SAMPLES}?limit=2"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let cursor = first["next"].as_str().expect("a next page").to_owned();
    let second = client
        .json(
            M::GET,
            SAMPLES,
            &format!("{SAMPLES}?limit=2&cursor={cursor}"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(second["samples"].as_array().expect("samples").len(), 2);
    for query in [
        "?limit=0",
        "?sort=size",
        "?desc=maybe",
        "?f=label%3Amaybe",
        "?f=nope%3Ax",
        "?changed_since=yesterday",
        "?cursor=nonsense",
    ] {
        client
            .json(
                M::GET,
                SAMPLES,
                &format!("{SAMPLES}{query}"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    // a cursor belongs to its order
    client
        .json(
            M::GET,
            SAMPLES,
            &format!("{SAMPLES}?limit=2&sort=rule&cursor={cursor}"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // the exports, past their bound of 2 and within it
    for route in [SAMPLES_CSV, SAMPLES_NDJSON] {
        client
            .json(M::GET, route, route, t, Send::Nothing, S::PAYLOAD_TOO_LARGE)
            .await;
        client
            .json(
                M::GET,
                route,
                &format!("{route}?f=bogus%3Ax"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        let response = client
            .call(
                M::GET,
                route,
                &format!("{route}?f=sha256%3A{sha256}"),
                t,
                Send::Nothing,
            )
            .await;
        assert_eq!(response.status(), S::OK);
        let text = response.text().await.expect("text");
        if route == SAMPLES_CSV {
            let mut lines = text.lines();
            assert!(
                lines
                    .next()
                    .expect("a header")
                    .starts_with("sha256,rule_uuid,rule_name")
            );
            assert_eq!(lines.count(), 2);
        } else {
            assert_eq!(text.lines().count(), 2);
            let row: Value =
                serde_json::from_str(text.lines().next().expect("a line")).expect("JSON");
            assert_eq!(row["sha256"], sha256);
        }
    }

    // one sample, its captures and their verdicts
    let detail = client
        .json(
            M::GET,
            SAMPLE,
            &sample_at(SAMPLE, &sha256, SAMPLE_RULE),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(detail["sample"]["sha256"], sha256);
    let capture = &detail["captures"][0];
    assert_eq!(capture["alert"], json!(root));
    assert_eq!(capture["state"], "stored");
    assert_eq!(capture["has_record"], true);
    assert_eq!(capture["detections"][0]["verdict"], "tp");
    assert_eq!(
        capture["detections"][0]["verdict_source"],
        "inherited_multi"
    );
    assert_eq!(detail["relabel_refusal"], Value::Null);
    let refused = client
        .json(
            M::GET,
            SAMPLE,
            &sample_at(SAMPLE, &fp_sha, SAMPLE_RULE),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert!(
        refused["relabel_refusal"]
            .as_str()
            .is_some_and(|r| r.contains("correct its disposition")),
        "{refused}"
    );
    client
        .json(
            M::GET,
            SAMPLE,
            &sample_at(SAMPLE, &sha256, "no-such-rule"),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            SAMPLE,
            &sample_at(SAMPLE, "not-a-sha", SAMPLE_RULE),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // a capture's record, inline and never sniffed
    let id = capture["id"].as_i64().expect("an id");
    let response = client
        .call(
            M::GET,
            SAMPLE_RECORD,
            &SAMPLE_RECORD.replace("{id}", &id.to_string()),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["content-type"], "application/json");
    let record: Value = response.json().await.expect("JSON");
    assert_eq!(record["rule"], "<i>rule</i>");
    client
        .json(
            M::GET,
            SAMPLE_RECORD,
            &SAMPLE_RECORD.replace("{id}", "0"),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            SAMPLE_RECORD,
            &SAMPLE_RECORD.replace("{id}", "x"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // the missing counts
    sqlx::query(
        "INSERT INTO svs.yara_captures (root_id, sha256, rule_uuid, rule_name, signature_version,
                                        file_path, state, missing_reason)
         VALUES ($1, repeat('c', 64), $2, 'gone_rule', 'c', 'x', 'missing', 'file')",
    )
    .bind(Uuid::new_v4())
    .bind(SAMPLE_RULE)
    .execute(stack.test_db.db().pool())
    .await
    .expect("a missing capture");
    let missing = client
        .json(
            M::GET,
            SAMPLES_MISSING,
            SAMPLES_MISSING,
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        missing,
        json!([{"rule_uuid": SAMPLE_RULE, "rule_name": "gone_rule", "reason": "file", "count": 1}])
    );

    // one sample's download: its file once and its records, in a zip with ace3's password
    let response = client
        .call(
            M::GET,
            SAMPLE_DOWNLOAD,
            &sample_at(SAMPLE_DOWNLOAD, &sha256, SAMPLE_RULE),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let zipped = response.bytes().await.expect("the zip");
    let (names, mut read) = unzip(&zipped);
    let label = format!("svs-sample-{sha256}");
    assert!(names.contains(&format!("{label}/manifest.json")));
    assert_eq!(read(&format!("{label}/{sha256}/{sha256}")), bytes);
    assert!(names.contains(&format!("{label}/{sha256}/match-{id}.json")));
    client
        .json(
            M::GET,
            SAMPLE_DOWNLOAD,
            &sample_at(SAMPLE_DOWNLOAD, &sha256, "no-such-rule"),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            SAMPLE_DOWNLOAD,
            &sample_at(SAMPLE_DOWNLOAD, "nope", SAMPLE_RULE),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    // the bulk download: each file once, whatever its rules
    let response = client
        .call(
            M::GET,
            SAMPLES_DOWNLOAD,
            &format!("{SAMPLES_DOWNLOAD}?f=sha256%3A{sha256}"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let zipped = response.bytes().await.expect("the zip");
    let (names, mut read) = unzip(&zipped);
    let manifest: Value =
        serde_json::from_slice(&read("svs-samples/manifest.json")).expect("a manifest");
    assert_eq!(manifest["files"].as_array().expect("files").len(), 1);
    assert_eq!(
        manifest["files"][0]["rule_uuids"]
            .as_array()
            .expect("rules")
            .len(),
        2
    );
    assert!(names.contains(&format!("svs-samples/{sha256}/{sha256}")));
    client
        .json(
            M::GET,
            SAMPLES_DOWNLOAD,
            &format!("{SAMPLES_DOWNLOAD}?f=rule%3Anothing"),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            SAMPLES_DOWNLOAD,
            &format!("{SAMPLES_DOWNLOAD}?f=bogus%3Ax"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    // past the limit of files
    sqlx::query(
        "INSERT INTO svs.yara_captures (root_id, sha256, rule_uuid, rule_name, signature_version,
                                        file_path, file_size, state, stored_at, record)
         SELECT gen_random_uuid(), encode(sha256(n::text::bytea), 'hex'), 'bulk', 'bulk_rule', 'c',
                'x', 1, 'stored', now(), '{}'
         FROM generate_series(1, $1) n",
    )
    .bind(i32::try_from(ace_service::MAX_SAMPLE_DOWNLOAD_FILES + 1).expect("small"))
    .execute(stack.test_db.db().pool())
    .await
    .expect("many captures");
    client
        .json(
            M::GET,
            SAMPLES_DOWNLOAD,
            &format!("{SAMPLES_DOWNLOAD}?f=signature%3Abulk"),
            t,
            Send::Nothing,
            S::PAYLOAD_TOO_LARGE,
        )
        .await;

    // relabel, reset and confirm
    let label_path = sample_at(SAMPLE_LABEL, &sha256, SAMPLE_RULE);
    let changed = client
        .json(
            M::PUT,
            SAMPLE_LABEL,
            &label_path,
            t,
            Send::Json(json!({"verdict": "fp"})),
            S::OK,
        )
        .await;
    assert_eq!(changed["changed"], 1);
    assert_eq!(
        (changed["label"].clone(), changed["label_source"].clone()),
        (json!("fp"), json!("explicit"))
    );
    let reset = client
        .json(
            M::DELETE,
            SAMPLE_LABEL,
            &label_path,
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(reset["changed"], 1);
    assert_eq!(reset["label_source"], "inherited_multi");
    client
        .json(
            M::PUT,
            SAMPLE_LABEL,
            &label_path,
            t,
            Send::Json(json!({"verdict": "maybe"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            SAMPLE_LABEL,
            &label_path,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PUT,
            SAMPLE_LABEL,
            &sample_at(SAMPLE_LABEL, &fp_sha, SAMPLE_RULE),
            t,
            Send::Json(json!({"verdict": "tp"})),
            S::CONFLICT,
        )
        .await;
    for route in [SAMPLE_LABEL, SAMPLE_CONFIRM] {
        let method = if route == SAMPLE_LABEL {
            M::DELETE
        } else {
            M::POST
        };
        client
            .json(
                method.clone(),
                route,
                &sample_at(route, &sha256, "no-such-rule"),
                t,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
        client
            .json(
                method,
                route,
                &sample_at(route, "zz", SAMPLE_RULE),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::PUT,
            SAMPLE_LABEL,
            &sample_at(SAMPLE_LABEL, &sha256, "no-such-rule"),
            t,
            Send::Json(json!({"verdict": "fp"})),
            S::NOT_FOUND,
        )
        .await;
    let confirmed = client
        .json(
            M::POST,
            SAMPLE_CONFIRM,
            &sample_at(SAMPLE_CONFIRM, &sha256, SAMPLE_RULE),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(confirmed["changed"], 1);
    assert_eq!(confirmed["label_source"], "explicit");
    // only ACE grades a SIMULATED alert's detections
    client
        .json(
            M::POST,
            SAMPLE_CONFIRM,
            &sample_at(SAMPLE_CONFIRM, &simulated, SAMPLE_RULE),
            t,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;

    // retire and unretire, by an admin
    let a = Some(admin.as_str());
    let retirement = sample_at(SAMPLE_RETIREMENT, &sha256, SAMPLE_RULE);
    let retired = client
        .json(
            M::PUT,
            SAMPLE_RETIREMENT,
            &retirement,
            a,
            Send::Json(json!({"reason": "stale"})),
            S::OK,
        )
        .await;
    assert_eq!(
        (retired["retired"].clone(), retired["reason"].clone()),
        (json!(true), json!("stale"))
    );
    for body in [json!({"reason": "  "}), json!({"why": "x"})] {
        client
            .json(
                M::PUT,
                SAMPLE_RETIREMENT,
                &retirement,
                a,
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::PUT,
            SAMPLE_RETIREMENT,
            &retirement,
            a,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::PUT,
            SAMPLE_RETIREMENT,
            &sample_at(SAMPLE_RETIREMENT, &sha256, "no-such-rule"),
            a,
            Send::Json(json!({"reason": "x"})),
            S::NOT_FOUND,
        )
        .await;
    let unretired = client
        .json(
            M::DELETE,
            SAMPLE_RETIREMENT,
            &retirement,
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(unretired["retired"], false);
    client
        .json(
            M::DELETE,
            SAMPLE_RETIREMENT,
            &retirement,
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            SAMPLE_RETIREMENT,
            &sample_at(SAMPLE_RETIREMENT, "zz", SAMPLE_RULE),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // a deletion, its audit, and the deletions page
    let file = SAMPLE_FILE.replace("{sha256}", &sha256);
    let deleted = client
        .json(
            M::DELETE,
            SAMPLE_FILE,
            &file,
            a,
            Send::Json(json!({"reason": "legal request"})),
            S::OK,
        )
        .await;
    assert_eq!(deleted["capture_count"], 2);
    assert!(deleted["purged_at"].is_string());
    client
        .json(
            M::GET,
            SAMPLE,
            &sample_at(SAMPLE, &sha256, SAMPLE_RULE),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            SAMPLE_FILE,
            &SAMPLE_FILE.replace("{sha256}", &"ef".repeat(32)),
            a,
            Send::Json(json!({"reason": "x"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            SAMPLE_FILE,
            &SAMPLE_FILE.replace("{sha256}", "zz"),
            a,
            Send::Json(json!({"reason": "x"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::DELETE,
            SAMPLE_FILE,
            &file,
            a,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let page = client
        .json(
            M::GET,
            SAMPLE_DELETIONS,
            &format!("{SAMPLE_DELETIONS}?limit=1"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["deletions"][0]["sha256"], sha256);
    assert_eq!(page["deletions"][0]["reason"], "legal request");
    assert_eq!(page["next"], Value::Null);
    for query in ["?limit=0", "?cursor=nope", "?changed_since=x"] {
        client
            .json(
                M::GET,
                SAMPLE_DELETIONS,
                &format!("{SAMPLE_DELETIONS}{query}"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
}

/// A completed validation of the request for `head`, its report listing `rows` of (sha256, category,
/// rule uuid), as a worker would leave it.
async fn completed_validation_at(stack: &Stack, head: &str, rows: &[(String, &str, &str)]) -> Uuid {
    use ace_core::svs::validations as queue;
    use ace_core::svs::yara::diff::{Category, Outcome as ScanOutcome, ResultRow};
    use ace_core::svs::yara::replay::{FileError, ReplayResult};
    let db = stack.test_db.db();
    let actor = json!({"kind": "internal", "id": "test"});
    let mut tx = db.begin().await.expect("begins");
    let (uuid, _) = queue::request_validation(
        tx.conn(),
        &queue::ValidationRequest {
            repository: "svs_rules",
            base_sha: &"a".repeat(40),
            head_sha: head,
            branch: "feature",
            pr_url: None,
            requested_by: &actor,
        },
        "v",
        "f",
    )
    .await
    .expect("requests");
    tx.commit().await.expect("commits");
    sqlx::query(
        "UPDATE svs.validations SET created_at = created_at - interval '100 years' WHERE uuid = $1",
    )
    .bind(uuid)
    .execute(db.pool())
    .await
    .expect("makes it the oldest");
    let claimed = queue::claim(db, "node1", std::time::Duration::from_secs(300), 3)
        .await
        .expect("claims")
        .expect("a claim");
    assert_eq!(claimed.uuid, uuid);
    let mut result = ReplayResult::new("svs_rules", &"a".repeat(40), head);
    let mut counts = std::collections::BTreeMap::new();
    result.rows = rows
        .iter()
        .map(|(sha256, category, rule)| {
            let category = Category::parse(category).expect("a category");
            *counts.entry(category).or_default() += 1;
            ResultRow {
                sha256: sha256.clone(),
                rule_uuid: (*rule).to_owned(),
                rule_name: "<i>svs_rule</i>".to_owned(),
                namespace: Some("acme".to_owned()),
                label: Some("tp".to_owned()),
                label_source: Some("inherited_single".to_owned()),
                base: ScanOutcome::Match,
                head: ScanOutcome::Miss,
                raw_base: true,
                raw_head: false,
                category,
                note: None,
            }
        })
        .collect();
    result.counts = ReplayResult::all_counts(&counts);
    result.diffed = true;
    result.head.file_errors = vec![FileError {
        file: "yara/acme/broken.yar".to_owned(),
        namespace: "acme".to_owned(),
        error: "syntax error".to_owned(),
        dropped: vec![],
    }];
    queue::complete(db, &claimed, &result, "v", "f")
        .await
        .expect("completes");
    uuid
}

/// The catalog's routes (PLAN.md 7.10 batch 4): ace3's `tests/aceapi_v2/svs/test_catalog.py`, but its
/// state and run history (`test_each_tests_state_and_runs`), which are `svs_coverage`'s, with batch 8. Everything reads with `svs:run_read` alone
/// (`test_permissions`).
pub(crate) async fn svs_catalog(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let reader = key(stack, &["svs:run_read"]).await;
    let t = Some(reader.as_str());
    let windows: &[&str] = &["windows"];
    catalog_test(
        stack,
        1,
        "T1059.001",
        "PowerShell download",
        windows,
        "powershell",
        false,
    )
    .await;
    catalog_test(
        stack,
        2,
        "T1059",
        "Command interpreter",
        &["linux", "macos"],
        "sh",
        false,
    )
    .await;
    catalog_test(
        stack,
        3,
        "T1003",
        "Dump credentials",
        windows,
        "powershell",
        false,
    )
    .await;
    catalog_test(
        stack,
        4,
        "T1059.003",
        "Batch file",
        windows,
        "command_prompt",
        true,
    )
    .await;
    catalog_test(
        stack,
        5,
        "T10590",
        "Not a sub-technique of T1059",
        windows,
        "powershell",
        false,
    )
    .await;
    let numbers = |body: &Value| -> Vec<u128> {
        body["tests"]
            .as_array()
            .expect("tests")
            .iter()
            .map(|t| {
                t["guid"]
                    .as_str()
                    .expect("a guid")
                    .parse::<Uuid>()
                    .expect("a uuid")
                    .as_u128()
                    >> 96
            })
            .collect()
    };

    // test_ordered_by_technique_then_name, and what a test carries
    let all = client
        .json(
            M::GET,
            CATALOG_TESTS,
            CATALOG_TESTS,
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(numbers(&all), [3, 2, 1, 4, 5]);
    assert_eq!(all["next"], Value::Null);
    let first = &all["tests"][1];
    assert_eq!(
        (
            first["repository"].clone(),
            first["technique"].clone(),
            first["technique_name"].clone(),
            first["name"].clone(),
            first["platforms"].clone(),
            first["executor"].clone(),
            first["path"].clone(),
            first["commit"].clone(),
            first["removed_at"].clone()
        ),
        (
            json!("atomic-red-team"),
            json!("T1059"),
            json!("T1059 name"),
            json!("Command interpreter"),
            json!(["linux", "macos"]),
            json!("sh"),
            json!("atomics/T1059/T1059.yaml"),
            json!("a".repeat(40)),
            Value::Null
        )
    );
    assert!(first["first_seen_at"].is_string() && first["updated_at"].is_string());
    assert!(first.get("description").is_none() && first.get("entry").is_none());
    assert!(all["tests"][3]["removed_at"].is_string());

    // test_filters: a technique also finds its sub-techniques, and nothing that only shares its prefix
    for (query, expected) in [
        ("?f=technique%3AT1059", vec![2, 1, 4]),
        ("?f=technique%3At1059.001", vec![1]),
        ("?f=!technique%3AT1059", vec![3, 5]),
        ("?f=platform%3Alinux", vec![2]),
        ("?f=executor%3Ash%2Ccommand_prompt", vec![2, 4]),
        ("?f=name%3Adownload", vec![1]),
        ("?f=repository%3Acustom", vec![4]),
        ("?f=removed%3Atrue", vec![4]),
        ("?f=removed%3Afalse&f=technique%3AT1059", vec![2, 1]),
        ("?changed_since=2999-01-01T00%3A00%3A00Z", vec![]),
        (
            "?changed_since=2000-01-01T00%3A00%3A00Z&limit=1000",
            vec![3, 2, 1, 4, 5],
        ),
    ] {
        let body = client
            .json(
                M::GET,
                CATALOG_TESTS,
                &format!("{CATALOG_TESTS}{query}"),
                t,
                Send::Nothing,
                S::OK,
            )
            .await;
        assert_eq!(numbers(&body), expected, "{query}");
    }

    // test_pages
    let mut pages = Vec::new();
    let mut cursor = String::new();
    loop {
        let body = client
            .json(
                M::GET,
                CATALOG_TESTS,
                &format!("{CATALOG_TESTS}?limit=2{cursor}"),
                t,
                Send::Nothing,
                S::OK,
            )
            .await;
        pages.push(numbers(&body));
        match body["next"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(pages, [vec![3, 2], vec![1, 4], vec![5]]);

    // test_a_bad_filter_is_422, here 400, with the other parameters that aren't one
    for query in [
        "?f=technique%3Amimikatz",
        "?f=nonsense%3Ax",
        "?f=removed%3Amaybe",
        "?changed_since=yesterday",
        "?limit=0",
        "?limit=1001",
        "?cursor=zz",
        "?cursor=a&cursor=b",
    ] {
        let refused = client
            .json(
                M::GET,
                CATALOG_TESTS,
                &format!("{CATALOG_TESTS}{query}"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        assert!(refused["error"].is_string(), "{query}: {refused}");
    }

    // test_exports: the list's rows as NDJSON, and as CSV with the platforms joined
    let response = client
        .call(
            M::GET,
            CATALOG_TESTS_NDJSON,
            &format!("{CATALOG_TESTS_NDJSON}?f=technique%3AT1059&f=removed%3Afalse"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    let lines: Vec<Value> = response
        .text()
        .await
        .expect("a body")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line"))
        .collect();
    assert_eq!(
        lines
            .iter()
            .map(|l| l["guid"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        [catalog_guid(2).to_string(), catalog_guid(1).to_string()]
    );
    assert_eq!(lines[0]["platforms"], json!(["linux", "macos"]));
    let response = client
        .call(
            M::GET,
            CATALOG_TESTS_CSV,
            &format!("{CATALOG_TESTS_CSV}?f=technique%3AT1059&f=removed%3Afalse"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let csv = response.text().await.expect("a body");
    let mut rows = csv.lines();
    assert_eq!(
        rows.next(),
        Some(
            "guid,repository,technique,technique_name,name,platforms,executor,path,commit,content_hash,\
             first_seen_at,removed_at,updated_at,test_state,run_count,last_run_id,last_run_at,\
             last_reviewed_run_id,last_reviewed_at,expected_signatures,recent_runs,recent_runs_missing,\
             excluded_at,excluded_by,exclusion_reason"
        )
    );
    let row = rows.next().expect("a row");
    assert!(
        row.starts_with(&format!(
            "{},atomic-red-team,T1059,T1059 name,Command interpreter,\"linux,macos\",sh,atomics/T1059/T1059.yaml,",
            catalog_guid(2)
        )),
        "{row}"
    );
    assert_eq!(csv.lines().count(), 3);
    for route in [CATALOG_TESTS_CSV, CATALOG_TESTS_NDJSON] {
        // five tests are more than the test's export holds
        client
            .json(M::GET, route, route, t, Send::Nothing, S::PAYLOAD_TOO_LARGE)
            .await;
        client
            .json(
                M::GET,
                route,
                &format!("{route}?f=technique%3Amimikatz"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // test_detail: a guid in any case; one that isn't a uuid; one the catalog doesn't have
    let one = CATALOG_TEST.replace("{guid}", &catalog_guid(1).to_string().to_uppercase());
    let detail = client
        .json(M::GET, CATALOG_TEST, &one, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (
            detail["guid"].clone(),
            detail["name"].clone(),
            detail["technique"].clone(),
            detail["description"].clone(),
            detail["platforms"].clone(),
            detail["platform_slugs"].clone(),
            detail["removed_at"].clone()
        ),
        (
            json!(catalog_guid(1)),
            json!("PowerShell download"),
            json!("T1059.001"),
            json!("PowerShell download does a thing"),
            json!(["windows"]),
            json!(["windows"]),
            Value::Null
        )
    );
    assert_eq!(detail["entry"]["executor"]["command"], "whoami");
    let refused = client
        .json(
            M::GET,
            CATALOG_TEST,
            &CATALOG_TEST.replace("{guid}", "not-a-guid"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(refused["error"], "invalid test guid \"not-a-guid\"");
    client
        .json(
            M::GET,
            CATALOG_TEST,
            &CATALOG_TEST.replace("{guid}", &catalog_guid(99).to_string()),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // test_repositories: every repository of the overlay and every one with a row, by name; a URL
    // never shows its credentials
    sqlx::query(
        "INSERT INTO svs.catalog_repositories (name, commit, refreshed_at, test_count, skipped_count)
         VALUES ('art', repeat('c', 40), '2026-10-20T08:30:00Z', 1700, 2),
                ('dropped', repeat('d', 40), '2026-10-01T00:00:00Z', 0, 0)",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("seeds the repositories");
    sqlx::query("UPDATE svs.catalog_repositories SET error = $1 WHERE name = 'dropped'")
        .bind(ace_core::svs::catalog::RETIRED_ERROR)
        .execute(stack.test_db.db().pool())
        .await
        .expect("retires one");
    let repositories = client
        .json(
            M::GET,
            CATALOG_REPOSITORIES,
            CATALOG_REPOSITORIES,
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        repositories,
        json!([
            {"name": "art", "configured": true,
             "git_url": "https://git.invalid/redcanaryco/atomic-red-team.git", "branch": "master",
             "commit": "c".repeat(40), "refreshed_at": "2026-10-20T08:30:00Z", "test_count": 1700,
             "skipped_count": 2, "removed_count": 0, "error": null, "retired": false},
            {"name": "dropped", "configured": false, "git_url": null, "branch": null,
             "commit": "d".repeat(40), "refreshed_at": "2026-10-01T00:00:00Z", "test_count": 0,
             "skipped_count": 0, "removed_count": 0, "error": null, "retired": true},
            {"name": "unread", "configured": true, "git_url": "/nowhere", "branch": "main",
             "commit": null, "refreshed_at": null, "test_count": 0, "skipped_count": 0,
             "removed_count": 0, "error": null, "retired": false},
        ])
    );

    // test_permissions: another permission reads none of it
    let other = key(stack, &["signature:read", "svs:validate", "svs:admin"]).await;
    for (route, path) in [
        (CATALOG_TESTS, CATALOG_TESTS.to_owned()),
        (CATALOG_TESTS_CSV, CATALOG_TESTS_CSV.to_owned()),
        (CATALOG_TESTS_NDJSON, CATALOG_TESTS_NDJSON.to_owned()),
        (CATALOG_TEST, one.clone()),
        (CATALOG_REPOSITORIES, CATALOG_REPOSITORIES.to_owned()),
    ] {
        let refused = client
            .json(
                M::GET,
                route,
                &path,
                Some(&other),
                Send::Nothing,
                S::FORBIDDEN,
            )
            .await;
        assert_eq!(refused["error"], "this needs svs:run_read", "{route}");
    }
}

pub(crate) async fn svs_validations(client: &mut Client<'_>, token: &str) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let t = Some(token);
    let ci = key(stack, &["svs:validate"]).await;

    // a request is queued, then shared, and both are audited
    let audits = audit_count(stack).await;
    let queued = client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            Send::Json(validation_body(&"B".repeat(40))),
            S::ACCEPTED,
        )
        .await;
    assert_eq!(
        (queued["state"].clone(), queued["head_sha"].clone()),
        (json!("queued"), json!("b".repeat(40)))
    );
    let uuid = queued["uuid"].as_str().expect("a uuid").to_owned();
    assert_eq!(
        queued["report_path"],
        format!("/signatures/validations/{uuid}")
    );
    let again = client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            Send::Json(validation_body(&"b".repeat(40))),
            S::OK,
        )
        .await;
    assert_eq!(again["uuid"], uuid);
    assert_eq!(audit_count(stack).await, audits + 2);
    // bad requests
    let mut elsewhere = validation_body(&"c".repeat(40));
    elsewhere["repository"] = json!("elsewhere");
    let refused = client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            Send::Json(elsewhere),
            S::BAD_REQUEST,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("svs.yara.repositories"),
        "{refused}"
    );
    // an abbreviated commit wouldn't be recognized as the same commit
    client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            Send::Json(validation_body(&"b".repeat(12))),
            S::BAD_REQUEST,
        )
        .await;
    let mut script = validation_body(&"c".repeat(40));
    script["pr_url"] = json!("javascript:alert(1)");
    client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            Send::Json(script),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            Some(&ci),
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;

    // the status names rules, never a sample
    let shas = ["11".repeat(32), "22".repeat(32), "33".repeat(32)];
    let reported = completed_validation_at(
        stack,
        &"d".repeat(40),
        &[
            (shas[0].clone(), "regression", SAMPLE_RULE),
            (shas[1].clone(), "regression", SAMPLE_RULE),
            (shas[2].clone(), "new_fp_other_rule", SAMPLE_OTHER_RULE),
        ],
    )
    .await;
    let path = |route: &str| route.replace("{uuid}", &reported.to_string());
    let response = client
        .call(
            M::GET,
            VALIDATION_STATUS,
            &path(VALIDATION_STATUS),
            Some(&ci),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let text = response.text().await.expect("a body");
    let status: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(status["state"], "completed");
    assert_eq!(status["counts"]["regression"], 2);
    assert_eq!(
        status["rules"]["regression"],
        json!([{"rule_uuid": SAMPLE_RULE, "rule_name": "<i>svs_rule</i>", "count": 2}])
    );
    assert_eq!(
        status["compile_errors"],
        json!([{"file": "yara/acme/broken.yar", "error": "syntax error"}])
    );
    for secret in &shas {
        assert!(!text.contains(secret.as_str()), "{secret} in {text}");
    }
    let unknown = VALIDATION_STATUS.replace("{uuid}", &Uuid::new_v4().to_string());
    client
        .json(
            M::GET,
            VALIDATION_STATUS,
            &unknown,
            Some(&ci),
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            VALIDATION_STATUS,
            &VALIDATION_STATUS.replace("{uuid}", "nope"),
            Some(&ci),
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    // the CI key reads the status only
    for route in [
        VALIDATIONS,
        VALIDATION,
        VALIDATION_RESULTS,
        VALIDATION_DOWNLOAD,
        SAMPLES,
    ] {
        client
            .json(
                M::GET,
                route,
                &path(route),
                Some(&ci),
                Send::Nothing,
                S::FORBIDDEN,
            )
            .await;
    }
    // a reader can't request, nor read the status
    client
        .json(
            M::POST,
            VALIDATIONS,
            VALIDATIONS,
            t,
            Send::Json(validation_body(&"e".repeat(40))),
            S::FORBIDDEN,
        )
        .await;
    client
        .json(
            M::GET,
            VALIDATION_STATUS,
            &path(VALIDATION_STATUS),
            t,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;

    // the list: filters, pages, exports
    let clean = completed_validation_at(stack, &"f".repeat(40), &[]).await;
    let listed = |page: &Value| -> Vec<String> {
        page["validations"]
            .as_array()
            .expect("validations")
            .iter()
            .map(|v| v["uuid"].as_str().unwrap().to_owned())
            .collect()
    };
    let page = client
        .json(
            M::GET,
            VALIDATIONS,
            &format!("{VALIDATIONS}?f=has_regressions%3Atrue"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed(&page), [reported.to_string()]);
    let page = client
        .json(
            M::GET,
            VALIDATIONS,
            &format!("{VALIDATIONS}?f=head%3Affff"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed(&page), [clean.to_string()]);
    let all = client
        .json(M::GET, VALIDATIONS, VALIDATIONS, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed(&all).len(), 3);
    let row = all["validations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["uuid"] == reported.to_string())
        .unwrap();
    assert_eq!(
        (
            row["regressions"].clone(),
            row["new_fps"].clone(),
            row["compile_errors"].clone()
        ),
        (json!(2), json!(1), json!(1))
    );
    let first = client
        .json(
            M::GET,
            VALIDATIONS,
            &format!("{VALIDATIONS}?limit=2"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let cursor = first["next"].as_str().expect("a next page").to_owned();
    let second = client
        .json(
            M::GET,
            VALIDATIONS,
            &format!("{VALIDATIONS}?limit=2&cursor={cursor}"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!([listed(&first), listed(&second)].concat(), listed(&all));
    assert_eq!(second["next"], Value::Null);
    for query in [
        "?f=state%3Adone",
        "?limit=0",
        "?cursor=junk",
        "?changed_since=yesterday",
        "?tz=Nowhere",
    ] {
        client
            .json(
                M::GET,
                VALIDATIONS,
                &format!("{VALIDATIONS}{query}"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    let response = client
        .call(
            M::GET,
            VALIDATIONS_NDJSON,
            &format!("{VALIDATIONS_NDJSON}?f=has_regressions%3Atrue"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let lines: Vec<Value> = response
        .text()
        .await
        .expect("a body")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line"))
        .collect();
    assert_eq!(
        lines
            .iter()
            .map(|l| l["uuid"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        [reported.to_string()]
    );
    let response = client
        .call(
            M::GET,
            VALIDATIONS_CSV,
            &format!("{VALIDATIONS_CSV}?f=state%3Acompleted"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let csv = response.text().await.expect("a body");
    let header = csv.lines().next().expect("a header");
    assert!(
        header.starts_with("uuid,repository,") && !header.contains("counts"),
        "{header}"
    );
    assert_eq!(csv.lines().count(), 3);
    for route in [VALIDATIONS_CSV, VALIDATIONS_NDJSON] {
        // three validations are more than the test's export holds
        client
            .json(M::GET, route, route, t, Send::Nothing, S::PAYLOAD_TOO_LARGE)
            .await;
        client
            .json(
                M::GET,
                route,
                &format!("{route}?f=state%3Adone"),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // the detail carries the report
    let detail = client
        .json(
            M::GET,
            VALIDATION,
            &path(VALIDATION),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            detail["state"].clone(),
            detail["attempts"].clone(),
            detail["claimed_by"].clone()
        ),
        (json!("completed"), json!(1), json!("node1"))
    );
    assert_eq!(
        detail["report"]["head"]["file_errors"][0]["file"],
        "yara/acme/broken.yar"
    );
    assert!(detail["report"].get("rows").is_none());
    client
        .json(
            M::GET,
            VALIDATION,
            &unknown.replace("/status", ""),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            VALIDATION,
            &VALIDATION.replace("{uuid}", "nope"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // the rows, by category and rule, and their exports
    let results = client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &path(VALIDATION_RESULTS),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let shas_of = |page: &Value| -> Vec<String> {
        page["results"]
            .as_array()
            .expect("results")
            .iter()
            .map(|r| r["sha256"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(shas_of(&results), shas);
    assert_eq!(
        (
            results["results"][0]["label"].clone(),
            results["results"][0]["base"].clone()
        ),
        (json!("tp"), json!("match"))
    );
    let regressions = client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &format!("{}?category=regression", path(VALIDATION_RESULTS)),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(shas_of(&regressions).len(), 2);
    let other = client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &format!("{}?rule_uuid={SAMPLE_OTHER_RULE}", path(VALIDATION_RESULTS)),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(shas_of(&other), [shas[2].clone()]);
    let first = client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &format!("{}?limit=2", path(VALIDATION_RESULTS)),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let cursor = first["next"].as_str().expect("a next page").to_owned();
    let second = client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &format!("{}?limit=2&cursor={cursor}", path(VALIDATION_RESULTS)),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(shas_of(&second), [shas[2].clone()]);
    for query in ["?category=known_fp", "?limit=0", "?cursor=junk"] {
        client
            .json(
                M::GET,
                VALIDATION_RESULTS,
                &format!("{}{query}", path(VALIDATION_RESULTS)),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::GET,
            VALIDATION_RESULTS,
            &VALIDATION_RESULTS.replace("{uuid}", &Uuid::new_v4().to_string()),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    let response = client
        .call(
            M::GET,
            VALIDATION_RESULTS_CSV,
            &format!("{}?category=regression", path(VALIDATION_RESULTS_CSV)),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let csv = response.text().await.expect("a body");
    assert_eq!(
        csv.lines()
            .skip(1)
            .map(|l| l.split(',').nth(11).unwrap().to_owned())
            .collect::<Vec<_>>(),
        ["regression", "regression"]
    );
    let response = client
        .call(
            M::GET,
            VALIDATION_RESULTS_NDJSON,
            &format!(
                "{}?category=new_fp_other_rule",
                path(VALIDATION_RESULTS_NDJSON)
            ),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let lines: Vec<Value> = response
        .text()
        .await
        .expect("a body")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line"))
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["sha256"], shas[2]);
    for route in [VALIDATION_RESULTS_CSV, VALIDATION_RESULTS_NDJSON] {
        // three rows are more than the test's export holds
        client
            .json(
                M::GET,
                route,
                &path(route),
                t,
                Send::Nothing,
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
        client
            .json(
                M::GET,
                route,
                &format!("{}?category=unchanged", path(route)),
                t,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        client
            .json(
                M::GET,
                route,
                &route.replace("{uuid}", &Uuid::new_v4().to_string()),
                t,
                Send::Nothing,
                S::NOT_FOUND,
            )
            .await;
    }

    // the selection's files, in a zip with ace3's password, audited
    let (_, stored, bytes) = sample_fixture(stack, "DELIVERY", &[SAMPLE_RULE]).await;
    let downloadable = completed_validation_at(
        stack,
        &"0".repeat(40),
        &[
            (stored.clone(), "regression", SAMPLE_RULE),
            // another rule's pair: the file still downloads, with its own samples' records
            (stored.clone(), "new_fp_other_rule", SAMPLE_OTHER_RULE),
            ("99".repeat(32), "new_fp", SAMPLE_RULE),
        ],
    )
    .await;
    let download = VALIDATION_DOWNLOAD.replace("{uuid}", &downloadable.to_string());
    let audits = audit_count(stack).await;
    let response = client
        .call(
            M::GET,
            VALIDATION_DOWNLOAD,
            &format!("{download}?category=regression&category=new_fp_other_rule"),
            t,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::OK);
    let zipped = response.bytes().await.expect("the zip");
    let (names, mut read) = unzip(&zipped);
    let label = format!("svs-validation-{downloadable}");
    assert_eq!(read(&format!("{label}/{stored}/{stored}")), bytes);
    let manifest: Value =
        serde_json::from_slice(&read(&format!("{label}/manifest.json"))).expect("a manifest");
    assert_eq!(
        manifest["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|f| f["sha256"].clone())
            .collect::<Vec<_>>(),
        [json!(stored)]
    );
    assert!(names.iter().any(|n| n.contains("/match-")));
    assert_eq!(audit_count(stack).await, audits + 1);
    // nothing of the selection is stored
    client
        .json(
            M::GET,
            VALIDATION_DOWNLOAD,
            &format!("{download}?category=new_fp"),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            VALIDATION_DOWNLOAD,
            &format!("{download}?category=unchanged"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    // past the limit of files: the samples' bulk captures, each a row of a report
    let bulk: Vec<(String,)> =
        sqlx::query_as("SELECT sha256 FROM svs.yara_captures WHERE rule_uuid = 'bulk'")
            .fetch_all(stack.test_db.db().pool())
            .await
            .expect("the bulk captures");
    assert!(bulk.len() > ace_service::MAX_SAMPLE_DOWNLOAD_FILES);
    let rows: Vec<(String, &str, &str)> = bulk
        .into_iter()
        .map(|(sha256,)| (sha256, "regression", "bulk"))
        .collect();
    let large = completed_validation_at(stack, &"1".repeat(40), &rows).await;
    client
        .json(
            M::GET,
            VALIDATION_DOWNLOAD,
            &VALIDATION_DOWNLOAD.replace("{uuid}", &large.to_string()),
            t,
            Send::Nothing,
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
}
