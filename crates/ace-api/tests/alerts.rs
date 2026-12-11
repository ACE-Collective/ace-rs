use crate::common::*;

pub(crate) async fn submits(client: &mut Client<'_>, token: &str) {
    let analysis = json!({
        "description": "a submission",
        "analysis_mode": "analysis",
        "event_time": "2026-11-01T12:00:00Z",
        "observables": [{"type": "fqdn", "value": "www.example.com", "tags": ["submitted"]}],
        "file_yara_meta": {"a.zip": ["type=email.attachment"]},
    });
    let submitted = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(form(&analysis, &[("a.zip", b"zip bytes")])),
            StatusCode::CREATED,
        )
        .await;
    let root: Uuid = submitted["id"]
        .as_str()
        .expect("an id")
        .parse()
        .expect("a uuid");
    let (mode, by): (String, Value) = sqlx::query_as(
        "SELECT analysis_mode, submitted_by::jsonb FROM analysis.roots WHERE id = $1",
    )
    .bind(root)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the root");
    assert_eq!(mode, "analysis");
    assert_eq!(
        by["kind"], "api_key",
        "the root records the key that submitted it"
    );
    assert_eq!(
        submitted["queued"].as_array().map(Vec::len),
        Some(1),
        "the stub RDAP on the fqdn: {submitted}"
    );
    let (action, src_ip): (String, Option<String>) =
        sqlx::query_as("SELECT action, host(src_ip) FROM service.audit WHERE target_id = $1::text")
            .bind(root)
            .fetch_one(client.stack.test_db.db().pool())
            .await
            .expect("its row");
    assert_eq!(
        (action.as_str(), src_ip.as_deref()),
        ("submit", Some("127.0.0.1")),
        "the row records the request's peer"
    );

    // what can't be taken writes nothing
    let roots = root_count(client.stack).await;
    for (analysis, files, why) in [
        (
            json!({"description": "x", "analysis_mode": "no_such_mode"}),
            vec![],
            "no analysis mode \"no_such_mode\"",
        ),
        (
            json!({"description": "x", "colour": "red"}),
            vec![],
            "unknown field `colour`",
        ),
        (
            json!({"description": "x", "file_yara_meta": {"c.zip": ["type=x"]}}),
            vec![("a.zip", &b"z"[..])],
            "isn't a submitted file",
        ),
        (json!({"description": "a\u{0}b"}), vec![], "NUL"),
        (
            json!({"description": "x"}),
            vec![("../escape", &b"z"[..])],
            "file name",
        ),
        (
            json!({"description": "x"}),
            vec![("a", &b"1"[..]), ("b", b"2"), ("c", b"3"), ("d", b"4")],
            "at most 3 files",
        ),
    ] {
        let error = client
            .json(
                Method::POST,
                SUBMIT,
                SUBMIT,
                Some(token),
                Send::Form(form(&analysis, &files)),
                StatusCode::BAD_REQUEST,
            )
            .await;
        assert!(
            error["error"].as_str().is_some_and(|e| e.contains(why)),
            "{why}: {error}"
        );
    }
    let error = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(b"not a form".to_vec()),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert!(error["error"].as_str().is_some(), "{error}");
    let no_analysis = format!("--{BOUNDARY}--\r\n").into_bytes();
    let error = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(no_analysis),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(error["error"], "no analysis field");

    // a form past its limit, in a file and in the analysis field
    let big = vec![b'a'; MAX_SUBMISSION + 1];
    let error = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(form(&json!({"description": "x"}), &[("big", &big)])),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    assert_eq!(error["error"], "the form is too large");
    let long = json!({"description": "x".repeat(MAX_JSON)});
    let error = client
        .json(
            Method::POST,
            SUBMIT,
            SUBMIT,
            Some(token),
            Send::Form(form(&long, &[])),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|e| e.contains("analysis field")),
        "{error}"
    );
    assert_eq!(root_count(client.stack).await, roots);
}

pub(crate) async fn lists(client: &mut Client<'_>, token: &str) {
    let first = alert(client.stack, "first", &[]).await;
    let second = alert(client.stack, "second", &[]).await;
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?limit=1"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let ids: Vec<&str> = page["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .map(|a| a["id"].as_str().expect("an id"))
        .collect();
    assert_eq!(ids.len(), 1);
    assert_ne!(ids[0], first.to_string(), "newest first");
    assert!(page["next"].is_string());
    for bad in [
        format!("{LIST}?limit=0"),
        format!("{LIST}?limit=1001"),
        format!("{LIST}?after=not-a-uuid"),
        format!("{LIST}?after={}", Uuid::nil()),
    ] {
        client
            .json(
                Method::GET,
                LIST,
                &bad,
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?after={second}"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert!(
        page["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .any(|a| a["id"] == first.to_string())
    );
}

pub(crate) async fn reads_one(client: &mut Client<'_>, token: &str, id: Uuid) {
    let one = client
        .json(
            Method::GET,
            ONE,
            &fill(ONE, id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(one["alert"]["id"], id.to_string());
    assert_eq!(one["alert"]["title"], "a file to download");
    assert_eq!(one["alert"]["submitted_by"]["kind"], "api_key");
    assert_eq!(
        (one["observables"].as_i64(), one["files"].as_i64()),
        (Some(2), Some(1))
    );
    client
        .json(
            Method::GET,
            ONE,
            "/api/alerts/v1/alerts/x",
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    let missing = client
        .json(
            Method::GET,
            ONE,
            &fill(ONE, Uuid::nil(), 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(missing["error"], format!("no alert {}", Uuid::nil()));
}

/// ace3's `detection_points` router, and its alerts router's list of one alert's: every alert's detections
/// in id order, a page at a time. A description and details a hostile rule wrote come back as written.
pub(crate) async fn detection_points(client: &mut Client<'_>, token: &str, earlier: Uuid) {
    let hostile = "<script>alert(1)</script> \"../../etc/passwd\"\n\u{fffd}";
    let details =
        json!({"rule": "<img src=x onerror=alert(1)>", "strings": ["$a", "\u{202e}gpj.exe"]});
    let target = alert(
        client.stack,
        "detected",
        &[(ObservableKind::Fqdn, "evil.example")],
    )
    .await;
    let first = detection(client.stack, target, hostile, Some(details.clone())).await;
    let second = detection(client.stack, target, "plain", None).await;
    // a root no detection made an alert has no detection points
    let quiet = NewRoot::new("analysis");
    let mut tx = client.stack.test_db.db().begin().await.expect("begins");
    tree::create_root(&mut tx, &quiet).await.expect("creates");
    tree::upsert_observable(
        &mut tx,
        quiet.id,
        &NewObservable::new(ObservableKind::Fqdn, "quiet.example"),
    )
    .await
    .expect("adds");
    tx.commit().await.expect("commits");
    let hidden = detection(client.stack, quiet.id, "not an alert's", None).await;

    let page = client
        .json(
            Method::GET,
            DETECTIONS,
            &format!("{DETECTIONS}?alert={target}&limit=1"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let fqdn: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'fqdn'",
    )
    .bind(target)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the fqdn");
    let listed = &page["detections"][0];
    assert_eq!(listed["id"], first);
    assert_eq!(listed["alert"], target.to_string());
    assert_eq!(
        listed["observable"],
        json!({"id": fqdn, "type": "fqdn", "value": "evil.example"})
    );
    assert_eq!(listed["module"], "rdap_analyzer");
    assert_eq!(listed["description"], hostile, "the description is data");
    assert_eq!(listed["details"], details, "the details are data");
    assert_eq!(listed["queue"], "external");
    assert_eq!(
        listed["signature_uuid"],
        "b5a1d3f2-0000-4000-8000-000000000001"
    );
    assert_eq!(listed["signature_version"], "abc123");
    assert_eq!(listed["signature_family"], "yara");
    assert!(listed["created_at"].is_string());
    assert_eq!(page["next"], first);
    let rest = client
        .json(
            Method::GET,
            DETECTIONS,
            &format!("{DETECTIONS}?alert={target}&after={first}"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(rest["detections"].as_array().map(Vec::len), Some(1));
    assert_eq!(rest["detections"][0]["id"], second);
    assert_eq!(rest["detections"][0]["details"], Value::Null);
    assert_eq!(rest["next"], Value::Null);
    // one on the alert itself, as configuration_defined_tagging makes (PLAN.md 7.6), has no observable
    let on_root: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.detections (root_id, description, signature_uuid)
         VALUES ($1, 'tag phish is configured to be alertable', '14564014-a223-440a-914f-03a1f322e1bf')
         RETURNING id",
    )
    .bind(target)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("a detection");
    let root_page = client
        .json(
            Method::GET,
            DETECTIONS,
            &format!("{DETECTIONS}?alert={target}&after={second}"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(root_page["detections"][0]["id"], on_root);
    assert_eq!(root_page["detections"][0]["observable"], Value::Null);
    assert_eq!(root_page["detections"][0]["module"], Value::Null);

    // every alert's, oldest first, paged to the end
    let mut seen = Vec::new();
    let mut after: Option<i64> = None;
    loop {
        let path = match after {
            Some(after) => format!("{DETECTIONS}?limit=1&after={after}"),
            None => format!("{DETECTIONS}?limit=1"),
        };
        let page = client
            .json(
                Method::GET,
                DETECTIONS,
                &path,
                Some(token),
                Send::Nothing,
                StatusCode::OK,
            )
            .await;
        for listed in page["detections"].as_array().expect("detections") {
            seen.push((
                listed["id"].as_i64().expect("an id"),
                listed["alert"].as_str().expect("an alert").to_owned(),
            ));
        }
        match page["next"].as_i64() {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    let ids: Vec<i64> = seen.iter().map(|(id, _)| *id).collect();
    assert!(ids.is_sorted(), "{ids:?}");
    assert!(ids.contains(&first) && ids.contains(&second), "{ids:?}");
    assert!(
        !ids.contains(&hidden),
        "a root that isn't an alert isn't listed"
    );
    assert!(
        seen.iter().any(|(_, alert)| *alert == earlier.to_string()),
        "the earlier alert's detection is listed"
    );

    for bad in ["?limit=0", "?limit=1001", "?alert=x", "?after=x"] {
        client
            .json(
                Method::GET,
                DETECTIONS,
                &format!("{DETECTIONS}{bad}"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    for missing in [Uuid::nil(), quiet.id] {
        let body = client
            .json(
                Method::GET,
                DETECTIONS,
                &format!("{DETECTIONS}?alert={missing}"),
                Some(token),
                Send::Nothing,
                StatusCode::NOT_FOUND,
            )
            .await;
        assert_eq!(body["error"], format!("no alert {missing}"));
    }
}

/// ace3's verdict writes under `/alerts/{uuid}/detection-points` (PLAN.md 7.14): set, clear and confirm,
/// each answering with what the list says, and refused on an alert whose disposition doesn't take them.
pub(crate) async fn verdicts(client: &mut Client<'_>, token: &str) {
    let db = client.stack.test_db.db().pool();
    let target = alert(
        client.stack,
        "graded",
        &[(ObservableKind::Fqdn, "graded.example")],
    )
    .await;
    let first = detection(client.stack, target, "first", None).await;
    let second: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.detections (root_id, description, signature_uuid)
         VALUES ($1, 'tag phish is configured to be alertable', '14564014-a223-440a-914f-03a1f322e1bf')
         RETURNING id",
    )
    .bind(target)
    .fetch_one(db)
    .await
    .expect("a detection");
    let disposition = |name: &'static str| async move {
        sqlx::query(
            "UPDATE analysis.roots SET disposition = $2,
                 dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
             WHERE id = $1",
        )
        .bind(target)
        .bind(name)
        .execute(db)
        .await
        .expect("dispositions");
    };
    disposition("DELIVERY").await;
    let at = |detection: &dyn std::fmt::Display| {
        VERDICT
            .replace("{id}", &target.to_string())
            .replace("{detection}", &detection.to_string())
    };
    let confirm = CONFIRM.replace("{id}", &target.to_string());

    let set = client
        .json(
            Method::PUT,
            VERDICT,
            &at(&first),
            Some(token),
            Send::Json(json!({"verdict": "fp"})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(set["id"], first);
    assert_eq!(set["verdict"], "fp");
    assert_eq!(set["verdict_source"], "explicit");
    assert_eq!(set["override"], "fp");
    assert_eq!(set["override_by"]["kind"], "api_key");
    assert!(set["override_set_at"].is_string());
    let listed = client
        .json(
            Method::GET,
            DETECTIONS,
            &format!("{DETECTIONS}?alert={target}&f=verdict:fp"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(listed["detections"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["detections"][0]["id"], first);
    let unconfirmed = client
        .json(
            Method::GET,
            DETECTIONS,
            &format!("{DETECTIONS}?alert={target}&f=source:inherited_multi"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(unconfirmed["detections"][0]["id"], second);
    assert_eq!(unconfirmed["detections"][0]["verdict"], "tp");
    assert_eq!(unconfirmed["detections"][0]["override"], Value::Null);

    let cleared = client
        .json(
            Method::DELETE,
            VERDICT,
            &at(&first),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(cleared["verdict"], "tp");
    assert_eq!(cleared["verdict_source"], "inherited_multi");
    assert_eq!(cleared["override"], Value::Null);
    assert_eq!(cleared["override_by"], Value::Null);
    let confirmed = client
        .json(
            Method::POST,
            CONFIRM,
            &confirm,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(confirmed, json!({"confirmed": 2}));
    let again = client
        .json(
            Method::POST,
            CONFIRM,
            &confirm,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(again, json!({"confirmed": 0}));

    for bad in [
        json!({"verdict": "maybe"}),
        json!({"verdict": "TP"}),
        json!({}),
        json!({"verdict": "fp", "user": "x"}),
    ] {
        client
            .json(
                Method::PUT,
                VERDICT,
                &at(&first),
                Some(token),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            Method::PUT,
            VERDICT,
            &at(&"x"),
            Some(token),
            Send::Json(json!({"verdict": "fp"})),
            StatusCode::BAD_REQUEST,
        )
        .await;
    client
        .json(
            Method::DELETE,
            VERDICT,
            &at(&"x"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    client
        .json(
            Method::POST,
            CONFIRM,
            &CONFIRM.replace("{id}", "x"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    let elsewhere = VERDICT
        .replace("{id}", &Uuid::nil().to_string())
        .replace("{detection}", &first.to_string());
    for path in [at(&i64::MAX), elsewhere] {
        client
            .json(
                Method::PUT,
                VERDICT,
                &path,
                Some(token),
                Send::Json(json!({"verdict": "fp"})),
                StatusCode::NOT_FOUND,
            )
            .await;
        client
            .json(
                Method::DELETE,
                VERDICT,
                &path,
                Some(token),
                Send::Nothing,
                StatusCode::NOT_FOUND,
            )
            .await;
    }
    client
        .json(
            Method::POST,
            CONFIRM,
            &CONFIRM.replace("{id}", &Uuid::nil().to_string()),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    let big = format!("{{\"verdict\": \"{}\"}}", "f".repeat(MAX_JSON));
    client
        .json(
            Method::PUT,
            VERDICT,
            &at(&first),
            Some(token),
            Send::Bytes(big.into_bytes()),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;

    // an FP alert: correct its disposition instead
    disposition("FALSE_POSITIVE").await;
    let refused = client
        .json(
            Method::PUT,
            VERDICT,
            &at(&first),
            Some(token),
            Send::Json(json!({"verdict": "tp"})),
            StatusCode::CONFLICT,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("correct its disposition")),
        "{refused}"
    );
    client
        .json(
            Method::DELETE,
            VERDICT,
            &at(&first),
            Some(token),
            Send::Nothing,
            StatusCode::CONFLICT,
        )
        .await;
    client
        .json(
            Method::POST,
            CONFIRM,
            &confirm,
            Some(token),
            Send::Nothing,
            StatusCode::CONFLICT,
        )
        .await;
    let (status, _, csv) = client
        .text(
            DETECTION_CSV,
            &format!("{DETECTION_CSV}?alert={target}"),
            token,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let header = csv.lines().next().unwrap_or_default();
    assert!(
        header.ends_with(",verdict,verdict_source,override,override_by,override_set_at"),
        "{header}"
    );
    assert!(
        csv.contains(",fp,inherited_single,tp,"),
        "the stored TP is masked: {csv}"
    );
}

pub(crate) async fn reads_observables(client: &mut Client<'_>, token: &str, id: Uuid, file: i64) {
    let db = client.stack.test_db.db().pool();
    let fqdn: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'fqdn'",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .expect("the fqdn");
    let result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details, summary, pivot_links)
         VALUES ($1, $2, 'rdap_analyzer', 'test_stub', 1, '{\"note\": \"found\"}', 'a summary',
                 '[{\"url\": \"https://rdap.example.com/d/1\", \"text\": \"RDAP\", \"icon\": \"rdap\"}]') RETURNING id",
    )
    .bind(id).bind(fqdn).fetch_one(db).await.expect("a result");
    sqlx::query("INSERT INTO analysis.detections (root_id, observable_id, result_id, description) VALUES ($1, $2, $3, 'bad')")
        .bind(id).bind(fqdn).bind(result).execute(db).await.expect("a detection");
    // a module that ran to its end and says it failed, and one whose task failed with no result
    sqlx::query(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details, error)
         VALUES ($1, $2, 'nrd_analyzer', 'test_stub', 1, '{}', 'rdap: no answer')",
    )
    .bind(id).bind(fqdn).execute(db).await.expect("a failed result");
    let failed_task: i64 = sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, error)
         VALUES ($1, $2, 'fqdn_analyzer', 'failed', 'killed at its deadline') RETURNING id",
    )
    .bind(id)
    .bind(fqdn)
    .fetch_one(db)
    .await
    .expect("a failed task");

    let page = client
        .json(
            Method::GET,
            OBSERVABLES,
            &format!("{}?limit=1", fill(OBSERVABLES, id, 0)),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let observables = page["observables"].as_array().expect("observables");
    assert_eq!(observables.len(), 1);
    assert_eq!(observables[0]["id"], fqdn, "in the order they were added");
    assert_eq!(
        observables[0]["results"][1]["details"],
        json!({"note": "found"})
    );
    // in the module's order: nrd_analyzer, which said it failed, then rdap_analyzer
    assert_eq!(observables[0]["results"][0]["module"], "nrd_analyzer");
    assert_eq!(observables[0]["results"][0]["error"], "rdap: no answer");
    assert_eq!(observables[0]["results"][1]["summary"], "a summary");
    assert_eq!(observables[0]["results"][1]["error"], Value::Null);
    // each result's pivot links (PLAN.md decision 32 part (b)), none for one without
    assert_eq!(
        observables[0]["results"][1]["pivot_links"],
        json!([{"url": "https://rdap.example.com/d/1", "text": "RDAP", "icon": "rdap"}])
    );
    assert_eq!(observables[0]["results"][0]["pivot_links"], json!([]));
    // and the alert's own, on its detail
    sqlx::query(
        "UPDATE analysis.roots SET pivot_links = '[{\"url\": \"https://hunt.example.com/q\", \"text\": \"Search\"}]'
         WHERE id = $1",
    )
    .bind(id)
    .execute(db)
    .await
    .expect("the root's links");
    let detail = client
        .json(
            Method::GET,
            ONE,
            &fill(ONE, id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        detail["pivot_links"],
        json!([{"url": "https://hunt.example.com/q", "text": "Search", "icon": null}])
    );
    // the module whose task failed left no result, so it's listed apart, by its task
    assert_eq!(
        observables[0]["failed_modules"],
        json!([{"module": "fqdn_analyzer", "error": "killed at its deadline", "task": failed_task}])
    );
    assert_eq!(
        observables[0]["detections"][0],
        json!({"description": "bad", "details": null, "module": "rdap_analyzer"})
    );
    assert_eq!(page["next"], fqdn);
    let rest = client
        .json(
            Method::GET,
            OBSERVABLES,
            &format!("{}?after={fqdn}", fill(OBSERVABLES, id, 0)),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(rest["observables"][0]["id"], file);
    assert_eq!(
        rest["observables"][0]["files"][0]["path"],
        "mail/invoice.zip"
    );
    assert_eq!(rest["observables"][0]["failed_modules"], json!([]));
    assert_eq!(rest["next"], Value::Null);
    for bad in ["?limit=501", "?limit=0", "?after=x"] {
        client
            .json(
                Method::GET,
                OBSERVABLES,
                &format!("{}{bad}", fill(OBSERVABLES, id, 0)),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            Method::GET,
            OBSERVABLES,
            &fill(OBSERVABLES, Uuid::nil(), 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    // a root no detection made an alert isn't one
    let root = NewRoot::new("analysis");
    let mut tx = client.stack.test_db.db().begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    client
        .json(
            Method::GET,
            OBSERVABLES,
            &fill(OBSERVABLES, root.id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    client
        .json(
            Method::GET,
            ONE,
            &fill(ONE, root.id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
}

/// PLAN.md 5.13: an alert's graph, built from its tree's observables, results, additions, tags and
/// relationships, with hostile text kept as it is; one past the bounds cut with a note; and its errors.
pub(crate) async fn reads_graph(client: &mut Client<'_>, token: &str) {
    let stack = client.stack;
    let db = stack.test_db.db().pool();
    let id = alert(
        stack,
        "<img src=x onerror=alert(1)>",
        &[(ObservableKind::Fqdn, "evil.example.com")],
    )
    .await;
    let fqdn: i64 = sqlx::query_scalar(
        "UPDATE analysis.observables SET tags = ARRAY['<b>tag</b>'] WHERE root_id = $1 RETURNING id",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .expect("the fqdn");
    let result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'rdap_analyzer', 'test_stub', 1, '{}') RETURNING id",
    )
    .bind(id)
    .bind(fqdn)
    .fetch_one(db)
    .await
    .expect("a result");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    let ip = tree::upsert_observable(
        &mut tx,
        id,
        &NewObservable::new(ObservableKind::Ip, "192.0.2.1"),
    )
    .await
    .expect("adds")
    .id
    .0;
    tx.commit().await.expect("commits");
    sqlx::query("INSERT INTO analysis.result_additions (root_id, result_id, observable_id) VALUES ($1, $2, $3)")
        .bind(id).bind(result).bind(ip).execute(db).await.expect("an addition");
    sqlx::query(
        "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type, target_value)
         VALUES ($1, $2, 'related_to', 'fqdn', 'evil.example.com')",
    )
    .bind(id).bind(ip).execute(db).await.expect("a relationship");

    let graph = client
        .json(
            Method::GET,
            GRAPH,
            &fill(GRAPH, id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let (o, r, i) = (format!("o{fqdn}"), format!("r{result}"), format!("o{ip}"));
    assert_eq!(graph["alert"], id.to_string());
    assert_eq!(
        graph["nodes"],
        json!([
            {"id": "alert", "kind": "alert", "label": "<img src=x onerror=alert(1)>", "observable": null, "result": null},
            {"id": o, "kind": "observable", "label": "fqdn: evil.example.com", "observable": fqdn, "result": null},
            {"id": "t0", "kind": "tag", "label": "<b>tag</b>", "observable": null, "result": null},
            {"id": r, "kind": "result", "label": "rdap_analyzer", "observable": null, "result": result},
            {"id": i, "kind": "observable", "label": "ip: 192.0.2.1", "observable": ip, "result": null},
        ])
    );
    assert_eq!(
        graph["edges"],
        json!([
            {"from": "alert", "to": o, "kind": "observed", "relationship": null},
            {"from": o, "to": "t0", "kind": "tagged", "relationship": null},
            {"from": o, "to": r, "kind": "analyzed", "relationship": null},
            {"from": r, "to": i, "kind": "added", "relationship": null},
            {"from": i, "to": o, "kind": "related", "relationship": "related_to"},
        ])
    );
    assert_eq!(
        (&graph["truncated"], &graph["note"]),
        (&json!(false), &Value::Null)
    );

    // past its bounds: the alert and the first 999 of 1200 observables
    let many: Vec<String> = (0..1200).map(|n| format!("h{n:04}.example")).collect();
    let observables: Vec<(ObservableKind, &str)> = many
        .iter()
        .map(|value| (ObservableKind::Fqdn, value.as_str()))
        .collect();
    let big = alert(stack, "many", &observables).await;
    let graph = client
        .json(
            Method::GET,
            GRAPH,
            &fill(GRAPH, big, 0),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        graph["nodes"].as_array().map(Vec::len),
        Some(ace_service::MAX_GRAPH_NODES)
    );
    assert_eq!(
        graph["edges"].as_array().map(Vec::len),
        Some(ace_service::MAX_GRAPH_NODES - 1)
    );
    assert_eq!(graph["nodes"][999]["label"], "fqdn: h0998.example");
    assert_eq!(graph["truncated"], true);
    assert_eq!(
        graph["note"],
        "The graph was cut short: it shows 1000 of 1201 nodes and 999 of 1200 edges, those nearest the alert."
    );

    client
        .json(
            Method::GET,
            GRAPH,
            "/api/alerts/v1/alerts/x/graph",
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    let missing = client
        .json(
            Method::GET,
            GRAPH,
            &fill(GRAPH, Uuid::nil(), 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(missing["error"], format!("no alert {}", Uuid::nil()));
    // a root no detection made an alert isn't one
    let root = NewRoot::new("analysis");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    client
        .json(
            Method::GET,
            GRAPH,
            &fill(GRAPH, root.id, 0),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
}

pub(crate) async fn downloads(
    client: &mut Client<'_>,
    token: &str,
    id: Uuid,
    file: i64,
    bytes: &[u8],
) {
    let response = client
        .call(
            Method::GET,
            FILE,
            &fill(FILE, id, file),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/zip");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    let zipped = response.bytes().await.expect("the zip");
    let mut archive = zip::ZipArchive::new(Cursor::new(zipped.to_vec())).expect("a zip");
    assert!(archive.by_index(0).is_err(), "it needs the password");
    let mut entry = archive
        .by_index_decrypt(0, b"infected")
        .expect("opens with ace3's password");
    assert_eq!(entry.name().expect("a name"), "invoice.zip");
    let mut unzipped = Vec::new();
    entry.read_to_end(&mut unzipped).expect("reads");
    assert_eq!(unzipped, bytes);

    let (action, target, details, src_ip): (String, String, Value, Option<String>) = sqlx::query_as(
        "SELECT action, target_id, details, host(src_ip) FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the download's row");
    assert_eq!(action, "download_file");
    assert_eq!(target, format!("{id}/{file}"));
    assert_eq!(details["path"], "mail/invoice.zip");
    assert_eq!(src_ip.as_deref(), Some("127.0.0.1"));

    let fqdn: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'fqdn'",
    )
    .bind(id)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the fqdn");
    let error = client
        .json(
            Method::GET,
            FILE,
            &fill(FILE, id, fqdn),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(error["error"], format!("observable {fqdn} isn't a file"));
    client
        .json(
            Method::GET,
            FILE,
            &format!("/api/alerts/v1/alerts/{id}/observables/x/file"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    client
        .json(
            Method::GET,
            FILE,
            &fill(FILE, id, file + 1000),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    client
        .json(
            Method::GET,
            FILE,
            &fill(FILE, Uuid::nil(), file),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
}

pub(crate) async fn dispositions(client: &mut Client<'_>, token: &str) {
    // the site's set, in order, with every key and the class: ace3's, then the site's two
    let listed = client
        .json(
            Method::GET,
            DISPOSITIONS,
            DISPOSITIONS,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let listed = listed["dispositions"].as_array().expect("a list");
    let names: Vec<&str> = listed
        .iter()
        .map(|d| d["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(
        names,
        [
            "OPEN",
            "FALSE_POSITIVE",
            "IGNORE",
            "UNKNOWN",
            "REVIEWED",
            "GRAYWARE",
            "POLICY_VIOLATION",
            "RECONNAISSANCE",
            "WEAPONIZATION",
            "DELIVERY",
            "EXPLOITATION",
            "INSTALLATION",
            "COMMAND_AND_CONTROL",
            "EXFIL",
            "DAMAGE",
            "SIMULATED",
            "SITE_CHECKED",
            "SITE_SWEEP",
        ]
    );
    assert_eq!(
        listed[0],
        json!({"name": "OPEN", "rank": 0, "css": "light", "show_save_to_event": false,
               "analyst_selectable": true, "class": null})
    );
    assert_eq!(
        listed[1],
        json!({"name": "FALSE_POSITIVE", "rank": 20, "css": "success", "show_save_to_event": false,
               "analyst_selectable": true, "class": "fp"})
    );
    assert_eq!(
        listed[9],
        json!({"name": "DELIVERY", "rank": 100, "css": "danger", "show_save_to_event": true,
               "analyst_selectable": true, "class": "tp"})
    );
    assert_eq!(
        listed[15],
        json!({"name": "SIMULATED", "rank": 55, "css": "info", "show_save_to_event": false,
               "analyst_selectable": false, "class": "tp"})
    );
    assert_eq!(
        listed[16],
        json!({"name": "SITE_CHECKED", "rank": 45, "css": "site-checked", "show_save_to_event": true,
               "analyst_selectable": true, "class": "fp"})
    );
    assert_eq!(
        listed[17],
        json!({"name": "SITE_SWEEP", "rank": 5, "css": "dark", "show_save_to_event": false,
               "analyst_selectable": false, "class": null})
    );
    // whoever reads alerts reads them: alert:read alone, and not a key that only writes
    let reader = key(client.stack, &["alert:read"]).await;
    client
        .json(
            Method::GET,
            DISPOSITIONS,
            DISPOSITIONS,
            Some(&reader),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let writer = key(client.stack, &["alert:write"]).await;
    let refused = client
        .json(
            Method::GET,
            DISPOSITIONS,
            DISPOSITIONS,
            Some(&writer),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:read");
    let id = alert(
        client.stack,
        "to disposition",
        &[(ObservableKind::Fqdn, "a.example")],
    )
    .await;
    let done = client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, id, 0),
            Some(token),
            Send::Json(json!({"disposition": "FALSE_POSITIVE"})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(done, json!({"cancelled": 0, "stopped": 0, "queued": 0}));
    let (disposition, by): (String, Value) = sqlx::query_as(
        "SELECT disposition, dispositioned_by::jsonb FROM analysis.roots WHERE id = $1",
    )
    .bind(id)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the root");
    assert_eq!(disposition, "FALSE_POSITIVE");
    assert_eq!(by["kind"], "api_key");
    // the site's own disposition is taken
    client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, id, 0),
            Some(token),
            Send::Json(json!({"disposition": "SITE_CHECKED"})),
            StatusCode::OK,
        )
        .await;
    for bad in [
        json!({"disposition": "false positive"}),
        json!({"disposition": ""}),
        // well formed, but not one of the site's
        json!({"disposition": "MALICIOUS"}),
        // only ACE sets these, so an API key can't
        json!({"disposition": "SIMULATED"}),
        json!({"disposition": "SITE_SWEEP"}),
        json!({"verdict": "IGNORE"}),
        json!([]),
    ] {
        client
            .json(
                Method::PUT,
                DISPOSITION,
                &fill(DISPOSITION, id, 0),
                Some(token),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, id, 0),
            Some(token),
            Send::Bytes(b"{".to_vec()),
            StatusCode::BAD_REQUEST,
        )
        .await;
    client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, Uuid::nil(), 0),
            Some(token),
            Send::Json(json!({"disposition": "IGNORE"})),
            StatusCode::NOT_FOUND,
        )
        .await;
    // an alert whose disposition only ACE sets can't be changed by an API key
    sqlx::query("UPDATE analysis.roots SET disposition = 'SIMULATED' WHERE id = $1")
        .bind(id)
        .execute(client.stack.test_db.db().pool())
        .await
        .expect("sets it as ACE would");
    let refused = client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, id, 0),
            Some(token),
            Send::Json(json!({"disposition": "FALSE_POSITIVE"})),
            StatusCode::CONFLICT,
        )
        .await;
    assert!(refused.to_string().contains("set only by ACE"), "{refused}");
    let still: String = sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
        .bind(id)
        .fetch_one(client.stack.test_db.db().pool())
        .await
        .expect("the root");
    assert_eq!(still, "SIMULATED");
    let big = format!("{{\"disposition\": \"{}\"}}", "A".repeat(MAX_JSON));
    client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, id, 0),
            Some(token),
            Send::Bytes(big.into_bytes()),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
}

/// PLAN.md decision 31: the directives an analyst may add, listed under `alert:read`, and added to an
/// observable under `observable:write`, which refuses one the binary doesn't list, an alert only ACE
/// dispositions, and an alert or observable that isn't there, with one audit row for each that's added.
pub(crate) async fn directives(client: &mut Client<'_>, token: &str) {
    let listed = client
        .json(
            Method::GET,
            DIRECTIVES,
            DIRECTIVES,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let listed = listed["directives"].as_array().expect("a list");
    let names: Vec<&str> = listed
        .iter()
        .map(|d| d["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(
        names,
        [
            "collect_file",
            "crawl",
            "crawl_extracted_urls",
            "extract_iocs",
            "extract_urls",
        ]
    );
    assert_eq!(
        listed[1],
        json!({"name": "crawl", "description": "crawl the URL"})
    );
    let writer = key(client.stack, &["observable:write"]).await;
    let refused = client
        .json(
            Method::GET,
            DIRECTIVES,
            DIRECTIVES,
            Some(&writer),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:read");

    let id = alert(
        client.stack,
        "to direct",
        &[(ObservableKind::Url, "https://a.example/x")],
    )
    .await;
    let observable: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'url'",
    )
    .bind(id)
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the observable");
    let path = fill(ADD_DIRECTIVES, id, observable);
    // alert:read and alert:write aren't observable:write: nothing is added and there's no row
    let before = audit_count(client.stack).await;
    let refused = client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(token),
            good_body_json(ADD_DIRECTIVES),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs observable:write");
    assert_eq!(audit_count(client.stack).await, before);
    let done = client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            Send::Json(json!({"directives": ["crawl", "extract_iocs", "crawl"]})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        done,
        json!({"added": ["crawl", "extract_iocs"], "directives": ["crawl", "extract_iocs"],
               "queued": 0})
    );
    assert_eq!(audit_count(client.stack).await, before + 1);
    let (action, target, by): (String, String, Value) = sqlx::query_as(
        "SELECT action, target_id, actor FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the row");
    assert_eq!(action, "add_directives");
    assert_eq!(target, format!("{id}/{observable}"));
    assert_eq!(by["kind"], "api_key");
    // one it has already is left as it is, and the alert is analyzed again all the same
    let again = client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            Send::Json(json!({"directives": ["crawl", "extract_urls"]})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(again["added"], json!(["extract_urls"]));
    assert_eq!(
        again["directives"],
        json!(["crawl", "extract_iocs", "extract_urls"])
    );

    // a directive the binary doesn't list, only ACE's own, none, or a body that isn't one
    let rows = audit_count(client.stack).await;
    for bad in [
        json!({"directives": ["exclude_all"]}),
        json!({"directives": ["crawl", "locate_file"]}),
        json!({"directives": []}),
        json!({"directives": "crawl"}),
        json!({"directive": ["crawl"]}),
    ] {
        client
            .json(
                Method::POST,
                ADD_DIRECTIVES,
                &path,
                Some(&writer),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    let unlisted = client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            Send::Json(json!({"directives": ["<script>"]})),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert!(
        unlisted["error"]
            .as_str()
            .is_some_and(|e| e.contains("not a directive an analyst may add: \"<script>\"")),
        "{unlisted}"
    );
    // no alert, no observable in it, and a root that isn't an alert
    client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &fill(ADD_DIRECTIVES, Uuid::nil(), observable),
            Some(&writer),
            good_body_json(ADD_DIRECTIVES),
            StatusCode::NOT_FOUND,
        )
        .await;
    client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &fill(ADD_DIRECTIVES, id, observable + 1_000_000),
            Some(&writer),
            good_body_json(ADD_DIRECTIVES),
            StatusCode::NOT_FOUND,
        )
        .await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(id)
        .execute(client.stack.test_db.db().pool())
        .await
        .expect("no longer an alert");
    client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            good_body_json(ADD_DIRECTIVES),
            StatusCode::NOT_FOUND,
        )
        .await;
    alerted(client.stack, id).await;
    // an alert only ACE dispositions isn't analyzed again
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
         WHERE id = $1",
    )
    .bind(id)
    .execute(client.stack.test_db.db().pool())
    .await
    .expect("sets it as ACE would");
    let frozen = client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            Send::Json(json!({"directives": ["collect_file"]})),
            StatusCode::CONFLICT,
        )
        .await;
    assert!(frozen.to_string().contains("set only by ACE"), "{frozen}");
    client
        .json(
            Method::POST,
            ADD_DIRECTIVES,
            &path,
            Some(&writer),
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    assert_eq!(
        audit_count(client.stack).await,
        rows,
        "no refusal has a row"
    );
    let kept: Vec<String> =
        sqlx::query_scalar("SELECT directives FROM analysis.observables WHERE id = $1")
            .bind(observable)
            .fetch_one(client.stack.test_db.db().pool())
            .await
            .expect("the observable");
    assert_eq!(kept, ["crawl", "extract_iocs", "extract_urls"]);
}

pub(crate) async fn add_observables(client: &mut Client<'_>, token: &str) {
    let id = alert(
        client.stack,
        "add-observable-target",
        &[(ObservableKind::Fqdn, "initial.example.com")],
    )
    .await;
    let disp = alert(
        client.stack,
        "add-observable-dispositioned",
        &[(ObservableKind::Fqdn, "disp.example.com")],
    )
    .await;
    let frozen_id = alert(
        client.stack,
        "add-observable-frozen",
        &[(ObservableKind::Fqdn, "frozen.example.com")],
    )
    .await;
    let path = fill(OBSERVABLES, id, 0);
    let obs_only = key(client.stack, &["alert:read", "observable:write"]).await;
    let writer = key(client.stack, &["alert:read", "alert:write"]).await;

    // alert:read + observable:write is not alert:write
    let before = audit_count(client.stack).await;
    let refused = client
        .json(
            Method::POST,
            OBSERVABLES,
            &path,
            Some(&obs_only),
            good_body_json(OBSERVABLES),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:write");
    let bulk_refused = client
        .json(
            Method::POST,
            BULK_OBSERVABLES,
            BULK_OBSERVABLES,
            Some(&obs_only),
            good_body_json(BULK_OBSERVABLES),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(bulk_refused["error"], "this needs alert:write");
    assert_eq!(audit_count(client.stack).await, before);

    // Single alert add: creates observable, sets time + directives, records added_by
    let done = client
        .json(
            Method::POST,
            OBSERVABLES,
            &path,
            Some(&writer),
            Send::Json(json!({
                "type": "ipv4",
                "value": "198.51.100.88",
                "time": "2026-06-01T10:00:00Z",
                "directives": ["crawl", "crawl"]
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(done["type"], "ipv4");
    assert_eq!(done["value"], "198.51.100.88");
    assert_eq!(done["time"], "2026-06-01T10:00:00Z");
    assert_eq!(done["created"], true);
    assert_eq!(done["added_directives"], json!(["crawl"]));
    assert_eq!(done["directives"], json!(["crawl"]));
    let added_id = done["id"].as_i64().expect("id");

    // GET /observables exposes added_by and added_at for the analyst-added observable
    let page = client
        .json(
            Method::GET,
            OBSERVABLES,
            &path,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let list = page["observables"].as_array().expect("observables");
    let found = list
        .iter()
        .find(|o| o["id"] == added_id)
        .expect("new observable");
    assert_eq!(found["added_by"]["kind"], "api_key");
    assert!(found["added_at"].is_string());

    // Re-adding the same observable merges without creating a new row
    let again = client
        .json(
            Method::POST,
            OBSERVABLES,
            &path,
            Some(&writer),
            Send::Json(json!({
                "type": "ipv4",
                "value": "198.51.100.88",
                "directives": ["extract_urls"]
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(again["id"], added_id);
    assert_eq!(again["created"], false);
    assert_eq!(again["added_directives"], json!(["extract_urls"]));
    assert_eq!(again["directives"], json!(["crawl", "extract_urls"]));

    // 400s on single
    for bad in [
        json!({"type": "unknown_type", "value": "x"}),
        json!({"type": "ipv4", "value": "not-an-ip"}),
        json!({"type": "file", "value": "a".repeat(64)}),
        json!({"type": "ipv4", "value": "198.51.100.1", "directives": ["nope"]}),
        json!({"type": "ipv4", "value": "198.51.100.1", "extra": 1}),
    ] {
        client
            .json(
                Method::POST,
                OBSERVABLES,
                &path,
                Some(&writer),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    // 404 on unknown alert
    client
        .json(
            Method::POST,
            OBSERVABLES,
            &fill(OBSERVABLES, Uuid::nil(), 0),
            Some(&writer),
            good_body_json(OBSERVABLES),
            StatusCode::NOT_FOUND,
        )
        .await;

    // 409 on frozen alert
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
         WHERE id = $1",
    )
    .bind(frozen_id)
    .execute(client.stack.test_db.db().pool())
    .await
    .expect("freezes");
    let frozen = client
        .json(
            Method::POST,
            OBSERVABLES,
            &fill(OBSERVABLES, frozen_id, 0),
            Some(&writer),
            good_body_json(OBSERVABLES),
            StatusCode::CONFLICT,
        )
        .await;
    assert!(frozen.to_string().contains("set only by ACE"), "{frozen}");

    // 413 on single
    client
        .json(
            Method::POST,
            OBSERVABLES,
            &path,
            Some(&writer),
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;

    // Disposition one alert so we can verify bulk puts it back in correlation mode
    client
        .json(
            Method::PUT,
            DISPOSITION,
            &fill(DISPOSITION, disp, 0),
            Some(&writer),
            Send::Json(json!({"disposition": "FALSE_POSITIVE"})),
            StatusCode::OK,
        )
        .await;

    // Bulk add across open, dispositioned, missing, and frozen alerts
    let missing = Uuid::new_v4();
    let bulk = client
        .json(
            Method::POST,
            BULK_OBSERVABLES,
            BULK_OBSERVABLES,
            Some(&writer),
            Send::Json(json!({
                "alerts": [id, disp, missing, frozen_id],
                "type": "fqdn",
                "value": "bulk.example.com",
                "directives": ["crawl"]
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(bulk["added"].as_array().expect("added").len(), 2);
    assert_eq!(bulk["added"][0]["alert"], id.to_string());
    assert_eq!(bulk["added"][1]["alert"], disp.to_string());
    assert_eq!(bulk["failed"].as_array().expect("failed").len(), 2);
    assert_eq!(bulk["failed"][0]["alert"], missing.to_string());
    assert_eq!(bulk["failed"][1]["alert"], frozen_id.to_string());
    let mode: String = sqlx::query_scalar("SELECT analysis_mode FROM analysis.roots WHERE id = $1")
        .bind(disp)
        .fetch_one(client.stack.test_db.db().pool())
        .await
        .expect("mode");
    assert_eq!(mode, "correlation");

    // 400s and 413 on bulk
    for bad in [
        json!({"alerts": [], "type": "fqdn", "value": "a.example"}),
        json!({"alerts": [id], "type": "no_such_type", "value": "a.example"}),
        json!({"alerts": [id], "type": "ipv4", "value": "bad"}),
        json!({"alerts": [id], "type": "fqdn", "value": "a.example", "directives": ["nope"]}),
    ] {
        client
            .json(
                Method::POST,
                BULK_OBSERVABLES,
                BULK_OBSERVABLES,
                Some(&writer),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            Method::POST,
            BULK_OBSERVABLES,
            BULK_OBSERVABLES,
            Some(&writer),
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
}

async fn set_owner(stack: &Stack, alert: Uuid, user: Uuid) {
    sqlx::query("UPDATE analysis.roots SET owner_id = $2, owned_at = now() WHERE id = $1")
        .bind(alert)
        .bind(user)
        .execute(stack.test_db.db().pool())
        .await
        .expect("sets the owner");
}

async fn owner_of(stack: &Stack, alert: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT owner_id FROM analysis.roots WHERE id = $1")
        .bind(alert)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads")
}

/// `PUT /api/alerts/v1/owner` (PLAN.md 7.17): ace3's `tests/aceapi_v2/alerts/test_owner.py`, its eleven
/// cases, and `test_meta.py`'s two about the owner.
///
/// `test_requires_auth` and `test_requires_alert_write`: the sweep, and the reader below.
/// `test_rejects_an_incomplete_request` (two): the bad bodies. `test_take`,
/// `test_take_leaves_an_alert_another_analyst_owns_alone`, `test_take_a_confirmed_alert`,
/// `test_a_confirmation_for_another_owner_changes_nothing`, `test_assign`, `test_unassign`,
/// `test_the_new_owner_must_be_an_enabled_user` and
/// `test_a_key_that_is_not_a_user_cannot_change_owners` are each a block here, in that order.
/// `test_unowned_alert` and `test_owned_alert` read the owner from the alert itself. The disposition's
/// `take_from` is ace3's GUI form field, `test_set_disposition_leaves_alert_owned_by_another_alone` and
/// `test_set_disposition_takes_confirmed_alert`, through the API.
pub(crate) async fn owners(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let grants = ["alert:read", "alert:write"];
    let (me, mine) = session_of(stack, "owner-caller", &grants).await;
    let (jane, _) = session_of(stack, "jane_owner", &grants).await;
    let (raj, _) = session_of(stack, "raj_assignee", &grants).await;
    for (user, display) in [(jane, "Jane"), (raj, "Raj")] {
        sqlx::query("UPDATE service.users SET display_name = $2 WHERE id = $1")
            .bind(user)
            .bind(display)
            .execute(stack.test_db.db().pool())
            .await
            .expect("names them");
    }
    let t = Some(mine.as_str());
    let new = async |title: &str| alert(stack, title, &[]).await;
    async fn one_of(client: &mut Client<'_>, id: Uuid, token: Option<&str>) -> Value {
        client
            .json(
                Method::GET,
                ONE,
                &fill(ONE, id, 0),
                token,
                Send::Nothing,
                StatusCode::OK,
            )
            .await["alert"]
            .clone()
    }

    // nobody owns a new alert
    let (first, second) = (new("owner one").await, new("owner two").await);
    let unowned = one_of(client, first, t).await;
    assert_eq!(
        (
            &unowned["owner"],
            &unowned["owner_name"],
            &unowned["owned_at"]
        ),
        (&Value::Null, &Value::Null, &Value::Null)
    );

    // take: each alert is the caller's, with an audit row
    let rows = audit_count(stack).await;
    let taken = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [first, second], "owner": me})),
            S::OK,
        )
        .await;
    assert_eq!(
        taken,
        json!({"applied": [first, second], "skipped": {}, "message": null})
    );
    for alert in [first, second] {
        assert_eq!(owner_of(stack, alert).await, Some(me));
    }
    assert_eq!(audit_count(stack).await, rows + 2);
    let owned = one_of(client, first, t).await;
    assert_eq!(owned["owner"], json!(me));
    // no display name: the username
    assert_eq!(owned["owner_name"], "owner-caller");
    assert!(owned["owned_at"].is_string(), "{owned}");
    // the list filters and sorts by it, $USER being the caller
    let listed = client
        .json(
            M::GET,
            LIST,
            &format!("{LIST}?f=owner:$USER&sort=owner&dir=asc"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    let mut ids: Vec<&str> = listed["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .map(|alert| alert["id"].as_str().expect("an id"))
        .collect();
    ids.sort_unstable();
    let mut expected = [first.to_string(), second.to_string()];
    expected.sort_unstable();
    assert_eq!(ids, expected);

    // take leaves an alert another analyst owns alone
    let (theirs, free) = (new("jane's").await, new("free").await);
    set_owner(stack, theirs, jane).await;
    let left = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [theirs, free], "owner": me})),
            S::OK,
        )
        .await;
    assert_eq!(
        left,
        json!({
            "applied": [free],
            "skipped": {(theirs.to_string()): {"owner": jane, "name": "Jane"}},
            "message": "took ownership of 1 alerts; left 1 alert owned by Jane alone",
        })
    );
    assert_eq!(owner_of(stack, theirs).await, Some(jane));
    assert_eq!(owner_of(stack, free).await, Some(me));

    // a confirmation for another owner changes nothing: it names who had the alert when the caller
    // looked, and someone else has it now
    let stale = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [theirs], "owner": me,
                        "take_owned": {(theirs.to_string()): raj}})),
            S::OK,
        )
        .await;
    assert_eq!(stale["applied"], json!([]));
    assert_eq!(stale["skipped"][theirs.to_string()]["name"], "Jane");
    assert_eq!(owner_of(stack, theirs).await, Some(jane));

    // take a confirmed alert
    let confirmed = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [theirs], "owner": me,
                        "take_owned": {(theirs.to_string()): jane}})),
            S::OK,
        )
        .await;
    assert_eq!(
        confirmed,
        json!({"applied": [theirs], "skipped": {}, "message": null})
    );
    assert_eq!(owner_of(stack, theirs).await, Some(me));

    // assign: the new owner's own alert needs no confirmation, and a third analyst's is left alone
    let (nobodys, already_rajs, janes) = (
        new("nobody's").await,
        new("already raj's").await,
        new("jane's again").await,
    );
    set_owner(stack, already_rajs, raj).await;
    set_owner(stack, janes, jane).await;
    let assigned = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [nobodys, already_rajs, janes], "owner": raj})),
            S::OK,
        )
        .await;
    assert_eq!(
        assigned,
        json!({
            "applied": [nobodys, already_rajs],
            "skipped": {(janes.to_string()): {"owner": jane, "name": "Jane"}},
            "message": "assigned 2 alerts to Raj; left 1 alert owned by Jane alone",
        })
    );
    assert_eq!(owner_of(stack, nobodys).await, Some(raj));
    assert_eq!(owner_of(stack, janes).await, Some(jane));

    // unassign
    let unassigned = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [first, janes], "owner": null})),
            S::OK,
        )
        .await;
    assert_eq!(
        unassigned,
        json!({
            "applied": [first],
            "skipped": {(janes.to_string()): {"owner": jane, "name": "Jane"}},
            "message": "unassigned 1 alerts; left 1 alert owned by Jane alone",
        })
    );
    assert_eq!(owner_of(stack, first).await, None);
    assert_eq!(one_of(client, first, t).await["owned_at"], Value::Null);

    // an incomplete request: no alerts, and no owner, which must not quietly unassign
    let blank = new("blank").await;
    let service_key = key(stack, &["alert:write"]).await;
    let (reader_id, readers) = session_of(stack, "owner-reader", &["alert:read"]).await;
    let rows = audit_count(stack).await;
    for bad in [
        json!({"alerts": [], "owner": null}),
        json!({"alerts": [second]}),
        json!({"alerts": [second], "owner": "me"}),
        json!({"alerts": ["x"], "owner": null}),
        json!({"alerts": [second], "owner": null, "take_owned": {"x": me}}),
        json!({"alerts": [second], "owner": null, "force": true}),
        json!({"owner": null}),
        json!([]),
        // the new owner must be an enabled user
        json!({"alerts": [blank], "owner": Uuid::new_v4()}),
    ] {
        let refused = client
            .json(M::PUT, OWNER, OWNER, t, json(bad.clone()), S::BAD_REQUEST)
            .await;
        assert!(refused["error"].is_string(), "{bad}: {refused}");
    }
    client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            Send::Bytes(b"{".to_vec()),
            S::BAD_REQUEST,
        )
        .await;
    sqlx::query("UPDATE service.users SET enabled = false WHERE id = $1")
        .bind(raj)
        .execute(stack.test_db.db().pool())
        .await
        .expect("disables");
    let disabled = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            t,
            json(json!({"alerts": [blank], "owner": raj})),
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        disabled["error"],
        format!("user {raj} does not exist or is disabled")
    );
    assert_eq!(owner_of(stack, blank).await, None);
    assert_eq!(owner_of(stack, second).await, Some(me));

    // a key that isn't a user can't change owners
    let refused = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            Some(&service_key),
            json(json!({"alerts": [blank], "owner": null})),
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        refused["error"],
        "changing an alert's owner needs a caller that is a user"
    );
    // it needs alert:write
    let refused = client
        .json(
            M::PUT,
            OWNER,
            OWNER,
            Some(&readers),
            json(json!({"alerts": [blank], "owner": reader_id})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:write");
    assert_eq!(owner_of(stack, blank).await, None);
    assert_eq!(audit_count(stack).await, rows, "none of those wrote a row");
    client
        .json(M::PUT, OWNER, OWNER, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;
    // another site's page can't take alerts with the analyst's cookie
    let cross = stack
        .http
        .put(format!("{}{OWNER}", stack.url))
        .header("cookie", format!("ace_rs_session={mine}"))
        .header("origin", "https://evil.example")
        .json(&json!({"alerts": [blank], "owner": me}))
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), 403);
    assert_eq!(owner_of(stack, blank).await, None);

    // a disposition leaves an alert another analyst owns alone, and takes it when confirmed
    let refused = client
        .json(
            M::PUT,
            DISPOSITION,
            &fill(DISPOSITION, janes, 0),
            t,
            json(json!({"disposition": "FALSE_POSITIVE"})),
            S::CONFLICT,
        )
        .await;
    assert_eq!(
        refused["error"],
        format!(
            "alert {janes} is owned by Jane, so it was left alone: confirm taking it from them to \
             change it"
        )
    );
    assert_eq!(one_of(client, janes, t).await["disposition"], Value::Null);
    for stale in [json!(raj), json!(me)] {
        client
            .json(
                M::PUT,
                DISPOSITION,
                &fill(DISPOSITION, janes, 0),
                t,
                json(json!({"disposition": "FALSE_POSITIVE", "take_from": stale})),
                S::CONFLICT,
            )
            .await;
    }
    client
        .json(
            M::PUT,
            DISPOSITION,
            &fill(DISPOSITION, janes, 0),
            t,
            json(json!({"disposition": "FALSE_POSITIVE", "take_from": jane})),
            S::OK,
        )
        .await;
    let taken = one_of(client, janes, t).await;
    assert_eq!(
        (&taken["disposition"], &taken["owner"]),
        (&json!("FALSE_POSITIVE"), &json!(me))
    );
    // and makes the analyst the owner of one nobody owned
    client
        .json(
            M::PUT,
            DISPOSITION,
            &fill(DISPOSITION, blank, 0),
            t,
            json(json!({"disposition": "IGNORE"})),
            S::OK,
        )
        .await;
    assert_eq!(owner_of(stack, blank).await, Some(me));
    client
        .json(
            M::PUT,
            DISPOSITION,
            &fill(DISPOSITION, blank, 0),
            t,
            json(json!({"disposition": "IGNORE", "take_from": "x"})),
            S::BAD_REQUEST,
        )
        .await;
}

/// PLAN.md 7.23: ace3's `test_commonalities.py` through the API: a page's alerts grouped by the values
/// they share, an empty or oversized request refused (ace3's 422 is 400 here), and its 401 and 403 in
/// `refuses_without_a_credential_or_a_permission`.
pub(crate) async fn commonalities(client: &mut Client<'_>, token: &str) {
    use Method as M;
    use StatusCode as S;
    let host = |n| {
        alert(
            client.stack,
            n,
            &[
                (ObservableKind::Hostname, "wks-commonality"),
                (ObservableKind::User, "jdoe-commonality"),
            ],
        )
    };
    let (a, b) = (host("one").await, host("two").await);
    let alone = alert(
        client.stack,
        "alone",
        &[(ObservableKind::User, "nobody-else")],
    )
    .await;
    let found = client
        .json(
            M::POST,
            COMMONALITIES,
            COMMONALITIES,
            Some(token),
            Send::Json(json!({"alerts": [a, alone, b], "ignore": ["user:jdoe-commonality"]})),
            S::OK,
        )
        .await;
    assert_eq!(found["groups"].as_array().map(Vec::len), Some(1), "{found}");
    assert_eq!(found["groups"][0]["alerts"], json!([a, b]));
    assert_eq!(found["groups"][0]["near_identical"], true);
    assert_eq!(
        found["observables"],
        json!([{"type": "hostname", "types": ["hostname"], "value": "wks-commonality",
                "alerts": [a, b], "group": 0, "groups": [0]}])
    );
    assert_eq!(
        found["related"],
        json!({a.to_string(): 1, b.to_string(): 1})
    );
    assert_eq!(found["unrelated"], 1);
    assert_eq!(found["type_ancestors"], json!({"hostname": []}));
    let too_many: Vec<Uuid> = (0..501).map(|_| Uuid::new_v4()).collect();
    for body in [
        json!({"alerts": []}),
        json!({"alerts": too_many}),
        json!({"alerts": [a], "nope": 1}),
    ] {
        client
            .json(
                M::POST,
                COMMONALITIES,
                COMMONALITIES,
                Some(token),
                Send::Json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            COMMONALITIES,
            COMMONALITIES,
            Some(token),
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
}

pub(crate) async fn looks_up(
    client: &mut Client<'_>,
    token: &str,
    file_alert: Uuid,
    file_bytes: &[u8],
) {
    let one = alert(
        client.stack,
        "one",
        &[(ObservableKind::Fqdn, "seen.example")],
    )
    .await;
    let two = alert(
        client.stack,
        "two",
        &[(ObservableKind::Fqdn, "seen.example")],
    )
    .await;
    sqlx::query("UPDATE analysis.roots SET disposition = 'FALSE_POSITIVE', dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}' WHERE id = $1")
        .bind(one).execute(client.stack.test_db.db().pool()).await.expect("dispositions");
    let sha256 = sha256_hex(file_bytes).to_uppercase();
    let found = client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Json(json!({
                "observables": [
                    {"type": "fqdn", "value": "seen.example"},
                    {"type": "no_such_type", "value": "x"},
                    {"type": "fqdn", "value": "never.example"},
                    {"type": "file", "value": sha256},
                ],
                "recent_alerts": 1,
            })),
            StatusCode::OK,
        )
        .await;
    let results = found["results"].as_array().expect("results");
    assert_eq!(results[0]["alerts"], 2);
    assert_eq!(
        results[0]["dispositions"],
        json!({"FALSE_POSITIVE": 1, "OPEN": 1})
    );
    assert_eq!(results[0]["recent"].as_array().map(Vec::len), Some(1));
    assert_eq!(results[0]["recent"][0]["id"], two.to_string(), "the newest");
    assert!(
        results[1]["error"].is_string() && results[1]["value"].is_null(),
        "{}",
        results[1]
    );
    assert_eq!(
        (results[2]["alerts"].as_i64(), results[2]["error"].is_null()),
        (Some(0), true)
    );
    assert_eq!(
        results[3]["value"],
        sha256.to_lowercase(),
        "a file's hash is matched lowercased"
    );
    assert_eq!(results[3]["recent"][0]["id"], file_alert.to_string());
    let left_out = client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Json(json!({
                "observables": [{"type": "fqdn", "value": "seen.example"}],
                "exclude_alerts": [two],
            })),
            StatusCode::OK,
        )
        .await;
    assert_eq!(left_out["results"][0]["alerts"], 1);
    assert_eq!(results[0]["recent"][0]["queue"], "default");

    // only the default queue counts unless the lookup names others, and a faqueue alert never does
    // (ace3 67be6869's `queues`, and its `_alert_predicates`)
    let routed = alert(
        client.stack,
        "routed",
        &[(ObservableKind::Fqdn, "seen.example")],
    )
    .await;
    let fa = alert(
        client.stack,
        "fa",
        &[(ObservableKind::Fqdn, "seen.example")],
    )
    .await;
    let pool = client.stack.test_db.db().pool();
    sqlx::query("UPDATE analysis.roots SET queue = 'svs' WHERE id = ANY ($1)")
        .bind(vec![routed, fa])
        .execute(pool)
        .await
        .expect("routes");
    sqlx::query(
        "UPDATE analysis.roots SET origin = coalesce(origin, '{}') || '{\"alert_type\": \"faqueue\"}' WHERE id = $1",
    )
    .bind(fa)
    .execute(pool)
    .await
    .expect("types");
    let count = |queues: Value| {
        let mut body =
            json!({"observables": [{"type": "fqdn", "value": "seen.example"}], "recent_alerts": 5});
        if !queues.is_null() {
            body["queues"] = queues;
        }
        body
    };
    let default = client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Json(count(Value::Null)),
            StatusCode::OK,
        )
        .await;
    assert_eq!(default["results"][0]["alerts"], 2, "{default}");
    let svs = client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Json(count(json!(["svs"]))),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        svs["results"][0]["alerts"], 1,
        "only the routed alert: {svs}"
    );
    assert_eq!(svs["results"][0]["recent"][0]["id"], routed.to_string());
    assert_eq!(svs["results"][0]["recent"][0]["queue"], "svs");
    let both = client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Json(count(json!(["default", "svs", "nowhere"]))),
            StatusCode::OK,
        )
        .await;
    assert_eq!(both["results"][0]["alerts"], 3, "{both}");
    let queues: Vec<String> = (0..101).map(|i| format!("q{i}")).collect();
    for bad in [
        json!([]),
        json!(queues),
        json!([""]),
        json!(["q".repeat(65)]),
    ] {
        client
            .json(
                Method::POST,
                LOOKUP,
                LOOKUP,
                Some(token),
                Send::Json(count(bad)),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    let many: Vec<Value> = (0..1001)
        .map(|i| json!({"type": "fqdn", "value": format!("{i}.example")}))
        .collect();
    for bad in [
        json!({"observables": []}),
        json!({"observables": many}),
        json!({"observables": [{"type": "fqdn", "value": "a"}], "recent_alerts": 21}),
        json!({"observables": [{"type": "fqdn"}]}),
    ] {
        client
            .json(
                Method::POST,
                LOOKUP,
                LOOKUP,
                Some(token),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    let big = format!(
        "{{\"observables\": [{{\"type\": \"fqdn\", \"value\": \"{}\"}}]}}",
        "a".repeat(MAX_JSON)
    );
    client
        .json(
            Method::POST,
            LOOKUP,
            LOOKUP,
            Some(token),
            Send::Bytes(big.into_bytes()),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
}
