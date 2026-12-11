use crate::common::*;

/// PLAN.md 5.10: the alert list's filters and orders, its exports and the detection points', with CSV's
/// cells guarded against formulas, and the filter screens' descriptor and share-link encoding.
pub(crate) async fn filters_and_exports(client: &mut Client<'_>, token: &str) {
    let stack = client.stack;
    let titles = [
        "=HYPERLINK(\"http://evil\")",
        "+plain, \"quoted\"",
        "@third\nline",
    ];
    let mut made = Vec::new();
    for title in titles {
        made.push(alert(stack, title, &[(ObservableKind::Fqdn, "csv.example")]).await);
    }
    let ids = |page: &Value| -> Vec<String> {
        page["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .map(|a| a["id"].as_str().expect("an id").to_owned())
            .collect()
    };
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=observable:fqdn:csv.example&sort=description&dir=asc&limit=2"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        ids(&page),
        [made[1].to_string(), made[0].to_string()],
        "by the title's bytes"
    );
    assert_eq!(page["total"], 3);
    let next = page["next"].as_str().expect("more").to_owned();
    let rest = client
        .json(
            Method::GET,
            LIST,
            &format!(
                "{LIST}?f=observable:fqdn:csv.example&sort=description&dir=asc&limit=2&after={next}"
            ),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(ids(&rest), [made[2].to_string()]);
    assert_eq!(rest["next"], Value::Null);
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=description:HYPERLINK&tz=America/New_York"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(ids(&page), [made[0].to_string()]);
    // the queue order (PLAN.md 7.13): each alert has its queue, a formula in one is data, and the cursor
    // carries the queue its last alert was read in
    for (alert, queue) in [(made[0], "=cmd|' /C calc'!A0"), (made[1], "night.shift 2")] {
        sqlx::query("UPDATE analysis.roots SET queue = $2 WHERE id = $1")
            .bind(alert)
            .bind(queue)
            .execute(stack.test_db.db().pool())
            .await
            .expect("sets the queue");
    }
    let by_queue = format!("{LIST}?f=observable:fqdn:csv.example&sort=queue&dir=asc&limit=2");
    let page = client
        .json(
            Method::GET,
            LIST,
            &by_queue,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        ids(&page),
        [made[0].to_string(), made[2].to_string()],
        "by the queue's bytes: =cmd…, default, night.shift 2"
    );
    assert_eq!(page["alerts"][0]["queue"], "=cmd|' /C calc'!A0");
    assert_eq!(page["alerts"][1]["queue"], "default");
    let next = page["next"].as_str().expect("more").to_owned();
    assert_eq!(next, format!("queue.asc.{}.default", made[2]));
    let rest = client
        .json(
            Method::GET,
            LIST,
            &format!("{by_queue}&after={next}"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(ids(&rest), [made[1].to_string()]);
    assert_eq!(rest["alerts"][0]["queue"], "night.shift 2");
    let unknown = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?sort=status"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        unknown["error"],
        "sort is alert_date, description, disposition, queue or owner, not \"status\""
    );
    for bad in [
        "?f=nope:x",
        // ace3's Reviewed filter isn't here yet; its Owner filter came with 7.17
        "?f=reviewed:CORRECT",
        "?f=owner:%20",
        "?f=queue:%20",
        "?f=tag:a,,b",
        "?f=",
        "?sort=status",
        "?dir=up",
        "?tz=Mars/Base",
        "?limit=1&limit=2",
        &format!("?sort=description&after={}", made[0]),
    ] {
        client
            .json(
                Method::GET,
                LIST,
                &format!("{LIST}{bad}"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    // the Observable Pattern filter (PLAN.md decision 39): a value with * at its start or its end, in
    // the share link's `f`, as ace3's API takes it
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=observable_pattern:fqdn:csv.%2A&sort=description&dir=asc"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        ids(&page),
        [
            made[1].to_string(),
            made[0].to_string(),
            made[2].to_string()
        ]
    );
    let page = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=!observable_pattern:Any:*v.example&f=observable:fqdn:csv.example"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["total"], 0);
    // a pattern no index serves is refused as the link is read, with ace3's words
    let refused = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=observable_pattern:fqdn:%2Acsv%2A"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        refused["error"],
        "observable pattern \"*csv*\" has a wildcard at both ends; it must start or end with text \
         (e.g. evil.com/* or *.evil.com)"
    );
    // one matching more than 500 observables is refused, never cut short, by the list and its exports
    let many = alert(stack, "many", &[]).await;
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'h' || n || '.past.example' FROM generate_series(1, 501) n",
    )
    .bind(many)
    .execute(stack.test_db.db().pool())
    .await
    .expect("adds them");
    let past = "f=observable_pattern:fqdn:%2A.past.example";
    let refused = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?{past}"),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        refused["error"],
        "observable pattern fqdn:*.past.example matches more than 500 observables; make it more specific"
    );
    let (status, _, body) = client
        .text(ALERT_CSV, &format!("{ALERT_CSV}?{past}"), token)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("matches more than 500 observables"), "{body}");

    // the exports: the list's filters and order, everything to the end, a cell guarded against formulas
    let two = "f=observable:fqdn:csv.example&f=!description:third&sort=description&dir=asc";
    let (status, kind, csv) = client
        .text(ALERT_CSV, &format!("{ALERT_CSV}?{two}"), token)
        .await;
    assert_eq!(status, StatusCode::OK, "{csv}");
    assert_eq!(kind, "text/csv; charset=utf-8");
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(lines.len(), 4, "a header, two rows and the end: {csv:?}");
    assert!(lines[0].starts_with("id,title,analysis_mode,"), "{csv}");
    // the queue, then what SVS and the core say of the alert (PLAN.md 7.10 batch 7b), then who owns it
    // and since when (7.17): nothing, here
    assert!(
        lines[0].ends_with(",analysis,queue,tags,svs_status,svs_runs,owner,owned_at,comments"),
        "{csv}"
    );
    // a queue that starts a formula is guarded as a title is
    assert!(
        lines[2].ends_with(",'=cmd|' /C calc'!A0,,,,,,")
            || lines[2].ends_with(r#","'=cmd|' /C calc'!A0",,,,,,"#),
        "{csv}"
    );
    assert!(lines[1].ends_with(",night.shift 2,,,,,,"), "{csv}");
    assert!(
        lines[1].contains(r#","'+plain, ""quoted""","#)
            || lines[1].contains(r#""'+plain, ""quoted""""#),
        "{csv}"
    );
    assert!(
        lines[2].contains(r#""'=HYPERLINK(""http://evil"")""#),
        "{csv}"
    );
    assert!(
        !csv.contains(",=") && !csv.contains(",+"),
        "no cell starts a formula: {csv}"
    );
    let (status, kind, ndjson) = client
        .text(ALERT_NDJSON, &format!("{ALERT_NDJSON}?{two}"), token)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kind, "application/x-ndjson");
    let rows: Vec<Value> = ndjson
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["title"], titles[0], "NDJSON is the data as it is");
    assert_eq!(rows[1]["queue"], "=cmd|' /C calc'!A0");
    for route in [ALERT_CSV, ALERT_NDJSON] {
        let (status, _, body) = client
            .text(
                route,
                &format!("{route}?f=observable:fqdn:csv.example"),
                token,
            )
            .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        let (status, _, _) = client
            .text(route, &format!("{route}?f=nope:x"), token)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // the detection points' filters and exports
    let target = made[0];
    detection(
        stack,
        target,
        "=cmd|' /C calc'!A0",
        Some(json!({"rule": "-2+3"})),
    )
    .await;
    detection(stack, target, "@SUM(1)", None).await;
    let signature = "b5a1d3f2-0000-4000-8000-000000000001";
    for (query, count) in [
        (format!("alert={target}&f=signature:{signature}:abc123"), 2),
        (format!("alert={target}&f=!signature:{signature}"), 0),
        (format!("alert={target}&f=family:hunt"), 0),
        (
            format!("alert={target}&changed_since=2000-01-01T00:00:00"),
            2,
        ),
        (
            format!("alert={target}&changed_since=2999-01-01T00:00:00Z"),
            0,
        ),
        (format!("alert={target}&f=alert_date:-1d&tz=Asia/Tokyo"), 2),
    ] {
        let page = client
            .json(
                Method::GET,
                DETECTIONS,
                &format!("{DETECTIONS}?{query}"),
                Some(token),
                Send::Nothing,
                StatusCode::OK,
            )
            .await;
        assert_eq!(
            page["detections"].as_array().map(Vec::len),
            Some(count),
            "{query}"
        );
    }
    for bad in [
        "f=tag:x",
        "f=verdict:maybe",
        "f=queue:%20%20",
        "changed_since=yesterday",
        "tz=x",
    ] {
        client
            .json(
                Method::GET,
                DETECTIONS,
                &format!("{DETECTIONS}?{bad}"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    let (status, _, csv) = client
        .text(
            DETECTION_CSV,
            &format!("{DETECTION_CSV}?alert={target}"),
            token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{csv}");
    assert!(csv.starts_with("id,alert,observable_id,"), "{csv}");
    assert!(
        csv.contains(r#""'=cmd|' /C calc'!A0""#) || csv.contains("'=cmd|' /C calc'!A0"),
        "{csv}"
    );
    assert!(csv.contains(",'@SUM(1),"), "{csv}");
    assert!(
        csv.contains(r#""{""rule"":""-2+3""}""#),
        "details are JSON, quoted: {csv}"
    );
    let (status, _, ndjson) = client
        .text(
            DETECTION_NDJSON,
            &format!("{DETECTION_NDJSON}?alert={target}"),
            token,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ndjson.lines().count(), 2);
    detection(stack, target, "a third", None).await;
    for route in [DETECTION_CSV, DETECTION_NDJSON] {
        let (status, _, _) = client
            .text(route, &format!("{route}?alert={target}"), token)
            .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _, _) = client.text(route, &format!("{route}?f=tag:x"), token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = client
            .text(route, &format!("{route}?alert={}", Uuid::nil()), token)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // the screens' descriptors and the share-link encoding
    let screen = client
        .json(
            Method::GET,
            SCREEN,
            "/api/filters/v1/screens/alerts",
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert!(
        screen["filters"]
            .as_array()
            .expect("filters")
            .iter()
            .any(|f| f["slug"] == "alert_date" && f["kind"] == "date_range")
    );
    // the Observable Pattern filter (PLAN.md decision 39) is a pair, as the Observable filter is
    assert!(
        screen["filters"]
            .as_array()
            .expect("filters")
            .iter()
            .any(|f| f["slug"] == "observable_pattern"
                && f["name"] == "Observable Pattern"
                && f["kind"] == "pair")
    );
    // the Disposition filter offers the site's dispositions, in their order, a site's own after ace3's
    let options = screen["filters"]
        .as_array()
        .expect("filters")
        .iter()
        .find(|f| f["slug"] == "disposition")
        .map(|f| f["options"].clone())
        .expect("the disposition filter");
    let options: Vec<&str> = options
        .as_array()
        .expect("options")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(options.first(), Some(&"OPEN"));
    assert_eq!(
        options[options.len() - 3..],
        ["SIMULATED", "SITE_CHECKED", "SITE_SWEEP"]
    );
    // the Queue filter came with alert routing (7.13)
    assert!(
        screen["filters"]
            .as_array()
            .expect("filters")
            .iter()
            .any(|f| f["slug"] == "queue" && f["kind"] == "multi")
    );
    assert!(
        !screen["left_out"]
            .as_array()
            .expect("left out")
            .iter()
            .any(|f| f["slug"] == "queue")
    );
    client
        .json(
            Method::GET,
            SCREEN,
            "/api/filters/v1/screens/no_such_screen",
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    let encoded = client
        .json(
            Method::POST,
            ENCODE,
            "/api/filters/v1/screens/alerts/encode",
            Some(token),
            Send::Json(json!({"filters": [
                {"name": "Observable", "values": [["url", "https://evil.com/a,b"]]},
                {"name": "Tag", "inverted": true, "values": ["whitelisted"]},
            ]})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        encoded["f"],
        json!([
            "observable:url:https%3A%2F%2Fevil.com%2Fa%2Cb",
            "!tag:whitelisted"
        ])
    );
    for (path, body, status) in [
        (
            "/api/filters/v1/screens/alerts/encode",
            Send::Json(json!({"filters": [{"name": "Reviewed", "values": ["x"]}]})),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/filters/v1/screens/alerts/encode",
            Send::Json(json!({"filters": "not a list"})),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/filters/v1/screens/nope/encode",
            Send::Json(json!({"filters": []})),
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/filters/v1/screens/alerts/encode",
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        client
            .json(Method::POST, ENCODE, path, Some(token), body, status)
            .await;
    }
    let decoded = client
        .json(
            Method::GET,
            DECODE,
            "/api/filters/v1/screens/alerts/decode?f=reviewed:CORRECT&f=!tag:x",
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        decoded["filters"],
        json!([{"name": "Tag", "inverted": true, "values": ["x"]}])
    );
    assert_eq!(decoded["warnings"].as_array().map(Vec::len), Some(1));
    for (path, status) in [
        (
            "/api/filters/v1/screens/alerts/decode?f=tag:",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/filters/v1/screens/nope/decode?f=tag:x",
            StatusCode::NOT_FOUND,
        ),
    ] {
        client
            .json(
                Method::GET,
                DECODE,
                path,
                Some(token),
                Send::Nothing,
                status,
            )
            .await;
    }
}

/// ace3's `saved_filters` router: a person's own, under the screen's permission, named once, pinned in
/// order, and changed or deleted only by its owner.
pub(crate) async fn saved_filters(client: &mut Client<'_>) {
    let stack = client.stack;
    let (_, mine) = session_of(stack, "saver", &["alert:read"]).await;
    let (_, theirs) = session_of(stack, "other-saver", &["alert:read"]).await;
    let ownerless = key(stack, &["alert:read"]).await;
    let open = json!([{"name": "Disposition", "values": ["OPEN"]}]);
    let listed = client
        .json(
            Method::GET,
            SAVED,
            SAVED,
            Some(&mine),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(listed["saved_filters"], json!([]));
    client
        .json(
            Method::GET,
            SAVED,
            &format!("{SAVED}?screen=nope"),
            Some(&mine),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    // a key with no owner has no saved filters
    client
        .json(
            Method::GET,
            SAVED,
            SAVED,
            Some(&ownerless),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;
    let first = client
        .json(
            Method::POST,
            SAVED,
            SAVED,
            Some(&mine),
            Send::Json(json!({"name": "Open <b>ones</b>", "filters": open, "quick_filter": true})),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(first["name"], "Open <b>ones</b>");
    assert_eq!(first["screen"], "alerts");
    assert_eq!(first["quick_filter_order"], 0);
    assert_eq!(
        first["filters"],
        json!([{"name": "Disposition", "inverted": false, "values": ["OPEN"]}])
    );
    let first_id = first["id"].as_str().expect("an id").to_owned();
    let second = client
        .json(
            Method::POST,
            SAVED,
            &format!("{SAVED}?screen=detection_points"),
            Some(&mine),
            Send::Json(
                json!({"name": "Yara", "filters": [{"name": "Family", "values": ["yara"]}]}),
            ),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(second["screen"], "detection_points");
    let other = client
        .json(
            Method::POST,
            SAVED,
            SAVED,
            Some(&mine),
            Send::Json(json!({"name": "Other", "filters": open})),
            StatusCode::CREATED,
        )
        .await;
    let other_id = other["id"].as_str().expect("an id").to_owned();
    for (path, body, status) in [
        (
            SAVED.to_owned(),
            json!({"name": "Other", "filters": open}),
            StatusCode::CONFLICT,
        ),
        (
            SAVED.to_owned(),
            json!({"name": "Empty", "filters": []}),
            StatusCode::BAD_REQUEST,
        ),
        (
            SAVED.to_owned(),
            json!({"name": "Wrong", "filters": [{"name": "Family", "values": ["yara"]}]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            SAVED.to_owned(),
            json!({"name": "Extra", "filters": open, "owner": "x"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{SAVED}?screen=nope"),
            json!({"name": "x", "filters": open}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        client
            .json(
                Method::POST,
                SAVED,
                &path,
                Some(&mine),
                Send::Json(body),
                status,
            )
            .await;
    }
    client
        .json(
            Method::POST,
            SAVED,
            SAVED,
            Some(&mine),
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;

    let one = |id: &str| format!("{SAVED}/{id}");
    let read = client
        .json(
            Method::GET,
            SAVED_ONE,
            &one(&first_id),
            Some(&mine),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(read["id"], first_id);
    for (path, status) in [
        (one("not-a-uuid"), StatusCode::BAD_REQUEST),
        (one(&Uuid::nil().to_string()), StatusCode::NOT_FOUND),
    ] {
        client
            .json(
                Method::GET,
                SAVED_ONE,
                &path,
                Some(&mine),
                Send::Nothing,
                status,
            )
            .await;
    }
    // someone else's isn't found, and isn't theirs to change
    client
        .json(
            Method::GET,
            SAVED_ONE,
            &one(&first_id),
            Some(&theirs),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    client
        .json(
            Method::PATCH,
            SAVED_ONE,
            &one(&first_id),
            Some(&theirs),
            Send::Json(json!({"name": "x"})),
            StatusCode::FORBIDDEN,
        )
        .await;
    client
        .json(
            Method::DELETE,
            SAVED_ONE,
            &one(&first_id),
            Some(&theirs),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;

    let renamed = client
        .json(
            Method::PATCH,
            SAVED_ONE,
            &one(&first_id),
            Some(&mine),
            Send::Json(json!({"name": "Renamed", "quick_filter_indicator": true})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(
        (
            renamed["name"].clone(),
            renamed["quick_filter_indicator"].clone()
        ),
        (json!("Renamed"), json!(true))
    );
    for (path, body, status) in [
        (
            one(&first_id),
            Send::Json(json!({"name": "Other"})),
            StatusCode::CONFLICT,
        ),
        (
            one(&first_id),
            Send::Json(json!({"filters": [{"name": "Nope", "values": ["x"]}]})),
            StatusCode::BAD_REQUEST,
        ),
        (
            one("not-a-uuid"),
            Send::Json(json!({"name": "x"})),
            StatusCode::BAD_REQUEST,
        ),
        (
            one(&Uuid::nil().to_string()),
            Send::Json(json!({"name": "x"})),
            StatusCode::NOT_FOUND,
        ),
        (one(&first_id), too_large(), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(Method::PATCH, SAVED_ONE, &path, Some(&mine), body, status)
            .await;
    }

    let pinned = client
        .json(
            Method::PUT,
            QUICK,
            QUICK,
            Some(&mine),
            Send::Json(json!({"ids": [other_id, first_id]})),
            StatusCode::OK,
        )
        .await;
    let names: Vec<&str> = pinned["saved_filters"]
        .as_array()
        .expect("saved filters")
        .iter()
        .map(|f| f["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(names, ["Other", "Renamed"]);
    for (path, body, status) in [
        (
            QUICK.to_owned(),
            Send::Json(json!({"ids": [Uuid::nil()]})),
            StatusCode::BAD_REQUEST,
        ),
        (
            QUICK.to_owned(),
            Send::Json(json!({"ids": "x"})),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{QUICK}?screen=nope"),
            Send::Json(json!({"ids": []})),
            StatusCode::NOT_FOUND,
        ),
        (QUICK.to_owned(), too_large(), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(Method::PUT, QUICK, &path, Some(&mine), body, status)
            .await;
    }

    let gone = client
        .call(
            Method::DELETE,
            SAVED_ONE,
            &one(&first_id),
            Some(&mine),
            Send::Nothing,
        )
        .await;
    assert_eq!(gone.status(), StatusCode::NO_CONTENT);
    for (path, status) in [
        (one(&first_id), StatusCode::NOT_FOUND),
        (one("not-a-uuid"), StatusCode::BAD_REQUEST),
    ] {
        client
            .json(
                Method::DELETE,
                SAVED_ONE,
                &path,
                Some(&mine),
                Send::Nothing,
                status,
            )
            .await;
    }
}

/// PLAN.md 5.11's events (6a): ace3's events, threat_types and threats routers, every status each
/// documents, each write audited.
pub(crate) async fn events(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let reader = key(stack, &["event:read"]).await;
    let writer = key(stack, &["event:read", "event:write"]).await;
    let (r, w) = (Some(reader.as_str()), Some(writer.as_str()));
    let pool = stack.test_db.db().pool();

    let hostile = "=HYPERLINK(\"http://evil\") <script>";
    let alerted = alert(
        stack,
        "in an event",
        &[(ObservableKind::Fqdn, "event.example")],
    )
    .await;
    let (id, uuid) = event_of(stack, hostile, &[alerted]).await;
    let malware: i32 =
        sqlx::query_scalar("INSERT INTO events.malware (name) VALUES ('Emotet') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("malware");
    sqlx::query("INSERT INTO events.event_malware VALUES ($1, $2)")
        .bind(id)
        .bind(malware)
        .execute(pool)
        .await
        .expect("records malware");

    // one event, by id or uuid
    let one = client
        .json(M::GET, EVENT, &on_event(EVENT, id), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(one["uuid"], json!(uuid));
    assert_eq!(one["name"], hostile, "as it was written");
    assert_eq!(one["type"], "phish");
    assert_eq!(one["status"], "OPEN");
    assert_eq!(one["disposition"], "OPEN", "its one alert is open");
    assert_eq!(one["alerts"][0]["id"], json!(alerted));
    assert_eq!(one["alerts"][0]["title"], "in an event");
    assert_eq!(
        one["malware"],
        json!([{"id": malware, "name": "Emotet", "threat_types": []}])
    );
    let by_uuid = client
        .json(
            M::GET,
            EVENT,
            &on_event(EVENT, uuid),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(by_uuid, one);
    client
        .json(
            M::GET,
            EVENT,
            &on_event(EVENT, "443c-x"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            EVENT,
            &on_event(EVENT, Uuid::nil()),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // the open ones, a page at a time
    let (second, _) = event_of(stack, "second", &[]).await;
    let page = client
        .json(
            M::GET,
            OPEN_EVENTS,
            &format!("{OPEN_EVENTS}?limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["events"][0], one);
    assert_eq!(page["next"], id);
    let page = client
        .json(
            M::GET,
            OPEN_EVENTS,
            &format!("{OPEN_EVENTS}?limit=1&after={id}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["events"][0]["id"], second);
    assert_eq!(page["events"][0]["disposition"], "DELIVERY", "no alerts");
    assert_eq!(page["next"], Value::Null);
    client
        .json(
            M::GET,
            OPEN_EVENTS,
            &format!("{OPEN_EVENTS}?limit=0"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // a status: a reader can't, a status that isn't one, no such event, the one it has changes nothing
    let status = on_event(EVENT_STATUS, id);
    let rows = audit_count(stack).await;
    client
        .json(
            M::PUT,
            EVENT_STATUS,
            &status,
            r,
            json(json!({"status": "CLOSED"})),
            S::FORBIDDEN,
        )
        .await;
    let closed = client
        .json(
            M::PUT,
            EVENT_STATUS,
            &status,
            w,
            json(json!({"status": "CLOSED"})),
            S::OK,
        )
        .await;
    assert_eq!(closed["status"], "CLOSED");
    assert_eq!(audit_count(stack).await, rows + 1);
    client
        .json(
            M::PUT,
            EVENT_STATUS,
            &status,
            w,
            json(json!({"status": "CLOSED"})),
            S::OK,
        )
        .await;
    assert_eq!(audit_count(stack).await, rows + 1, "no change, no row");
    for bad in [
        json(json!({"status": "NOPE"})),
        json(json!({"state": "OPEN"})),
    ] {
        client
            .json(M::PUT, EVENT_STATUS, &status, w, bad, S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::PUT,
            EVENT_STATUS,
            &on_event(EVENT_STATUS, i64::MAX),
            w,
            json(json!({"status": "OPEN"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::PUT,
            EVENT_STATUS,
            &status,
            w,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let page = client
        .json(M::GET, OPEN_EVENTS, OPEN_EVENTS, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        page["events"].as_array().map(Vec::len),
        Some(1),
        "closed isn't open"
    );

    // the export, with ace3's columns and a formula guarded
    let (got, kind, csv) = client
        .text(
            EVENT_CSV,
            &format!("{EVENT_CSV}?ids={second},{id},999999"),
            &reader,
        )
        .await;
    assert_eq!(got, S::OK, "{csv}");
    assert_eq!(kind, "text/csv; charset=utf-8");
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(lines.len(), 4, "a header, two rows and the end: {csv:?}");
    assert!(
        lines[0].starts_with("id,uuid,creation_date,name,type,vector,threat_type,threat_name,"),
        "{csv}"
    );
    assert!(
        lines[0].ends_with("MAX(disposition),tags,alert_tags"),
        "{csv}"
    );
    assert!(
        lines[1].starts_with(&format!("{id},{uuid},")),
        "in id order: {csv}"
    );
    assert!(
        lines[1].contains(r#""'=HYPERLINK(""http://evil"") <script>""#),
        "{csv}"
    );
    assert!(lines[1].contains(",Emotet,"), "{csv}");
    assert!(lines[1].contains(",2026,Mar,OPEN,"), "{csv}");
    assert!(!csv.contains(",="), "no cell starts a formula: {csv}");
    let (got, _, _) = client
        .text(EVENT_CSV, &format!("{EVENT_CSV}?ids=1,x"), &reader)
        .await;
    assert_eq!(got, S::BAD_REQUEST);
    let many: Vec<String> = (0..=1000).map(|n| n.to_string()).collect();
    let (got, _, _) = client
        .text(
            EVENT_CSV,
            &format!("{EVENT_CSV}?ids={}", many.join(",")),
            &reader,
        )
        .await;
    assert_eq!(got, S::PAYLOAD_TOO_LARGE);

    // threat types
    let listed = client
        .json(M::GET, THREAT_TYPES, THREAT_TYPES, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed["threat_types"].as_array().map(Vec::len), Some(13));
    let made = client
        .json(
            M::POST,
            THREAT_TYPES,
            THREAT_TYPES,
            w,
            json(json!({"name": hostile})),
            S::CREATED,
        )
        .await;
    assert_eq!(made["name"], hostile);
    let made_id = made["id"].as_i64().expect("an id");
    for (body, status) in [
        (json(json!({"name": "ransomware"})), S::CONFLICT),
        (json(json!({"name": " "})), S::BAD_REQUEST),
        (too_large(), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::POST, THREAT_TYPES, THREAT_TYPES, w, body, status)
            .await;
    }
    let one_type = at(THREAT_TYPE, made_id, "");
    let read = client
        .json(M::GET, THREAT_TYPE, &one_type, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, made);
    client
        .json(
            M::GET,
            THREAT_TYPE,
            &at(THREAT_TYPE, "x", ""),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            THREAT_TYPE,
            &at(THREAT_TYPE, i32::MAX, ""),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    let renamed = client
        .json(
            M::PATCH,
            THREAT_TYPE,
            &one_type,
            w,
            json(json!({"name": "dropper"})),
            S::OK,
        )
        .await;
    assert_eq!(renamed["name"], "dropper");
    for (path, body, status) in [
        (one_type.clone(), json(json!({"name": "rat"})), S::CONFLICT),
        (one_type.clone(), json(json!({})), S::BAD_REQUEST),
        (
            at(THREAT_TYPE, i32::MAX, ""),
            json(json!({"name": "y"})),
            S::NOT_FOUND,
        ),
        (one_type.clone(), too_large(), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::PATCH, THREAT_TYPE, &path, w, body, status)
            .await;
    }

    // threats: malware's threat types
    let threat = client
        .json(
            M::POST,
            THREATS,
            THREATS,
            w,
            json(json!({"malware_id": malware, "threat_type_id": made_id})),
            S::CREATED,
        )
        .await;
    assert_eq!(
        threat,
        json!({
            "malware_id": malware,
            "malware_name": "Emotet",
            "threat_type_id": made_id,
            "threat_type_name": "dropper",
        })
    );
    for (body, status) in [
        (
            json(json!({"malware_id": malware, "threat_type_id": made_id})),
            S::CONFLICT,
        ),
        (
            json(json!({"malware_id": i32::MAX, "threat_type_id": made_id})),
            S::NOT_FOUND,
        ),
        (json(json!({"malware_id": "x"})), S::BAD_REQUEST),
        (too_large(), S::PAYLOAD_TOO_LARGE),
    ] {
        client
            .json(M::POST, THREATS, THREATS, w, body, status)
            .await;
    }
    let listed = client
        .json(
            M::GET,
            THREATS,
            &format!("{THREATS}?malware={malware}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed, json!({"threats": [threat]}));
    client
        .json(
            M::GET,
            THREATS,
            &format!("{THREATS}?malware=x"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let event = client
        .json(M::GET, EVENT, &on_event(EVENT, id), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(event["malware"][0]["threat_types"], json!(["dropper"]));

    // a type in use can't be deleted; once its threat is gone it can
    client
        .json(
            M::DELETE,
            THREAT_TYPE,
            &one_type,
            w,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    let threat_path = THREAT
        .replace("{malware}", &malware.to_string())
        .replace("{threat_type}", &made_id.to_string());
    client
        .json(
            M::DELETE,
            THREAT,
            &threat_path,
            r,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    let gone = client
        .call(M::DELETE, THREAT, &threat_path, w, Send::Nothing)
        .await;
    assert_eq!(gone.status(), S::NO_CONTENT);
    client
        .json(
            M::DELETE,
            THREAT,
            &threat_path,
            w,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            THREAT,
            &THREAT
                .replace("{malware}", "x")
                .replace("{threat_type}", "1"),
            w,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let gone = client
        .call(M::DELETE, THREAT_TYPE, &one_type, w, Send::Nothing)
        .await;
    assert_eq!(gone.status(), S::NO_CONTENT);
    client
        .json(
            M::DELETE,
            THREAT_TYPE,
            &one_type,
            w,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            THREAT_TYPE,
            &at(THREAT_TYPE, "x", ""),
            w,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PATCH,
            THREAT_TYPE,
            &at(THREAT_TYPE, "x", ""),
            w,
            json(json!({"name": "z"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            EVENT_STATUS,
            &on_event(EVENT_STATUS, "x-y"),
            w,
            json(json!({"status": "OPEN"})),
            S::BAD_REQUEST,
        )
        .await;
    // status, create, rename, add, remove and delete: one row each
    assert_eq!(audit_count(stack).await, rows + 6);
}

/// PLAN.md 5.12: ace3's `cli` router, a command queued for a pool and read back, and its cancel.
pub(crate) async fn commands(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let (alice, alices) = session_of(stack, "operator", &["cli:execute"]).await;
    let a = Some(alices.as_str());
    let ownerless = key(stack, &["cli:execute"]).await;
    let rows = audit_count(stack).await;

    let started = client
        .json(
            M::POST,
            COMMANDS,
            COMMANDS,
            a,
            json(json!({"command": "ace yara scan '<script>alert(1)</script>'", "timeout_seconds": 30})),
            S::ACCEPTED,
        )
        .await;
    let id = started["id"].as_i64().expect("an id");
    assert_eq!(started["command"], "yara scan '<script>alert(1)</script>'");
    assert_eq!(started["state"], "queued");
    assert_eq!(started["user_id"], json!(alice));
    assert_eq!(started["username"], "operator");
    assert_eq!(started["started_by"]["kind"], "user");
    assert_eq!(started["timeout_seconds"], 30);
    assert_eq!(started["output"], "");
    assert_eq!(started["deadline_at"], Value::Null);
    assert_eq!(audit_count(stack).await, rows + 1);
    let second = client
        .json(
            M::POST,
            COMMANDS,
            COMMANDS,
            a,
            json(json!({"command": "--help"})),
            S::ACCEPTED,
        )
        .await;
    assert_eq!(second["timeout_seconds"], 300, "ace3's default");
    let second = second["id"].as_i64().expect("an id");

    // a line that isn't one, a timeout out of range or a body that isn't one is 400, too much is 413
    for body in [
        json!({"command": ""}),
        json!({"command": "-c x node list"}),
        json!({"command": "'open"}),
        json!({"command": "--help", "timeout_seconds": 0}),
        json!({"command": "--help", "timeout_seconds": 3601}),
        json!({"command": "--help", "node_ids": [1]}),
        json!({}),
    ] {
        client
            .json(M::POST, COMMANDS, COMMANDS, a, json(body), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::POST,
            COMMANDS,
            COMMANDS,
            a,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    // a key with no owner runs nothing: a run names its person
    client
        .json(
            M::POST,
            COMMANDS,
            COMMANDS,
            Some(&ownerless),
            json(json!({"command": "--help"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(audit_count(stack).await, rows + 2, "no refusal has a row");

    let page = client
        .json(
            M::GET,
            COMMANDS,
            &format!("{COMMANDS}?limit=1"),
            Some(&ownerless),
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["commands"][0]["id"], second);
    assert_eq!(page["next"], second);
    assert!(
        page["commands"][0].get("output").is_none(),
        "a list has no output"
    );
    let page = client
        .json(
            M::GET,
            COMMANDS,
            &format!("{COMMANDS}?after={second}"),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["commands"][0]["id"], id);
    assert_eq!(page["next"], Value::Null);
    for query in ["?limit=0", "?limit=201", "?after=x"] {
        client
            .json(
                M::GET,
                COMMANDS,
                &format!("{COMMANDS}{query}"),
                a,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // its output so far is text, as the pool reported it
    let worker = ace_core::commands::CommandWorker::new(
        stack.test_db.db().clone(),
        "test/api",
        std::time::Duration::from_secs(30),
    );
    let claimed = worker.claim().await.expect("claims").expect("a command");
    assert_eq!(claimed.id, id);
    let hostile = "<script>alert(1)</script>\0\u{1b}[31m";
    worker.report(id, hostile, true).await.expect("reports");
    let one = at(COMMAND, id, "");
    let read = client
        .json(M::GET, COMMAND, &one, a, Send::Nothing, S::OK)
        .await;
    assert_eq!(read["state"], "running");
    assert_eq!(
        read["output"],
        "<script>alert(1)</script>\u{fffd}\u{1b}[31m"
    );
    assert_eq!(read["output_truncated"], true);
    assert!(read["deadline_at"].is_string());
    client
        .json(
            M::GET,
            COMMAND,
            &at(COMMAND, "x", ""),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            COMMAND,
            &at(COMMAND, i64::MAX, ""),
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // a cancel asks the running one to stop, and ends the queued one; an ended one is 409
    let cancel = at(CANCEL_COMMAND, id, "");
    let asked = client
        .json(M::POST, CANCEL_COMMAND, &cancel, a, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (asked["state"].clone(), asked["cancel_requested"].clone()),
        (json!("running"), json!(true))
    );
    assert_eq!(asked["cancelled_by"]["id"], json!(alice));
    let ended = client
        .json(
            M::POST,
            CANCEL_COMMAND,
            &at(CANCEL_COMMAND, second, ""),
            a,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(ended["state"], "cancelled");
    client
        .json(
            M::POST,
            CANCEL_COMMAND,
            &at(CANCEL_COMMAND, second, ""),
            a,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    client
        .json(
            M::POST,
            CANCEL_COMMAND,
            &at(CANCEL_COMMAND, "x", ""),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::POST,
            CANCEL_COMMAND,
            &at(CANCEL_COMMAND, i64::MAX, ""),
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    assert_eq!(
        audit_count(stack).await,
        rows + 4,
        "two cancels, each with its row"
    );
}
