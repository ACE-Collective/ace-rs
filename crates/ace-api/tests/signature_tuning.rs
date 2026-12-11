use crate::common::*;

/// An alert dispositioned FALSE_POSITIVE with a detection of `signature` at `v1`.
async fn tuning_alert(stack: &Stack, signature: &str) -> Uuid {
    let root = alert(stack, &format!("fired {signature}"), &[]).await;
    tuning_disposition(stack, root, "FALSE_POSITIVE").await;
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, description, signature_uuid, signature_version)
         VALUES ($1, 'rule ' || $2, $2, 'v1')",
    )
    .bind(root)
    .bind(signature)
    .execute(stack.test_db.db().pool())
    .await
    .expect("detects");
    root
}

async fn tuning_disposition(stack: &Stack, root: Uuid, disposition: &str) {
    sqlx::query(
        "UPDATE analysis.roots SET disposition = $2, dispositioned_at = now(),
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
         WHERE id = $1",
    )
    .bind(root)
    .bind(disposition)
    .execute(stack.test_db.db().pool())
    .await
    .expect("dispositions it");
}

/// The newest item of `signature`.
async fn tuning_item_of(stack: &Stack, signature: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT id FROM tuning.items WHERE signature_uuid = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(signature)
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("an item")
}

async fn tuning_request_of(stack: &Stack, root: Uuid, signature: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM tuning.requests WHERE root_id = $1 AND signature_uuid = $2")
        .bind(root)
        .bind(signature)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("a request")
}

/// `/api/signature-tuning/v1`, ace3 `6f0db92e`'s `tests/aceapi_v2/signature_tuning/test_router.py` where
/// it's the API's: the wire shapes, the statuses and the permissions. Its filter, paging and
/// `changed_since` cases are `ace-service`'s too (`signature_tuning_tests`), which also has the settle
/// window's, since this stack's is zero. Its node-scope cases have none: ace-rs has no node scope. Its
/// trailing-slash case has none: axum routes the path as written, and no page here asks for `items/`.
pub(crate) async fn signature_tuning(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    const SIG_A: &str = "aaaaaaaa-7777-4777-8777-aaaaaaaaaaaa";
    const SIG_B: &str = "bbbbbbbb-8888-4888-8888-bbbbbbbbbbbb";
    const SIG_C: &str = "cccccccc-9999-4999-8999-cccccccccccc";
    let json = Send::Json;
    let stack = client.stack;
    let analyst = ["signature:read", "alert:read", "alert:write"];
    let (requester_id, requester) = session_of(stack, "tuning-requester", &analyst).await;
    let (other_id, _) = session_of(stack, "tuning-other", &analyst).await;
    let (_, lead) = session_of(
        stack,
        "tuning-lead",
        &[
            "signature:read",
            "signature:tune",
            "alert:read",
            "alert:write",
        ],
    )
    .await;
    let (r, l) = (Some(requester.as_str()), Some(lead.as_str()));
    let signature_reader = key(stack, &["signature:read"]).await;
    let alert_reader = key(stack, &["alert:read"]).await;
    let tuner = key(stack, &["signature:tune"]).await;
    let person = |id: Uuid, name: &str| Actor::User {
        id: ace_service::UserId(id),
        name: name.to_owned(),
    };
    let requester_actor = person(requester_id, "tuning-requester");

    // the queue: SIG_A on two FP alerts, SIG_B on one dispositioned DELIVERY since
    let (first, second) = (
        tuning_alert(stack, SIG_A).await,
        tuning_alert(stack, SIG_A).await,
    );
    let gone = tuning_alert(stack, SIG_B).await;
    stack
        .service
        .request_signature_tuning(
            &requester_actor,
            &[first, second, gone],
            Some("noise"),
            None,
        )
        .await
        .expect("requests");
    tuning_disposition(stack, gone, "DELIVERY").await;
    let (item_a, item_b) = (
        tuning_item_of(stack, SIG_A).await,
        tuning_item_of(stack, SIG_B).await,
    );
    let written = audit_count(stack).await;

    // the default listing is the open items with a live request
    let page = client
        .json(M::GET, TUNING_ITEMS, TUNING_ITEMS, r, Send::Nothing, S::OK)
        .await;
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(
        (
            &items[0]["signature_uuid"],
            &items[0]["state"],
            &items[0]["live_requests"],
            &items[0]["total_requests"],
            &items[0]["versions"],
        ),
        (
            &json!(SIG_A),
            &json!("open"),
            &json!(2),
            &json!(2),
            &json!(["v1"])
        )
    );
    assert_eq!(page["next"], Value::Null);

    // each filter, by its share-link encoding
    let listed = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["signature_uuid"].as_str().expect("a uuid").to_owned())
            .collect()
    };
    let query = |filters: &[&str]| -> String {
        let filters: Vec<String> = filters.iter().map(|f| format!("f={f}")).collect();
        format!("{TUNING_ITEMS}?{}", filters.join("&"))
    };
    for (filters, expected) in [
        (vec!["has_live_requests:false"], vec![SIG_B]),
        (vec!["has_live_requests:true"], vec![SIG_A]),
        (vec!["has_live_requests:true,false"], vec![SIG_A, SIG_B]),
        (vec!["state:open"], vec![SIG_A, SIG_B]),
        (vec![&*format!("signature:{SIG_B}")], vec![SIG_B]),
        (vec![&*format!("!signature:{SIG_B}")], vec![SIG_A]),
        (vec!["last_requested:-1d"], vec![SIG_A, SIG_B]),
        (vec!["closed:-1d"], vec![]),
        // no detection here says its family, and an inverted filter still finds a NULL one
        (vec!["family:yara"], vec![]),
        (vec!["!family:yara"], vec![SIG_A, SIG_B]),
    ] {
        let page = client
            .json(
                M::GET,
                TUNING_ITEMS,
                &query(&filters),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        assert_eq!(listed(&page), expected, "{filters:?}");
    }
    for refused in [
        format!("{TUNING_ITEMS}?f=state:closed"),
        format!("{TUNING_ITEMS}?f=queue:default"),
        format!("{TUNING_ITEMS}?f=signature:has%20space"),
        format!("{TUNING_ITEMS}?limit=0"),
        format!("{TUNING_ITEMS}?cursor=garbage"),
        format!("{TUNING_ITEMS}?changed_since=yesterday"),
    ] {
        client
            .json(
                M::GET,
                TUNING_ITEMS,
                &refused,
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // keyset pages, by id and by (updated_at, id), whose cursors don't cross
    let open = query(&["state:open"]);
    let page = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{open}&limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let next = page["next"].as_str().expect("a next page").to_owned();
    let rest = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{open}&limit=1&cursor={next}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        [listed(&page), listed(&rest)].concat(),
        [SIG_A, SIG_B],
        "{rest}"
    );
    assert_eq!(rest["next"], Value::Null);
    let since = format!("{open}&changed_since=2000-01-01T00:00:00Z");
    let page = client
        .json(M::GET, TUNING_ITEMS, &since, r, Send::Nothing, S::OK)
        .await;
    let mut changed = listed(&page);
    changed.sort();
    assert_eq!(changed, [SIG_A, SIG_B]);
    let page = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{open}&changed_since=2999-01-01T00:00:00Z"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(page["items"], json!([]));
    let page = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{since}&limit=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let since_next = page["next"].as_str().expect("a next page").to_owned();
    client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{open}&cursor={since_next}"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            TUNING_ITEMS,
            &format!("{since}&cursor={next}"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // the exports, in the list's order
    let (status, kind, ndjson) = client
        .text(
            TUNING_NDJSON,
            &format!("{TUNING_NDJSON}?f=state:open"),
            &requester,
        )
        .await;
    assert_eq!((status, kind.as_str()), (S::OK, "application/x-ndjson"));
    let signatures: Vec<String> = ndjson
        .lines()
        .map(|line| {
            let item: Value = serde_json::from_str(line).expect("a line of JSON");
            item["signature_uuid"].as_str().expect("a uuid").to_owned()
        })
        .collect();
    assert_eq!(signatures, [SIG_A, SIG_B]);
    let (status, _, csv) = client
        .text(
            TUNING_CSV,
            &format!("{TUNING_CSV}?f=state:open"),
            &requester,
        )
        .await;
    assert_eq!(status, S::OK);
    let mut lines = csv.lines();
    let header: Vec<&str> = lines.next().expect("a header").split(',').collect();
    let (signature, live) = (
        header
            .iter()
            .position(|h| *h == "signature_uuid")
            .expect("a column"),
        header
            .iter()
            .position(|h| *h == "live_requests")
            .expect("a column"),
    );
    let cells: Vec<(String, String)> = lines
        .map(|line| {
            let cells: Vec<&str> = line.split(',').collect();
            (cells[signature].to_owned(), cells[live].to_owned())
        })
        .collect();
    assert_eq!(
        cells,
        [
            (SIG_A.to_owned(), "2".to_owned()),
            (SIG_B.to_owned(), "0".to_owned())
        ]
    );
    for route in [TUNING_CSV, TUNING_NDJSON] {
        client
            .json(
                M::GET,
                route,
                &format!("{route}?f=state:closed"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // one item
    let one = |id: i64| TUNING_ITEM.replace("{id}", &id.to_string());
    let item = client
        .json(M::GET, TUNING_ITEM, &one(item_b), r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        (&item["live_requests"], &item["total_requests"]),
        (&json!(0), &json!(1))
    );
    client
        .json(
            M::GET,
            TUNING_ITEM,
            &one(987_654),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::GET,
            TUNING_ITEM,
            &TUNING_ITEM.replace("{id}", "x"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    // an item's requests, live or not, and who may withdraw them
    let requests_of = |id: i64| TUNING_REQUESTS.replace("{id}", &id.to_string());
    let page = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &requests_of(item_a),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let rows: Vec<(Value, Value, Value, Value, Value)> = page["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .map(|row| {
            (
                row["alert_uuid"].clone(),
                row["requested_by"].clone(),
                row["comment"].clone(),
                row["live"].clone(),
                row["can_withdraw"].clone(),
            )
        })
        .collect();
    let mine = |alert: Uuid| {
        (
            json!(alert),
            json!("tuning-requester"),
            json!("noise"),
            json!(true),
            json!(true),
        )
    };
    assert_eq!(rows, [mine(first), mine(second)]);
    let dead = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &requests_of(item_b),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &dead["requests"][0]["alert_uuid"],
            &dead["requests"][0]["live"]
        ),
        (&json!(gone), &json!(false))
    );
    let page = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &format!("{}?limit=1", requests_of(item_a)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let next = page["next"].as_str().expect("a next page");
    let rest = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &format!("{}?limit=1&cursor={next}", requests_of(item_a)),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &page["requests"][0]["alert_uuid"],
            &rest["requests"][0]["alert_uuid"],
            &rest["next"]
        ),
        (&json!(first), &json!(second), &Value::Null)
    );
    for refused in [
        format!("{}?cursor=garbage", requests_of(item_a)),
        format!("{}?limit=1001", requests_of(item_a)),
        TUNING_REQUESTS.replace("{id}", "x"),
    ] {
        client
            .json(
                M::GET,
                TUNING_REQUESTS,
                &refused,
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &requests_of(987_654),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // the permissions: signature:read lists and reads, the requests need alert:read too, and
    // alert:read alone reads nothing of the queue
    let sr = Some(signature_reader.as_str());
    client
        .json(M::GET, TUNING_ITEMS, TUNING_ITEMS, sr, Send::Nothing, S::OK)
        .await;
    client
        .json(M::GET, TUNING_ITEM, &one(item_a), sr, Send::Nothing, S::OK)
        .await;
    let refused = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &requests_of(item_a),
            sr,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:read");
    let ar = Some(alert_reader.as_str());
    for (route, path) in [
        (TUNING_ITEMS, TUNING_ITEMS.to_owned()),
        (TUNING_REQUESTS, requests_of(item_a)),
    ] {
        let refused = client
            .json(M::GET, route, &path, ar, Send::Nothing, S::FORBIDDEN)
            .await;
        assert_eq!(refused["error"], "this needs signature:read");
    }

    // a state change: signature:tune alone makes it, signature:read doesn't
    let state = |id: i64| TUNING_STATE.replace("{id}", &id.to_string());
    let refused = client
        .json(
            M::POST,
            TUNING_STATE,
            &state(item_a),
            sr,
            json(json!({"state": "in_progress"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs signature:tune");
    assert_eq!(
        audit_count(stack).await,
        written,
        "reading and refusing write nothing"
    );
    let moved = client
        .json(
            M::POST,
            TUNING_STATE,
            &state(item_a),
            Some(&tuner),
            json(json!({"state": "in_progress"})),
            S::OK,
        )
        .await;
    assert_eq!(moved["state"], "in_progress");
    assert_eq!(audit_count(stack).await, written + 1);
    for body in [
        json(json!({"state": "in_progress", "comment": "starting"})),
        json(json!({"state": "declined", "version": "0123abcd"})),
        json(json!({"state": "unknown"})),
        json(json!({"state": "tuned", "colour": "red"})),
        json(json!({"state": "tuned", "version": "x".repeat(65)})),
        Send::Bytes(b"not json".to_vec()),
    ] {
        client
            .json(
                M::POST,
                TUNING_STATE,
                &state(item_a),
                l,
                body,
                S::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            M::POST,
            TUNING_STATE,
            &state(item_a),
            l,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    client
        .json(
            M::POST,
            TUNING_STATE,
            &state(987_654),
            l,
            json(json!({"state": "tuned"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::POST,
            TUNING_STATE,
            &TUNING_STATE.replace("{id}", "x"),
            l,
            json(json!({"state": "tuned"})),
            S::BAD_REQUEST,
        )
        .await;
    let tuned = client
        .json(
            M::POST,
            TUNING_STATE,
            &state(item_a),
            l,
            json(json!({"state": "tuned", "version": "0123abcd", "comment": "narrowed it"})),
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &tuned["state"],
            &tuned["resolution_version"],
            &tuned["resolution_comment"],
            &tuned["closed_by"],
        ),
        (
            &json!("tuned"),
            &json!("0123abcd"),
            &json!("narrowed it"),
            &json!("tuning-lead")
        )
    );
    assert!(tuned["closed_at"].is_string(), "{tuned}");
    for next in ["open", "in_progress", "tuned", "declined"] {
        client
            .json(
                M::POST,
                TUNING_STATE,
                &state(item_a),
                l,
                json(json!({"state": next})),
                S::CONFLICT,
            )
            .await;
    }
    assert_eq!(audit_count(stack).await, written + 2);
    let page = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &query(&["state:tuned"]),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed(&page), [SIG_A]);
    let page = client
        .json(
            M::GET,
            TUNING_ITEMS,
            &query(&["closed:-1d"]),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(listed(&page), [SIG_A]);

    // withdrawing: the requester their own, a holder of signature:tune anyone's, and alert:write for both
    let withdraw = |id: i64| TUNING_WITHDRAW.replace("{id}", &id.to_string());
    let closed = tuning_request_of(stack, first, SIG_A).await;
    client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(closed),
            r,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;
    let (theirs, ours) = (
        tuning_alert(stack, SIG_C).await,
        tuning_alert(stack, SIG_C).await,
    );
    stack
        .service
        .request_signature_tuning(&person(other_id, "tuning-other"), &[theirs], None, None)
        .await
        .expect("requests");
    stack
        .service
        .request_signature_tuning(&requester_actor, &[ours], None, None)
        .await
        .expect("requests");
    let item_c = tuning_item_of(stack, SIG_C).await;
    let page = client
        .json(
            M::GET,
            TUNING_REQUESTS,
            &requests_of(item_c),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let may: Vec<(Value, Value)> = page["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .map(|row| (row["alert_uuid"].clone(), row["can_withdraw"].clone()))
        .collect();
    assert_eq!(
        may,
        [(json!(theirs), json!(false)), (json!(ours), json!(true))]
    );
    let (theirs, ours) = (
        tuning_request_of(stack, theirs, SIG_C).await,
        tuning_request_of(stack, ours, SIG_C).await,
    );
    let rows = audit_count(stack).await;
    let refused = client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(theirs),
            r,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.ends_with("is another analyst's")),
        "{refused}"
    );
    let refused = client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(ours),
            Some(&tuner),
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs alert:write");
    client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(987_654),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &TUNING_WITHDRAW.replace("{id}", "x"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(audit_count(stack).await, rows, "no refusal has a row");
    let item = client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(ours),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (&item["state"], &item["total_requests"]),
        (&json!("open"), &json!(1))
    );
    let item = client
        .json(
            M::DELETE,
            TUNING_WITHDRAW,
            &withdraw(theirs),
            l,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            &item["state"],
            &item["resolution_comment"],
            &item["closed_by"],
            &item["total_requests"],
        ),
        (
            &json!("declined"),
            &json!("all requests withdrawn"),
            &json!("tuning-lead"),
            &json!(0)
        )
    );
    assert_eq!(audit_count(stack).await, rows + 2);

    // the default saved filters list what they name: SIG_A tuned, SIG_C declined, and SIG_B open with no
    // live request, so the queue holds none of them
    let page = client
        .json(M::GET, TUNING_ITEMS, TUNING_ITEMS, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(page["items"], json!([]));
    let seeded = stack
        .service
        .seed_saved_filters(
            &requester_actor,
            ace_service::filters::FilterScreen::SignatureTuning,
        )
        .await
        .expect("seeds");
    let encode = ENCODE.replace("{screen}", "signature_tuning");
    let mut by_name = Vec::new();
    for saved in seeded {
        let encoded = client
            .json(
                M::POST,
                ENCODE,
                &encode,
                r,
                json(json!({"filters": saved.filters})),
                S::OK,
            )
            .await;
        let filters: Vec<String> = encoded["f"]
            .as_array()
            .expect("f")
            .iter()
            .map(|f| f.as_str().expect("a filter").to_owned())
            .collect();
        let filters: Vec<&str> = filters.iter().map(String::as_str).collect();
        let page = client
            .json(
                M::GET,
                TUNING_ITEMS,
                &query(&filters),
                r,
                Send::Nothing,
                S::OK,
            )
            .await;
        by_name.push((saved.name, listed(&page)));
    }
    assert_eq!(
        by_name,
        [
            (
                "Closed".to_owned(),
                vec![SIG_A.to_owned(), SIG_C.to_owned()]
            ),
            (
                "All".to_owned(),
                vec![SIG_A.to_owned(), SIG_B.to_owned(), SIG_C.to_owned()]
            ),
        ]
    );

    // an export past the stack's two rows
    for route in [TUNING_CSV, TUNING_NDJSON] {
        client
            .json(
                M::GET,
                route,
                &format!("{route}?f=state:open,in_progress,tuned,declined"),
                r,
                Send::Nothing,
                S::PAYLOAD_TOO_LARGE,
            )
            .await;
    }

    // the screen's descriptor is for signature readers
    let screen = SCREEN.replace("{screen}", "signature_tuning");
    let descriptor = client
        .json(M::GET, SCREEN, &screen, sr, Send::Nothing, S::OK)
        .await;
    assert_eq!(descriptor["name"], "signature_tuning");
    let names: Vec<&str> = descriptor["filters"]
        .as_array()
        .expect("filters")
        .iter()
        .map(|filter| filter["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(
        names,
        [
            "Signature",
            "Family",
            "State",
            "Has Live Requests",
            "Last Requested",
            "Closed"
        ]
    );
    client
        .json(M::GET, SCREEN, &screen, ar, Send::Nothing, S::FORBIDDEN)
        .await;
}
