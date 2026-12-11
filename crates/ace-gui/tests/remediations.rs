use crate::common::*;

fn remediation_fixture(
    id: i64,
    value: &str,
    status: &str,
    result: Option<&str>,
) -> ace_service::Remediation {
    ace_service::Remediation {
        id,
        remediator: "test".to_owned(),
        display_name: Some("Test Remediator".to_owned()),
        observable_type: "test".to_owned(),
        observable_value: value.to_owned(),
        action: "remove".to_owned(),
        status: status.to_owned(),
        result: result.map(str::to_owned),
        result_message: Some(HOSTILE.to_owned()),
        analyst: Some(HOSTILE.to_owned()),
        attempts: 1,
        created_at: "2026-11-01T10:00:00Z".parse().expect("a time"),
        updated_at: None,
    }
}

/// The areas' pages, drawn directly: a value, a message and an analyst are text; a writer gets each row's
/// forms and a reader none; the filters come back as the form's fields and as the pager's share links.
#[test]
fn the_remediation_areas_draw_hostile_values_as_text() {
    use ace_gui::remediation::{
        CollectionPage, CollectionsPage, CollectorChoice, RemediationPage, RemediationsPage,
        RequestPage, TargetsPage, TargetsView, collection_view, collections_view, list_request,
        remediation_view, remediations_view, request_view, target_key, target_row,
    };
    use ace_service::filters::FilterScreen;
    let layout = |path: &str| Layout::new("n0nce", Theme::Dark, Some("alice".to_owned()), path);
    let request = list_request(
        FilterScreen::Remediations,
        Some("f=value:a%2Cb&f=!result:FAILED&after=9"),
    )
    .expect("reads");
    assert!(!request.folded);
    let page = || ace_service::RemediationPage {
        remediations: vec![
            remediation_fixture(8, HOSTILE, "COMPLETED", Some("SUCCESS")),
            remediation_fixture(7, "DELAYED", "IN_PROGRESS", Some("DELAYED")),
        ],
        total: 12,
        next: Some(7),
    };
    let html = drawn_safely(&RemediationsPage {
        quick: Default::default(),
        layout: layout("/remediations"),
        view: remediations_view(&request, page(), true),
    });
    for part in [
        &format!("<code>{HOSTILE_ESCAPED}</code>") as &str,
        r#"action="/remediations/8/restore""#,
        r#"action="/remediations/8/retry""#,
        r#"action="/remediations/7/cancel""#,
        r#"action="/remediations/7/delete""#,
        r#"<a href="/remediations/targets">Add Remediation</a>"#,
        r#"name="value" value="a,b""#,
        "12 matching",
        r#"href="/remediations?f=value%3Aa%2Cb&#38;f=%21result%3AFAILED">First</a>"#,
        r#"href="/remediations?f=value%3Aa%2Cb&#38;f=%21result%3AFAILED&#38;after=7">Next</a>"#,
        r#"href="/api/remediation/v1/remediations/export/csv?f=value%3Aa%2Cb&#38;f=%21result%3AFAILED""#,
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    let read = drawn_safely(&RemediationsPage {
        quick: Default::default(),
        layout: layout("/remediations"),
        view: remediations_view(&request, page(), false),
    });
    assert!(
        !read.contains(r#"method="post""#.trim_end_matches('"'))
            || !read.contains("/remediations/8/retry"),
        "{read}"
    );
    assert!(!read.contains("Add Remediation"));

    // a remediation's page with its tries
    let attempt = ace_service::ActionAttempt {
        status: "COMPLETED".to_owned(),
        result: "SUCCESS".to_owned(),
        message: HOSTILE.to_owned(),
        // the mailbox an alias resolved to, which the history names (ace3's resolved_target)
        resolved_target: Some(format!("owner{HOSTILE}@example.com")),
        created_at: "2026-11-01T10:01:00Z".parse().expect("a time"),
    };
    let html = drawn_safely(&RemediationPage {
        layout: layout("/remediations/8"),
        view: remediation_view(
            remediation_fixture(8, HOSTILE, "COMPLETED", Some("SUCCESS")),
            vec![attempt.clone()],
            true,
        ),
    });
    assert!(html.contains("2026-11-01 10:01:00"), "{html}");
    assert!(html.contains("<th>Acted on</th>"), "{html}");
    assert!(
        html.contains(r#"name="back" value="/remediations""#),
        "{html}"
    );

    // the add form's targets, whose checkbox carries the target
    let target = ace_service::RemediationTarget {
        key: ace_service::TargetKey {
            remediator: "test".to_owned(),
            observable_type: "test".to_owned(),
            observable_value: format!("a:b{HOSTILE}"),
        },
        display_name: Some("Test Remediator".to_owned()),
        current: None,
    };
    let row = target_row(target.clone());
    assert_eq!(
        target_key(&row.key),
        Some(target.key.clone()),
        "a value's colons stay"
    );
    let html = drawn_safely(&TargetsPage {
        layout: layout("/remediations/targets"),
        view: TargetsView {
            types: vec!["test"],
            selected_type: "test".to_owned(),
            values: HOSTILE.to_owned(),
            alerts: Vec::new(),
            targets: Some(vec![row]),
            can_write: true,
            problem: Some(HOSTILE.to_owned()),
        },
    });
    assert!(
        html.contains(r#"<button type="submit" name="action" value="restore">Restore</button>"#)
    );
    assert!(
        html.contains(&format!("{HOSTILE_ESCAPED}</textarea>")),
        "{html}"
    );

    // the file collections, each with its alerts and file
    let collection = || ace_service::FileCollection {
        id: 3,
        collector: "edr".to_owned(),
        display_name: Some("Test EDR".to_owned()),
        observable_type: "file_location".to_owned(),
        observable_value: HOSTILE.to_owned(),
        status: "COMPLETED".to_owned(),
        result: Some("SUCCESS".to_owned()),
        result_message: None,
        attempts: 2,
        max_attempts: Some(10),
        alerts: vec![uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)],
        requested_by: None,
        file: Some(("a".repeat(64), 5, HOSTILE.to_owned())),
        created_at: "2026-11-01T10:00:00Z".parse().expect("a time"),
        updated_at: None,
    };
    let crequest = list_request(FilterScreen::FileCollections, None).expect("reads");
    let html = drawn_safely(&CollectionsPage {
        quick: Default::default(),
        layout: layout("/file-collections"),
        view: collections_view(
            &crequest,
            ace_service::FileCollectionPage {
                collections: vec![collection()],
                total: 1,
                next: None,
            },
            true,
        ),
        can_create: true,
    });
    for part in [
        r#"<a href="/file-collections/new">Request File Collection</a>"#,
        r#"<a href="/alerts/00000000-0000-0000-0000-000000000001">"#,
        r#"<a href="/alerts/00000000-0000-0000-0000-000000000002">"#,
        "2/10",
        r#"action="/file-collections/3/retry""#,
        r#"action="/file-collections/3/delete""#,
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    assert!(
        !html.contains("/file-collections/3/cancel"),
        "a completed one isn't cancelled"
    );
    let cannot = drawn_safely(&CollectionsPage {
        quick: Default::default(),
        layout: layout("/file-collections"),
        view: collections_view(
            &crequest,
            ace_service::FileCollectionPage {
                collections: vec![],
                total: 0,
                next: None,
            },
            false,
        ),
        can_create: false,
    });
    assert!(!cannot.contains("/file-collections/new"), "{cannot}");
    drawn_safely(&CollectionPage {
        layout: layout("/file-collections/3"),
        view: collection_view(collection(), vec![attempt], false),
    });

    // the request form: the collectors, and the alerts it was given, as text
    let html = drawn_safely(&RequestPage {
        layout: layout("/file-collections/new"),
        view: request_view(
            vec![CollectorChoice {
                name: "edr",
                display_name: "Test EDR",
                observable_type: "file_location",
            }],
            &[
                HOSTILE.to_owned(),
                "00000000-0000-0000-0000-000000000001".to_owned(),
            ],
        ),
    });
    for part in [
        r#"<form method="post" action="/file-collections" class="detection-add">"#,
        r#"<option value="edr">Test EDR (file_location)</option>"#,
        &format!("{HOSTILE_ESCAPED}\n00000000-0000-0000-0000-000000000001</textarea>") as &str,
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    let none = drawn_safely(&RequestPage {
        layout: layout("/file-collections/new"),
        view: request_view(vec![], &[]),
    });
    assert!(
        none.contains("This server runs no file collector."),
        "{none}"
    );
    assert!(!none.contains(r#"action="/file-collections""#), "{none}");

    // a filter the screen hasn't, or a value of the wrong shape, isn't a list
    for bad in ["f=nope:x", "f=id:x", "after=x", "status=WHENEVER"] {
        assert!(
            list_request(FilterScreen::Remediations, Some(bad)).is_err(),
            "{bad}"
        );
    }
    let folded = list_request(
        FilterScreen::FileCollections,
        Some("collector=edr&alert=&status=new"),
    )
    .expect("reads");
    assert!(folded.folded);
    assert_eq!(folded.filters.len(), 2, "{folded:?}");
}

/// The areas through the server: signed out goes to the login; reading needs each area's `:read` and
/// each form its `:write`; Add Remediation queues the ticked targets as one audited write; a row's form
/// cancels, retries, restores and deletes, each audited, and comes back to the list it was on; the
/// filter form folds into a share link; a cross-site post writes nothing; and an event's page shows its
/// alerts' coverage badges to whoever holds `remediation:read`.
#[tokio::test]
async fn remediations_and_collections_are_worked_through_the_gui() {
    let stack = stack().await;
    let page = stack.get("/remediations").send().await.expect("answered");
    assert_eq!(page.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&page), "/login?next=%2Fremediations");
    let editor = user(&stack, "editor").await;
    for (major, minor) in [
        ("remediation", "read"),
        ("remediation", "write"),
        ("file_collection", "read"),
        ("file_collection", "write"),
        ("file_collection", "create"),
        ("event", "read"),
        ("alert", "read"),
    ] {
        grant_to(&stack, &editor, major, minor).await;
    }
    let reader = user(&stack, "reader").await;
    grant_to(&stack, &reader, "remediation", "read").await;
    grant_to(&stack, &reader, "event", "read").await;
    user(&stack, "nobody").await;
    let (ed, rd, none) = (
        session_of(&stack, "editor").await,
        session_of(&stack, "reader").await,
        session_of(&stack, "nobody").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    let refused = get(&none, "/remediations").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("remediation:read"));
    let refused = get(&rd, "/file-collections").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let refused = get(&none, "/remediations/targets").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let listed = text(get(&rd, "/remediations").await.expect("answered")).await;
    assert!(listed.contains("No remediations."), "{listed}");
    assert!(
        listed.contains(r#"<a href="/remediations" aria-current="page">Remediations</a>"#),
        "the nav links it"
    );
    assert!(!listed.contains(r#"href="/file-collections""#), "{listed}");

    // Add Remediation: find the targets of values, tick them, remove
    let found = get(
        &ed,
        "/remediations/targets?type=test&values=SUCCESS%0ADELAYED",
    )
    .await
    .expect("answered");
    assert_eq!(found.status(), StatusCode::OK);
    let found = text(found).await;
    assert!(found.contains(r#"value="test:test:SUCCESS""#), "{found}");
    let bad = get(&ed, "/remediations/targets?type=no_such_type&values=x")
        .await
        .expect("answered");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let rows = stack.audit_count().await;
    let form = [
        ("action", "remove"),
        ("target", "test:test:SUCCESS"),
        ("target", "test:test:DELAYED"),
    ];
    for (session, origin, status) in [
        (&rd, None, StatusCode::FORBIDDEN),
        (&ed, Some("https://evil.example"), StatusCode::FORBIDDEN),
    ] {
        let request = stack
            .http
            .post(format!("{}/remediations", stack.url))
            .header("origin", origin.unwrap_or(&stack.url))
            .header("cookie", cookie(session))
            .form(&form);
        assert_eq!(request.send().await.expect("answered").status(), status);
    }
    assert_eq!(stack.audit_count().await, rows, "nothing refused has a row");
    let queued = stack
        .post("/remediations", &form)
        .header("cookie", cookie(&ed))
        .send()
        .await
        .expect("answered");
    assert_eq!(queued.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&queued), "/remediations?done=queued");
    assert_eq!(last_action(&stack).await, "queue_remediations");
    let none_ticked = stack
        .post("/remediations", &[("action", "remove")])
        .header("cookie", cookie(&ed))
        .send()
        .await
        .expect("answered");
    assert_eq!(none_ticked.status(), StatusCode::BAD_REQUEST);
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM queue.actions ORDER BY id")
        .fetch_all(stack.test_db.db().pool())
        .await
        .expect("reads");
    let list = text(
        get(&ed, "/remediations?done=queued")
            .await
            .expect("answered"),
    )
    .await;
    assert!(list.contains("The remediations are queued."), "{list}");
    assert!(
        list.contains(&format!(r#"action="/remediations/{}/cancel""#, ids[0])),
        "{list}"
    );

    // the filter form folds into a share link, and a bad one is refused
    let folded = get(&ed, "/remediations?value=SUCC&status=")
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&folded), "/remediations?f=value%3ASUCC");
    let bad = get(&ed, "/remediations?f=nope:x").await.expect("answered");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // a row's forms, back to the list they were on
    let write = |path: String, back: &'static str| {
        let stack = &stack;
        let ed = ed.clone();
        async move {
            stack
                .post(&path, &[("back", back)])
                .header("cookie", cookie(&ed))
                .send()
                .await
                .expect("answered")
        }
    };
    let cancelled = write(
        format!("/remediations/{}/cancel", ids[1]),
        "/remediations?f=value%3ADELAYED",
    )
    .await;
    assert_eq!(cancelled.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&cancelled),
        "/remediations?f=value%3ADELAYED&done=cancelled"
    );
    let elsewhere = write(
        format!("/remediations/{}/retry", ids[1]),
        "https://evil.example/",
    )
    .await;
    assert_eq!(
        location(&elsewhere),
        "/remediations?done=retried",
        "only its own list"
    );
    let again = write(format!("/remediations/{}/cancel", ids[0]), "/remediations").await;
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    let conflict = write(format!("/remediations/{}/cancel", ids[0]), "/remediations").await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let missing = write("/remediations/999999/delete".to_owned(), "/remediations").await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let nonsense = write("/remediations/x/delete".to_owned(), "/remediations").await;
    assert_eq!(nonsense.status(), StatusCode::BAD_REQUEST);
    let deleted = write(format!("/remediations/{}/delete", ids[0]), "/remediations").await;
    assert_eq!(location(&deleted), "/remediations?done=deleted");
    let one = get(&ed, &format!("/remediations/{}", ids[1]))
        .await
        .expect("answered");
    assert_eq!(one.status(), StatusCode::OK);
    assert!(text(one).await.contains("cancelled by editor"));
    assert_eq!(
        get(&ed, "/remediations/999999")
            .await
            .expect("answered")
            .status(),
        StatusCode::NOT_FOUND
    );

    // the file collections
    let alert = list_alert(&stack, "an alert", "2026-11-01T10:00:00Z", None).await;
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, alert)
        .await
        .expect("locks");
    let collection = ace_core::actions::request_collection(
        &mut locked,
        &test_actions(),
        &ace_core::actions::NewCollection {
            handler: "edr",
            observable_type: "file_location",
            observable_value: "host@C:\\evil.ps1",
            requested_by: None,
            user: None,
        },
    )
    .await
    .expect("requests")
    .id();
    tx.commit().await.expect("commits");
    let collections = text(get(&ed, "/file-collections").await.expect("answered")).await;
    assert!(
        collections.contains(&format!(r#"<a href="/alerts/{alert}">"#)),
        "{collections}"
    );
    let cancelled = write(
        format!("/file-collections/{collection}/cancel"),
        "/file-collections",
    )
    .await;
    assert_eq!(location(&cancelled), "/file-collections?done=cancelled");
    let page = text(
        get(&ed, &format!("/file-collections/{collection}"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(page.contains("CANCELLED"), "{page}");

    // Request File Collection: the form, then a request, then the same file joins it (#1101)
    let refused = get(&rd, "/file-collections/new").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("file_collection:create"));
    let form = text(
        get(&ed, &format!("/file-collections/new?alert={alert}"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        form.contains(r#"<option value="edr">Test EDR (file_location)</option>"#),
        "{form}"
    );
    assert!(form.contains(&format!("{alert}</textarea>")), "{form}");
    assert!(
        collections.contains(r#"<a href="/file-collections/new">Request File Collection</a>"#),
        "{collections}"
    );
    let other = list_alert(&stack, "another alert", "2026-11-01T11:00:00Z", None).await;
    let rows = stack.audit_count().await;
    let ask = |value: &'static str, alerts: String| {
        vec![
            ("collector", "edr".to_owned()),
            ("value", value.to_owned()),
            ("alerts", alerts),
        ]
    };
    let asked = ask("host@C:\\evil.ps1", format!("{alert}\r\n"));
    for (session, origin, status) in [
        (&rd, None, StatusCode::FORBIDDEN),
        (&ed, Some("https://evil.example"), StatusCode::FORBIDDEN),
    ] {
        let request = stack
            .http
            .post(format!("{}/file-collections", stack.url))
            .header("origin", origin.unwrap_or(&stack.url))
            .header("cookie", cookie(session))
            .form(&asked);
        assert_eq!(request.send().await.expect("answered").status(), status);
    }
    assert_eq!(stack.audit_count().await, rows, "nothing refused has a row");
    let post = |form: Vec<(&'static str, String)>| {
        let stack = &stack;
        let ed = ed.clone();
        async move {
            let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            stack
                .post("/file-collections", &form)
                .header("cookie", cookie(&ed))
                .send()
                .await
                .expect("answered")
        }
    };
    let requested = post(asked.clone()).await;
    assert_eq!(requested.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&requested), "/file-collections?done=requested");
    assert_eq!(last_action(&stack).await, "request_file_collection");
    let joined = post(ask("host@C:\\evil.ps1", format!("{other}"))).await;
    assert_eq!(location(&joined), "/file-collections?done=joined");
    let listed = text(
        get(&ed, "/file-collections?done=joined")
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        listed.contains("the alerts now belong to it as well"),
        "{listed}"
    );
    let alerts: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT r.root_id FROM queue.action_roots r JOIN queue.actions a ON a.id = r.action_id
         WHERE a.status <> 'COMPLETED' AND a.observable_value = 'host@C:\\evil.ps1'
         ORDER BY r.created_at",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(alerts, [alert, other], "one collection, each alert's");
    assert_eq!(stack.audit_count().await, rows + 2);
    for form in [
        vec![
            ("collector", "unknown".to_owned()),
            ("value", "h@C:\\x".to_owned()),
        ],
        ask("no host", String::new()),
        ask("h@C:\\x", "not-an-alert".to_owned()),
    ] {
        let refused = post(form).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    }
    let missing = post(ask("h@C:\\x", uuid::Uuid::nil().to_string())).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        stack.audit_count().await,
        rows + 2,
        "nothing refused has a row"
    );

    // an event's page: the coverage badge, to whoever reads remediations
    let event = gui_event(&stack, "remediated", "2026-11-01", "OPEN").await;
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(event)
        .bind(alert)
        .execute(stack.test_db.db().pool())
        .await
        .expect("adds");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    ace_core::tree::upsert_observable(
        &mut tx,
        alert,
        &ace_results::NewObservable::new(
            ace_results::ObservableKind::EmailDelivery,
            "<m@x>|bob@example.com",
        ),
    )
    .await
    .expect("adds");
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<m@x>|bob@example.com', 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("a removal");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[alert])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    let shown = text(
        get(&rd, &format!("/events/{event}"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        shown.contains(r#"<span class="badge coverage-remediated" title="bob@example.com: ACE">remediated 1/1 · ACE</span>"#),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(r#"href="/remediations/targets?alert={alert}""#)),
        "{shown}"
    );
    let viewer = user(&stack, "viewer").await;
    grant_to(&stack, &viewer, "event", "read").await;
    let vw = session_of(&stack, "viewer").await;
    let hidden = text(
        get(&vw, &format!("/events/{event}"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(!hidden.contains("coverage-"), "{hidden}");
    assert!(!hidden.contains("/remediations/targets"), "{hidden}");
}

/// The panel draws ace3's timeline rows: an alias's removal names its owner, a delivery the journal
/// says wasn't made and a forward read as the journal's wording, a removal the owner's own covered
/// reads NOT_FOUND through the owner, a pending row is marked, ACE's rows link their remediation and a
/// vendor's its https:// link only; every value a vendor or an attacker sets is escaped.
#[test]
fn the_alert_page_draws_its_remediation_timeline() {
    use ace_service::{RemediationTimeline, TimelineEvent};
    let (tree, comments) = fixture_tree();
    let at = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .expect("a time")
            .with_timezone(&chrono::Utc)
    };
    let event = |target: &str, description: &str, after: &str| TimelineEvent {
        source: "ACE".to_owned(),
        description: description.to_owned(),
        timestamp: at(after),
        event_time: Some(at("2026-11-01T11:58:30Z")),
        target: Some(target.to_owned()),
        message: None,
        portal_url: None,
        remediation: Some(41),
        delivery: None,
        pending: false,
    };
    let hostile_mailbox = format!("owner{HOSTILE}@example.com");
    let timeline = RemediationTimeline {
        coverage: ace_service::Coverage {
            targets: vec![ace_service::TargetCoverage {
                target: "<m1@example.net>|alias@example.com".to_owned(),
                sources: ["ACE".to_owned()].into(),
                attempted: true,
                ..ace_service::TargetCoverage::default()
            }],
        },
        events: vec![
            TimelineEvent {
                message: Some(format!(
                    "alias@example.com is an alias of {hostile_mailbox}: {HOSTILE}"
                )),
                ..event(
                    &format!("alias@example.com \u{2192} {hostile_mailbox}"),
                    &format!("Remove (Success) via {hostile_mailbox}"),
                    "2026-11-01T12:00:30Z",
                )
            },
            event(
                "other@example.com \u{2192} owner@example.com",
                "Remove (Not_found) via owner@example.com",
                "2026-11-01T12:00:40Z",
            ),
            event(
                "fwd@example.com",
                "Remove (not delivered to this address; forwarded to owner@example.com)",
                "2026-11-01T12:00:50Z",
            ),
            event(
                "ghost@example.com",
                "Remove (no journal record of a copy delivered to this address)",
                "2026-11-01T12:01:00Z",
            ),
            TimelineEvent {
                source: format!("vendor{HOSTILE}"),
                portal_url: Some("https://portal.example/m?a=1&b=2".to_owned()),
                remediation: None,
                ..event("owner@example.com", HOSTILE, "2026-11-01T13:00:00Z")
            },
            TimelineEvent {
                source: "Vendor".to_owned(),
                portal_url: Some("javascript:alert(1)".to_owned()),
                remediation: None,
                ..event("owner@example.com", "moved to junk", "2026-11-01T13:00:01Z")
            },
            TimelineEvent {
                source: "Vendor".to_owned(),
                remediation: None,
                pending: true,
                delivery: Some(format!("<m{HOSTILE}@example.net>|late@example.com")),
                ..event("late@example.com", "Watching", "2026-11-01T12:01:00Z")
            },
        ],
        truncated: false,
    };
    let html = drawn_safely(
        &AlertPage::with(
            Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
            &tree,
            &comments,
            &ObservableActions::empty(),
            &std::collections::BTreeMap::new(),
            PageOptions {
                remediation: Some(&timeline),
                ..PageOptions::default()
            },
        )
        .expect("a page"),
    );
    let page: String = html.lines().map(str::trim).collect();
    let hostile_mailbox_escaped = format!("owner{HOSTILE_ESCAPED}@example.com");
    contains_all(
        &page,
        &[
            r#"<summary>Remediation <span class="badge coverage-remediated" title="alias@example.com: ACE">remediated 1/1 · ACE</span> <span class="hint">(6 events, 1 pending)</span></summary>"#,
            "<thead><tr><th>When (UTC)</th><th>Target</th><th>Source</th><th>Action</th><th>After</th><th></th></tr></thead>",
            // an alias's removal, through its owner, with the remediator's words as its tooltip
            &format!(
                r#"<td>alias@example.com → {hostile_mailbox_escaped}</td><td>ACE</td><td title="alias@example.com is an alias of {hostile_mailbox_escaped}: {HOSTILE_ESCAPED}">Remove (Success) via {hostile_mailbox_escaped}</td><td class="nowrap" title="after the message's time, 2026-11-01 11:58:30 UTC">2m</td><td><a href="/remediations/41">history</a></td></tr>"#
            ),
            "<td>other@example.com → owner@example.com</td><td>ACE</td><td>Remove (Not_found) via owner@example.com</td>",
            "<td>fwd@example.com</td><td>ACE</td><td>Remove (not delivered to this address; forwarded to owner@example.com)</td>",
            "<td>ghost@example.com</td><td>ACE</td><td>Remove (no journal record of a copy delivered to this address)</td>",
            // a vendor's event: its words escaped, its https link opened apart
            &format!(
                r#"<td>Vendor{HOSTILE_ESCAPED}</td><td>{HOSTILE_ESCAPED}</td><td class="nowrap" title="after the message's time, 2026-11-01 11:58:30 UTC">1h 1m</td><td><a href="https://portal.example/m?a=1&#38;b=2" rel="noreferrer noopener" target="_blank">open</a></td></tr>"#
            ),
            // a link that isn't https:// isn't drawn
            r#"<td>moved to junk</td><td class="nowrap" title="after the message's time, 2026-11-01 11:58:30 UTC">1h 1m</td><td></td></tr>"#,
            // a pending row: marked, no duration, its delivery as the target's tooltip
            &format!(
                r#"<tr class="pending"><td class="nowrap">2026-11-01 12:01:00</td><td title="&#60;m{HOSTILE_ESCAPED}@example.net&#62;|late@example.com">late@example.com</td><td>Vendor</td><td><span class="badge">pending</span> Watching</td><td class="nowrap"></td><td></td></tr>"#
            ),
            &format!(
                r#"<a href="/remediations/targets?alert={}">Find this alert's remediation targets</a>"#,
                tree.alert.summary.id
            ),
        ],
    );
    assert!(!page.contains("javascript:"), "{page}");

    // rows with no badge (every target had nothing to remove) still draw the panel
    let explained = RemediationTimeline {
        events: vec![event(
            "fwd@example.com",
            "Remove (not delivered to this address; forwarded to another mailbox)",
            "2026-11-01T12:00:50Z",
        )],
        ..RemediationTimeline::default()
    };
    let page = AlertPage::with(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
        PageOptions {
            remediation: Some(&explained),
            ..PageOptions::default()
        },
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert!(
        page.contains(r#"<summary>Remediation <span class="hint">(1 event)</span></summary>"#),
        "{page}"
    );
    // a timeline with rows opens its panel (the owner, 2026-11-21), unless the analyst closed it
    assert!(
        page.contains(r#"id="remediation" data-section-id="remediation" open>"#),
        "{page}"
    );
    let closed = AlertPage::with(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::from([("remediation".to_owned(), false)]),
        PageOptions {
            remediation: Some(&explained),
            ..PageOptions::default()
        },
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert!(
        closed.contains(r#"id="remediation" data-section-id="remediation">"#),
        "{closed}"
    );
    // nothing remediated: no panel
    let page = AlertPage::with(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
        PageOptions {
            remediation: Some(&RemediationTimeline::default()),
            ..PageOptions::default()
        },
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert!(!page.contains(r#"id="remediation""#), "{page}");
}

/// Through the server: a viewer with `remediation:read` has the alert's timeline from the database,
/// one without it the page with no panel, and an alert with nothing remediated has none.
#[tokio::test]
async fn the_alert_page_shows_its_timeline_to_whoever_reads_remediations() {
    let stack = stack().await;
    let alert = list_alert(&stack, "a phish", "2026-11-01T10:00:00Z", None).await;
    let quiet = list_alert(&stack, "nothing removed", "2026-11-01T10:00:00Z", None).await;
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    for value in ["<m@x>|alias@example.com", "<m@x>|owner@example.com"] {
        ace_core::tree::upsert_observable(
            &mut tx,
            alert,
            &ace_results::NewObservable::new(ace_results::ObservableKind::EmailDelivery, value),
        )
        .await
        .expect("adds");
    }
    tx.commit().await.expect("commits");
    let removal: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<m@x>|alias@example.com', 'remove', 'COMPLETED', 'SUCCESS')
         RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .expect("a removal");
    sqlx::query(
        "INSERT INTO queue.action_attempts (action_id, status, result, message, resolved_target)
         VALUES ($1, 'COMPLETED', 'SUCCESS', 'alias@example.com is an alias of owner@example.com: removed',
                 'owner@example.com')",
    )
    .bind(removal)
    .execute(db.pool())
    .await
    .expect("a try");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[alert])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");

    let reader = user(&stack, "reader").await;
    grant_to(&stack, &reader, "alert", "read").await;
    grant_to(&stack, &reader, "remediation", "read").await;
    let viewer = user(&stack, "viewer").await;
    grant_to(&stack, &viewer, "alert", "read").await;
    let (rd, vw) = (
        session_of(&stack, "reader").await,
        session_of(&stack, "viewer").await,
    );
    let get =
        |session: &str, path: String| stack.get(&path).header("cookie", cookie(session)).send();
    let shown = get(&rd, format!("/alerts/{alert}"))
        .await
        .expect("answered");
    assert_eq!(shown.status(), StatusCode::OK);
    let shown: String = shown
        .text()
        .await
        .expect("a page")
        .lines()
        .map(str::trim)
        .collect();
    contains_all(
        &shown,
        &[
            r#"<details class="section remediation" id="remediation" data-section-id="remediation" open>"#,
            r#"<span class="hint">(1 event)</span>"#,
            "<td>alias@example.com → owner@example.com</td><td>ACE</td><td title=\"alias@example.com is an alias of owner@example.com: removed\">Remove (Success) via owner@example.com</td>",
            &format!(r#"<a href="/remediations/{removal}">history</a>"#),
        ],
    );
    // without remediation:read the page has no panel
    let hidden = get(&vw, format!("/alerts/{alert}"))
        .await
        .expect("answered");
    assert_eq!(hidden.status(), StatusCode::OK);
    let hidden = hidden.text().await.expect("a page");
    assert!(!hidden.contains(r#"id="remediation""#), "{hidden}");
    assert!(!hidden.contains("Remove (Success)"), "{hidden}");
    // nothing remediated: no panel
    let none = get(&rd, format!("/alerts/{quiet}"))
        .await
        .expect("answered");
    assert_eq!(none.status(), StatusCode::OK);
    let none = none.text().await.expect("a page");
    assert!(!none.contains(r#"id="remediation""#), "{none}");
}

/// The column is ace3's: each alert's coverage as its state and counts, with a line per email in its
/// title, read for the page at once and drawn by the page and its refresh, to whoever reads
/// remediations; the filter lists the alerts in a state, and the editor suggests the states.
#[tokio::test]
async fn the_list_shows_each_alert_s_remediation_to_whoever_reads_remediations() {
    let stack = stack().await;
    let phish = list_alert(&stack, "a phish", "2026-11-01T10:00:00Z", None).await;
    let quiet = list_alert(&stack, "nothing removed", "2026-11-01T11:00:00Z", None).await;
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    for value in ["<m@x>|alice@example.com", "<m@x>|bob@example.com"] {
        ace_core::tree::upsert_observable(
            &mut tx,
            phish,
            &ace_results::NewObservable::new(ace_results::ObservableKind::EmailDelivery, value),
        )
        .await
        .expect("adds");
    }
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'test', 'email_delivery', '<m@x>|alice@example.com', 'remove', 'COMPLETED', 'SUCCESS')",
    )
    .execute(db.pool())
    .await
    .expect("a removal");
    let check: i64 = sqlx::query_scalar(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value)
         VALUES ('remediation_check', 'vendor', 'email_delivery', '<m@x>|bob@example.com') RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .expect("a check");
    sqlx::query("INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)")
        .bind(check)
        .bind(phish)
        .execute(db.pool())
        .await
        .expect("attaches");
    let mut tx = db.begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[phish])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");

    let reader = user(&stack, "reader").await;
    grant_to(&stack, &reader, "alert", "read").await;
    grant_to(&stack, &reader, "remediation", "read").await;
    let viewer = user(&stack, "viewer").await;
    grant_to(&stack, &viewer, "alert", "read").await;
    let (rd, vw) = (
        session_of(&stack, "reader").await,
        session_of(&stack, "viewer").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let cell = "<td data-col-id=\"remediation\"> <span class=\"badge coverage-partial\" \
                title=\"alice@example.com: ACE\nbob@example.com: watching\">remediated 1/2</span></td>";
    let empty = r#"<td data-col-id="remediation"></td>"#;
    for path in ["/", "/alerts/list"] {
        let shown = get(&rd, path).await.expect("answered");
        assert_eq!(shown.status(), StatusCode::OK);
        let shown = shown.text().await.expect("a page");
        let rows: Vec<&str> = shown.split("<tr id=\"alert-row-").skip(1).collect();
        assert_eq!(rows.len(), 2, "{shown}");
        assert!(
            rows[0].starts_with(&quiet.to_string()) && rows[0].contains(empty),
            "{}",
            rows[0]
        );
        assert!(
            rows[1].starts_with(&phish.to_string()) && rows[1].contains(cell),
            "{}",
            rows[1]
        );
    }
    let headers = get(&rd, "/")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        headers.contains(r#"<th data-col-id="description"><a href="/?sort=description&#38;dir=asc">Alert (2)</a></th>
        <th data-col-id="remediation">Remediation</th>"#),
        "after the alert, as ace3 has it: {headers}"
    );
    // the editor suggests the states, and the filter keeps the alerts in one
    assert!(
        headers.contains(r#"<option value="not_in_mailbox">"#),
        "{headers}"
    );
    let filtered = get(&rd, "/?f=remediation:Any:partial")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        filtered.contains(&format!("alert-row-{phish}")),
        "{filtered}"
    );
    assert!(
        !filtered.contains(&format!("alert-row-{quiet}")),
        "{filtered}"
    );

    // without remediation:read the column is empty and the filter refused
    let hidden = get(&vw, "/")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        hidden.contains(r#"<th data-col-id="remediation">Remediation</th>"#),
        "{hidden}"
    );
    assert!(!hidden.contains("coverage-"), "{hidden}");
    let refused = get(&vw, "/?f=remediation:Any:partial")
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}

/// The list reads coverage through `remediation_coverage_if_allowed`, as the event page does, so a
/// viewer without `remediation:read` gets an empty column and the gate logs no denial on each load
/// and refresh.
#[tokio::test]
async fn the_list_reads_no_remediation_for_a_viewer_without_remediation_read() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alert = remediated_alert(&stack, "a phish").await;
    let viewer = user(&stack, "viewer").await;
    grant_to(&stack, &viewer, "alert", "read").await;
    let session = session_of(&stack, "viewer").await;
    captured.clear();
    for path in ["/", "/alerts/list"] {
        let shown = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(shown.status(), StatusCode::OK, "{path}");
        let shown = shown.text().await.expect("a page");
        let row = shown
            .split(&format!("<tr id=\"alert-row-{alert}"))
            .nth(1)
            .unwrap_or_else(|| panic!("{path} lists the alert: {shown}"));
        assert!(
            row.contains(r#"<td data-col-id="remediation"></td>"#),
            "{path}: {row}"
        );
    }
    let logs = captured.text();
    let warned: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(&viewer.to_string())
                && line.contains("remediation")
        })
        .collect();
    assert!(warned.is_empty(), "{warned:#?}");
}

/// A page that refuses a viewer without its permission logs the refusal as the service's gate logs
/// its own: WARN, the gate's target, the viewer, the permission and the page.
#[tokio::test]
async fn a_page_s_refusal_logs_the_gates_warn() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let viewer = user(&stack, "no-admin").await;
    let session = session_of(&stack, "no-admin").await;
    captured.clear();
    for path in ["/admin", "/admin/monitoring"] {
        let refused = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let logs = captured.text();
    for action in ["gui:admin", "gui:monitoring"] {
        let lines: Vec<&str> = logs
            .lines()
            .filter(|line| {
                line.contains(&format!("actor={viewer}"))
                    && line.contains(&format!("action=\"{action}\""))
            })
            .collect();
        assert_eq!(lines.len(), 1, "{action}: {logs}");
        assert!(
            lines[0].contains(" WARN ace_service::gate: permission denied ")
                && lines[0].contains("permission=admin:read"),
            "{}",
            lines[0]
        );
    }
}

/// The list and an alert's page offer Assign and draw the remediation panel only for a viewer who may,
/// and check first: a viewer with `alert:read` alone loads them with no denial logged, where a read
/// the gate refused would log one on every load and refresh.
#[tokio::test]
async fn a_reader_s_pages_log_no_denial() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alert = remediated_alert(&stack, "a phish").await;
    let viewer = user(&stack, "reader-only").await;
    grant_to(&stack, &viewer, "alert", "read").await;
    let session = session_of(&stack, "reader-only").await;
    captured.clear();
    for path in ["/", "/alerts/list", &format!("/alerts/{alert}")] {
        let shown = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(shown.status(), StatusCode::OK, "{path}");
        let shown = shown.text().await.expect("a page");
        assert!(shown.contains(&alert.to_string()), "{path}: {shown}");
    }
    let logs = captured.text();
    let denied: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("permission denied") && line.contains(&viewer.to_string()))
        .collect();
    assert!(denied.is_empty(), "{denied:#?}");
}

/// A coverage read that fails for any other reason leaves the column empty and the list drawn, page
/// and refresh, and logs it at ERROR with the error's chain. Renaming `queue.action_roots` in this
/// test's own database breaks the coverage read, and not the list's own query, whose Remediation
/// filter reads it only when there is one.
#[tokio::test]
async fn a_failed_remediation_read_leaves_the_list_drawn_with_an_empty_column() {
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let alert = remediated_alert(&stack, "a phish").await;
    let reader = user(&stack, "reader").await;
    grant_to(&stack, &reader, "alert", "read").await;
    grant_to(&stack, &reader, "remediation", "read").await;
    let session = session_of(&stack, "reader").await;
    let row_of = |shown: &str| -> String {
        shown
            .split(&format!("<tr id=\"alert-row-{alert}"))
            .nth(1)
            .unwrap_or_else(|| panic!("the alert is listed: {shown}"))
            .to_owned()
    };
    // the badge is there while the read works
    let get = |path: &'static str| stack.get(path).header("cookie", cookie(&session)).send();
    let before = get("/")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(row_of(&before).contains("coverage-"), "{before}");

    sqlx::query("ALTER TABLE queue.remediation_coverage RENAME TO remediation_coverage_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames");
    captured.clear();
    for path in ["/", "/alerts/list"] {
        let shown = get(path).await.expect("answered");
        assert_eq!(shown.status(), StatusCode::OK, "{path}");
        let shown = shown.text().await.expect("a page");
        let row = row_of(&shown);
        assert!(
            row.contains(r#"<td data-col-id="remediation"></td>"#),
            "{path}: {row}"
        );
    }
    let logs = captured.text();
    let failed: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(" ERROR ")
                && line.contains(&reader.to_string())
                && line.contains("remediation coverage failed")
        })
        .collect();
    assert_eq!(
        failed.len(),
        2,
        "one for the page, one for the refresh: {logs}"
    );
    for line in failed {
        assert!(
            line.contains(r#"relation "queue.remediation_coverage" does not exist"#),
            "the error is in the line: {line}"
        );
        assert!(line.contains("error.sources="), "with its chain: {line}");
    }
}

fn verdict_fixture(
    id: i64,
    description: &str,
    verdict: Option<(Verdict, VerdictSource)>,
    stored: Option<Verdict>,
) -> DetectionPoint {
    DetectionPoint {
        id,
        alert: uuid::Uuid::from_u128(0x5800),
        observable: (id % 2 == 1).then(|| (id, "fqdn".to_owned(), format!("{HOSTILE}.example"))),
        module: None,
        description: description.to_owned(),
        details: None,
        queue: None,
        signature_uuid: None,
        signature_version: None,
        signature_family: None,
        created_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).expect("a time"),
        verdict: verdict.map(|(v, _)| v),
        verdict_source: verdict.map(|(_, s)| s),
        override_verdict: stored,
        override_by: stored.map(|_| RecordedActor {
            kind: "user".to_owned(),
            id: "u".to_owned(),
            name: Some(HOSTILE.to_owned()),
        }),
        override_set_at: stored
            .map(|_| chrono::DateTime::from_timestamp(1_790_000_100, 0).expect("a time")),
    }
}

/// The list drawn directly: ace3's badges, its menu only where it applies, hostile text escaped, and on an
/// alert that doesn't take verdicts, why instead of the forms.
#[test]
fn the_verdicts_view_draws_ace3_s_badges_and_menu() {
    let alert = uuid::Uuid::from_u128(0x5800);
    let detections = [
        verdict_fixture(
            1,
            HOSTILE,
            Some((Verdict::Fp, VerdictSource::Explicit)),
            Some(Verdict::Fp),
        ),
        verdict_fixture(
            2,
            "kit",
            Some((Verdict::Tp, VerdictSource::InheritedMulti)),
            None,
        ),
        verdict_fixture(
            3,
            "confirmed",
            Some((Verdict::Tp, VerdictSource::Explicit)),
            Some(Verdict::Tp),
        ),
    ];
    let (tree, comments) = fixture_tree();
    let layout = Layout::signed_out("nonce");
    let view = VerdictsView::new(alert, &detections, None, true, false);
    assert_eq!(view.unconfirmed, 1);
    let page = AlertPage::new(
        layout.clone(),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
    )
    .expect("a page")
    .with_verdicts(view);
    let html = drawn_safely(&page);
    assert!(!html.contains(HOSTILE), "{html}");
    contains_all(
        &html,
        &[
            r#"<details class="section verdicts" id="detections" data-section-id="detections">"#,
            r#"<summary>Detection Verdicts (3) <span class="hint">3 detections · 2 TP · 1 FP · 1 unconfirmed</span></summary>"#,
            &format!("<td>{HOSTILE_ESCAPED}</td>"),
            &format!(r#"<td class="muted">fqdn: {HOSTILE_ESCAPED}.example</td>"#),
            r#"<span class="badge verdict-fp" title="set by an analyst">FP · explicit</span>"#,
            &format!(
                r#"<span class="muted">FP stored by {HOSTILE_ESCAPED} at 2026-09-21 14:15:00 UTC</span>"#
            ),
            r#"<span class="badge verdict-tp" title="inherited from the alert&#39;s disposition, on an alert where several signatures fired; nobody has confirmed it">TP · unconfirmed</span>"#,
            r#"<td class="muted">the alert</td>"#,
            &format!(
                r#"<form method="post" action="/alerts/{alert}/detections/2/verdict" class="inline">"#
            ),
            &format!(
                r#"<form method="post" action="/alerts/{alert}/detections/confirm" class="inline">"#
            ),
            "Confirm the others as TP (1)",
        ],
    );
    let forms = |id: i64| {
        let start = html.find(&format!(r#"<tr id="d{id}">"#)).expect("its row");
        let row = &html[start..start + html[start..].find("</tr>").expect("its end")];
        ["fp", "tp", "inherit"]
            .into_iter()
            .filter(|value| row.contains(&format!(r#"name="verdict" value="{value}""#)))
            .collect::<Vec<_>>()
    };
    // ace3's menu: no "noise" on an explicit FP, no "confirm" on an explicit TP, "inherit" only when stored
    assert_eq!(forms(1), ["tp", "inherit"]);
    assert_eq!(forms(2), ["fp", "tp"]);
    assert_eq!(forms(3), ["fp", "inherit"]);

    // an FP alert, or a viewer without alert:write: the badges and no forms
    let why = "every detection on a false positive alert is FP; if the alert was wrong, correct its disposition";
    for (refusal, can_write) in [(Some(why.to_owned()), true), (None, false)] {
        let view = VerdictsView::new(alert, &detections, refusal.clone(), can_write, true);
        let page = AlertPage::new(
            layout.clone(),
            &tree,
            &comments,
            &ObservableActions::empty(),
            &std::collections::BTreeMap::new(),
        )
        .expect("a page")
        .with_verdicts(view);
        let html = page.render().expect("renders");
        assert!(!html.contains(r#"name="verdict""#), "{html}");
        assert!(!html.contains("/detections/confirm"), "{html}");
        assert!(
            html.contains(
                r#"<summary>Detection Verdicts (3+) <span class="hint">3+ detections · "#
            ),
            "{html}"
        );
        assert!(html.contains("more detections than this list shows"));
        assert_eq!(
            html.contains("correct its disposition"),
            refusal.is_some(),
            "{html}"
        );
    }
}

/// A detection of `root`, of `signature`, on its first observable, or on the alert itself.
async fn gui_detection(stack: &Stack, root: uuid::Uuid, on_root: bool, signature: &str) -> i64 {
    let db = stack.test_db.db().pool();
    sqlx::query_scalar(
        "INSERT INTO analysis.detections (root_id, observable_id, description, signature_uuid)
         SELECT $1, CASE WHEN $2 THEN NULL ELSE (SELECT min(id) FROM analysis.observables WHERE root_id = $1) END,
                'a <b>generic</b> rule', $3
         RETURNING id",
    )
    .bind(root)
    .bind(on_root)
    .bind(signature)
    .fetch_one(db)
    .await
    .expect("a detection")
}

async fn gui_disposition(stack: &Stack, root: uuid::Uuid, disposition: &str) {
    sqlx::query(
        "UPDATE analysis.roots SET disposition = $2,
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}' WHERE id = $1",
    )
    .bind(root)
    .bind(disposition)
    .execute(stack.test_db.db().pool())
    .await
    .expect("dispositions");
}

async fn gui_verdicts(stack: &Stack, root: uuid::Uuid) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT detection_id, verdict FROM analysis.detection_verdicts WHERE root_id = $1 ORDER BY 1",
    )
    .bind(root)
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("reads")
}

/// Through the server: the page lists the verdicts under `alert:read`, offers the forms to a holder of
/// `alert:write`, and each form is one audited write from this site only; a refusal changes nothing.
#[tokio::test]
async fn detection_verdicts_are_set_through_the_alert_page() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let carol = user(&stack, "carol").await;
    grant_alert_read(&stack, &carol).await;
    grant_to(&stack, &carol, "alert", "write").await;
    let _bob = user(&stack, "bob").await;
    let (root, _) = splunk_alert(&stack).await;
    let first = gui_detection(&stack, root, false, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").await;
    let second = gui_detection(&stack, root, true, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").await;
    gui_disposition(&stack, root, "DELIVERY").await;
    let (alice_session, carol_session, bob_session) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "carol").await,
        session_of(&stack, "bob").await,
    );
    let page_for = |session: &str| {
        let request = stack
            .get(&format!("/alerts/{root}"))
            .header("cookie", cookie(session));
        async move {
            let response = request.send().await.expect("answered");
            (response.status(), response.text().await.expect("a page"))
        }
    };
    let (status, page) = page_for(&alice_session).await;
    assert_eq!(status, StatusCode::OK);
    assert!(inline_free(&page));
    assert!(page.contains("TP · unconfirmed"), "{page}");
    assert!(
        page.contains("a &#60;b&#62;generic&#60;/b&#62; rule"),
        "{page}"
    );
    assert!(!page.contains(r#"name="verdict""#), "a reader has no forms");
    let (_, page) = page_for(&carol_session).await;
    let path = format!("/alerts/{root}/detections/{first}/verdict");
    assert!(
        page.contains(&format!(
            r#"<form method="post" action="{path}" class="inline">"#
        )),
        "{page}"
    );

    // alice can read but not grade
    let audits = stack.audit_count().await;
    let refused = stack
        .post(&path, &[("verdict", "fp")])
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audits);

    let marked = stack
        .post(&path, &[("verdict", "fp")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(marked.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&marked), format!("/alerts/{root}#detections"));
    assert_eq!(stack.audit_count().await, audits + 1);
    assert_eq!(gui_verdicts(&stack, root).await, [(first, "fp".to_owned())]);
    let (_, page) = page_for(&carol_session).await;
    assert!(page.contains("FP · explicit"), "{page}");
    assert!(page.contains("FP stored by carol at "), "{page}");
    let confirmed = stack
        .post(&format!("/alerts/{root}/detections/confirm"), &[])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        gui_verdicts(&stack, root).await,
        [(first, "fp".to_owned()), (second, "tp".to_owned())]
    );
    let inherited = stack
        .post(&path, &[("verdict", "inherit")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(inherited.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        gui_verdicts(&stack, root).await,
        [(second, "tp".to_owned())]
    );
    assert_eq!(stack.audit_count().await, audits + 3);

    // a verdict that isn't one, a form that isn't one, no such detection, another site, no session
    let audits = stack.audit_count().await;
    for (form, status) in [
        (vec![("verdict", "maybe")], StatusCode::BAD_REQUEST),
        (vec![("other", "x")], StatusCode::BAD_REQUEST),
    ] {
        let response = stack
            .post(&path, &form)
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), status, "{form:?}");
    }
    for missing in [
        format!("/alerts/{root}/detections/999999999/verdict"),
        format!("/alerts/{root}/detections/x/verdict"),
        format!("/alerts/x/detections/{first}/verdict"),
        format!("/alerts/{}/detections/{first}/verdict", uuid::Uuid::nil()),
    ] {
        let response = stack
            .post(&missing, &[("verdict", "fp")])
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
    let cross_site = stack
        .post(&path, &[("verdict", "fp")])
        .header("cookie", cookie(&carol_session))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let anonymous = stack
        .post(&path, &[("verdict", "fp")])
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&anonymous), "/login");
    let (status, _) = page_for(&bob_session).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "bob can't read the alert");

    // an FP alert: the page says why, and a form posted anyway is refused
    gui_disposition(&stack, root, "FALSE_POSITIVE").await;
    let (_, page) = page_for(&carol_session).await;
    assert!(page.contains("correct its disposition"), "{page}");
    assert!(!page.contains(r#"name="verdict""#));
    let refused = stack
        .post(&path, &[("verdict", "fp")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let refused = stack
        .post(&format!("/alerts/{root}/detections/confirm"), &[])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(stack.audit_count().await, audits);
}
