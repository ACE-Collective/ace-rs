use crate::common::*;

fn fixture_event(id: i64, day: &str, name: &str) -> GuiEvent {
    GuiEvent {
        id,
        uuid: uuid::Uuid::from_u128(id as u128),
        creation_date: day.parse().expect("a date"),
        name: name.to_owned(),
        status: "OPEN".to_owned(),
        remediation: "not remediated".to_owned(),
        kind: "phish".to_owned(),
        vector: "corporate email".to_owned(),
        risk_level: "0".to_owned(),
        prevention_tool: "response team".to_owned(),
        campaign: None,
        comment: None,
        event_time: None,
        alert_time: None,
        ownership_time: None,
        disposition_time: None,
        contain_time: None,
        remediation_time: None,
        owner: None,
        malware: Vec::new(),
        disposition: "DELIVERY".to_owned(),
        alerts: Vec::new(),
        tags: Vec::new(),
        alert_tags: Vec::new(),
        created_at: chrono::Utc::now(),
    }
}

/// The view functions draw the open and closed events to choose, labelled as ace3 labels them, the
/// closed ones' Show more and First, a new event's fields and times, and with no alerts only those; the
/// answer says what was added and what was gone. Every value is escaped and nothing is inline.
#[test]
fn the_event_views_draw_the_choices_and_the_answer() {
    let alerts = vec![uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)];
    let open = [
        fixture_event(3, "2026-01-01", "older"),
        fixture_event(4, "2026-02-01", HOSTILE),
    ];
    let closed = [fixture_event(9, "2025-12-01", "closed one")];
    let view = add_view(
        alerts.clone(),
        &open,
        true,
        &closed,
        Some(9),
        true,
        "/?f=disposition:OPEN".to_owned(),
    );
    assert_eq!(view.open[0].id, 4, "newest first");
    let page = drawn_safely(&AddPage {
        layout: Layout::signed_out("n"),
        view,
    });
    assert!(page.contains("Add 2 alerts to an event"), "{page}");
    assert!(page.contains(&format!(
        "2026-02-01 - phish - corporate email - {HOSTILE_ESCAPED}"
    )));
    for id in &alerts {
        assert_eq!(
            page.matches(&format!(r#"name="alert" value="{id}""#))
                .count(),
            2,
            "in the add form and the Show more form"
        );
    }
    assert!(page.contains(r#"<input type="radio" name="event" value="4">"#));
    assert!(page.contains(r#"<input type="radio" name="event" value="9">"#));
    assert!(page.contains(r#"<input type="radio" name="event" value="NEW">"#));
    assert!(page.contains(r#"form="more-events" name="closed_after" value="9">Show more…"#));
    assert!(page.contains(r#"form="more-events" name="closed_after" value="">First"#));
    assert!(page.contains("More open events than these exist"));
    assert!(page.contains(r#"name="remediation_time""#));
    assert!(page.contains(r#"<input type="hidden" name="next" value="/?f=disposition:OPEN">"#));

    // Create Event: no alerts, no events to choose, a new one's fields
    let page = drawn_safely(&AddPage {
        layout: Layout::signed_out("n"),
        view: add_view(Vec::new(), &[], false, &[], None, false, "/".to_owned()),
    });
    assert!(page.contains("<h1>Create Event</h1>"), "{page}");
    assert!(page.contains(r#"<input type="hidden" name="event" value="NEW">"#));
    assert!(!page.contains(r#"type="radio""#));
    assert!(!page.contains("more-events"));

    // the answer
    let mut event = fixture_event(4, "2026-02-01", HOSTILE);
    event.alerts = Vec::new();
    let added = AddedToEvent {
        event,
        made: false,
        added: vec![alerts[0]],
        already: vec![alerts[1]],
        missing: vec![uuid::Uuid::from_u128(0xDEAD)],
    };
    let page = drawn_safely(&AddedPage {
        layout: Layout::signed_out("n"),
        view: added_view(&added, "/".to_owned()),
    });
    assert!(page.contains("Added to the event"), "{page}");
    assert!(page.contains(HOSTILE_ESCAPED));
    assert!(page.contains("1 alert added, 1 in it already"), "{page}");
    assert!(page.contains(&format!(r#"<a href="/alerts/{}">"#, alerts[0])));
    assert!(page.contains("1 of the ticked alerts no longer exist"));
    assert!(page.contains(&uuid::Uuid::from_u128(0xDEAD).to_string()));
}

/// A time as the add form sends it: a `datetime-local` value, with or without seconds, or ace3's form, in
/// UTC; empty is none.
#[test]
fn an_event_time_is_read_as_the_form_sends_it() {
    use ace_gui::events::form_time;
    let want: chrono::DateTime<chrono::Utc> = "2026-01-02T03:04:05Z".parse().expect("a time");
    assert_eq!(form_time("2026-01-02T03:04:05"), Ok(Some(want)));
    assert_eq!(form_time("2026-01-02 03:04:05"), Ok(Some(want)));
    assert_eq!(
        form_time("2026-01-02T03:04"),
        Ok(Some("2026-01-02T03:04:00Z".parse().expect("a time")))
    );
    assert_eq!(form_time("  "), Ok(None));
    assert!(form_time("yesterday").is_err());
    assert!(form_time("2026-13-01T00:00").is_err());
}

async fn alerts_in_event(stack: &Stack, event: i64) -> BTreeSet<uuid::Uuid> {
    sqlx::query_scalar("SELECT root_id FROM events.event_alerts WHERE event_id = $1")
        .bind(event)
        .fetch_all(stack.test_db.db().pool())
        .await
        .expect("reads")
        .into_iter()
        .collect()
}

/// Through the server: signed out goes to the login; the page and its post need `event:write`, and the
/// page `event:read` too; the alert list's form opens it with the ticked alerts; the closed events come a
/// page at a time; a post adds to an event, or makes one, in one audited write and says which alerts
/// were gone; Create Event makes one with none; and each refusal, a cross-site post among them, changes
/// nothing.
#[tokio::test]
async fn alerts_are_added_to_an_event_through_the_form() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let one = list_alert(&stack, "one", "2026-05-01T10:00:00Z", None).await;
    let two = list_alert(&stack, "two", "2026-05-02T10:00:00Z", None).await;
    let gone = uuid::Uuid::from_u128(0x6011E);
    let open = gui_event(&stack, HOSTILE, "2026-04-01", "OPEN").await;
    let mut closed = Vec::new();
    for day in 1..=17 {
        closed.push(
            gui_event(
                &stack,
                &format!("closed {day}"),
                &format!("2026-03-{day:02}"),
                "CLOSED",
            )
            .await,
        );
    }
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let post = |form: Vec<(&'static str, String)>| {
        let request = stack
            .http
            .post(format!("{}/events/add", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(&session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };
    let ticked = format!("/events/add?alert={one}&alert={two}&alert={gone}&next=%2F%3Fsize%3D10");

    // the alert list's bulk form opens it
    let list = get("/".to_owned()).await.text().await.expect("a page");
    assert!(
        list.contains(r#"<button type="submit" formaction="/events/add" formmethod="get">Add to Event</button>"#),
        "{list}"
    );

    // signed out
    let signed_out = stack.get(&ticked).send().await.expect("answered");
    assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);
    assert!(location(&signed_out).starts_with("/login?next=%2Fevents%2Fadd"));

    // without event:write, then without event:read, refused, and the post changes nothing
    let audit = stack.audit_count().await;
    assert_eq!(get(ticked.clone()).await.status(), StatusCode::FORBIDDEN);
    let refused = post(vec![
        ("event", open.to_string()),
        ("alert", one.to_string()),
    ])
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    grant_to(&stack, &alice, "event", "write").await;
    assert_eq!(get(ticked.clone()).await.status(), StatusCode::FORBIDDEN);
    grant_to(&stack, &alice, "event", "read").await;
    let audit = audit + 2;
    assert_eq!(stack.audit_count().await, audit, "only the grants' rows");
    assert!(alerts_in_event(&stack, open).await.is_empty());

    // the page: the open event, the newest 15 closed, Show more, and the ticked alerts
    let response = get(ticked.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(page.contains("Add 3 alerts to an event"), "{page}");
    assert!(page.contains(HOSTILE_ESCAPED));
    assert!(!page.contains(HOSTILE));
    assert!(page.contains(&format!(r#"value="{}"> 2026-03-17 - phish"#, closed[16])));
    assert!(page.contains(&format!(r#"value="{}"> 2026-03-03 - phish"#, closed[2])));
    assert!(!page.contains("2026-03-02 - phish"));
    assert!(page.contains(&format!(
        r#"name="closed_after" value="{}">Show more…"#,
        closed[2]
    )));
    assert!(page.contains(r#"<input type="hidden" name="next" value="/?size=10">"#));
    // the next page of closed events
    let more = get(format!("{ticked}&closed_after={}", closed[2]))
        .await
        .text()
        .await
        .expect("a page");
    assert!(more.contains("2026-03-02 - phish") && more.contains("2026-03-01 - phish"));
    assert!(!more.contains("2026-03-03 - phish"));
    assert!(!more.contains("Show more"));
    assert!(more.contains(r#"name="closed_after" value="">First"#));
    // a page asked for wrongly
    for bad in [
        "/events/add?alert=x".to_owned(),
        "/events/add?alert=1&closed_after=nope".to_owned(),
        format!(
            "/events/add?{}",
            (0..=ace_gui::list::MAX_BULK)
                .map(|_| format!("alert={one}"))
                .collect::<Vec<_>>()
                .join("&")
        ),
    ] {
        assert_eq!(get(bad).await.status(), StatusCode::BAD_REQUEST);
    }

    // adding to the open event: one row, the gone alert said
    let alerts = |ids: &[uuid::Uuid]| {
        ids.iter()
            .map(|id| ("alert", id.to_string()))
            .collect::<Vec<_>>()
    };
    let mut form = vec![
        ("event", open.to_string()),
        ("next", "/?size=10".to_owned()),
    ];
    form.extend(alerts(&[one, gone]));
    let response = post(form).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(!page.contains(HOSTILE));
    assert!(page.contains("Added to the event"), "{page}");
    assert!(page.contains("1 alert added"), "{page}");
    assert!(
        page.contains("1 of the ticked alerts no longer exist"),
        "{page}"
    );
    assert!(page.contains(&gone.to_string()));
    assert!(page.contains(r#"<a href="/?size=10">Back</a>"#));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "add_to_event");
    assert_eq!(alerts_in_event(&stack, open).await, BTreeSet::from([one]));

    // a new event, dated by its oldest alert, with its comment and times
    let mut form = vec![
        ("event", "NEW".to_owned()),
        ("name", " <i>new</i> ".to_owned()),
        ("comment", "seen twice".to_owned()),
        ("event_time", "2026-05-01T09:00".to_owned()),
        ("alert_time", "2026-05-01T10:00:00".to_owned()),
        ("ownership_time", String::new()),
    ];
    form.extend(alerts(&[two, one]));
    let response = post(form).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(page.contains("Made the event"), "{page}");
    assert!(
        page.contains("2026-05-01 - phish - corporate email - &#60;i&#62;new&#60;/i&#62;"),
        "{page}"
    );
    assert_eq!(stack.audit_count().await, audit + 2);
    let (made, comment, event_time): (i64, Option<String>, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT id, comment, event_time FROM events.events WHERE name = '<i>new</i>'",
        )
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("made");
    assert_eq!(comment.as_deref(), Some("seen twice"));
    assert_eq!(
        event_time,
        Some("2026-05-01T09:00:00Z".parse().expect("a time"))
    );
    assert_eq!(
        alerts_in_event(&stack, made).await,
        BTreeSet::from([one, two])
    );

    // Create Event: the page with no alerts, and a post that makes one with none
    let create = get("/events/add".to_owned()).await;
    assert_eq!(create.status(), StatusCode::OK);
    let page = create.text().await.expect("a page");
    assert!(page.contains("<h1>Create Event</h1>"), "{page}");
    let response = post(vec![
        ("event", "NEW".to_owned()),
        ("name", "empty".to_owned()),
    ])
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .text()
            .await
            .expect("a page")
            .contains("0 alerts added")
    );
    assert_eq!(stack.audit_count().await, audit + 3);

    // refusals change nothing
    let audit = stack.audit_count().await;
    let refusals: Vec<(Vec<(&'static str, String)>, StatusCode)> = vec![
        (vec![("alert", one.to_string())], StatusCode::BAD_REQUEST),
        (vec![("event", "nope".to_owned())], StatusCode::BAD_REQUEST),
        (vec![("event", "new".to_owned())], StatusCode::BAD_REQUEST),
        (vec![("event", "-1".to_owned())], StatusCode::BAD_REQUEST),
        (vec![("event", "".to_owned())], StatusCode::BAD_REQUEST),
        (
            vec![("event", "NEW".to_owned()), ("name", "  ".to_owned())],
            StatusCode::BAD_REQUEST,
        ),
        (
            vec![
                ("event", "NEW".to_owned()),
                ("name", "bad times".to_owned()),
                ("event_time", "2026-05-02T00:00".to_owned()),
                ("contain_time", "2026-05-01T00:00".to_owned()),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            vec![
                ("event", "NEW".to_owned()),
                ("name", "x".to_owned()),
                ("event_time", "soon".to_owned()),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            vec![
                ("event", "NEW".to_owned()),
                ("name", "x".to_owned()),
                ("alert", "x".to_owned()),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            vec![("event", i64::MAX.to_string()), ("alert", one.to_string())],
            StatusCode::NOT_FOUND,
        ),
    ];
    for (form, status) in refusals {
        let response = post(form.clone()).await;
        assert_eq!(response.status(), status, "{form:?}");
        if form.iter().any(|(_, v)| v == "bad times") {
            assert!(
                response
                    .text()
                    .await
                    .expect("a page")
                    .contains("out of order")
            );
        }
    }
    let cross = stack
        .http
        .post(format!("{}/events/add", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[
            ("event", "NEW"),
            ("name", "cross-site"),
            ("alert", &two.to_string()),
        ])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit);
    assert_eq!(
        sqlx_count(&stack.test_db, "SELECT count(*) FROM events.events").await,
        20,
        "18 made by SQL, the new one and the empty one"
    );
}

fn event_value(id: i32, value: &str) -> EventValue {
    EventValue {
        id,
        value: value.to_owned(),
    }
}

/// A fixture event full of hostile text: its name, comment, tags, campaign, malware and threat types, its
/// owner's name and its alert's title and tags.
fn hostile_event() -> GuiEvent {
    let mut event = fixture_event(7, "2026-03-04", HOSTILE);
    event.comment = Some(HOSTILE.to_owned());
    event.tags = vec![HOSTILE.to_owned()];
    event.campaign = Some(HOSTILE.to_owned());
    event.kind = HOSTILE.to_owned();
    event.alert_time = Some("2026-03-04T05:06:07Z".parse().expect("a time"));
    event.owner = Some(EventOwner {
        id: ace_service::UserId(uuid::Uuid::from_u128(0xA1)),
        username: "alice".to_owned(),
        display_name: Some(HOSTILE.to_owned()),
    });
    event.malware = vec![EventMalware {
        id: 1,
        name: HOSTILE.to_owned(),
        threat_types: vec!["rat".to_owned(), HOSTILE.to_owned()],
    }];
    event.disposition = "DAMAGE".to_owned();
    event.alerts = vec![
        EventAlert {
            id: uuid::Uuid::from_u128(0xA),
            title: HOSTILE.to_owned(),
            alerted_at: Some("2026-03-04T01:02:03Z".parse().expect("a time")),
            disposition: Some("DAMAGE".to_owned()),
            dispositioned_at: None,
            dispositioned_by: None,
            added_at: chrono::Utc::now(),
            analysis: AnalysisState::Complete,
            tags: vec![HOSTILE.to_owned()],
        },
        EventAlert {
            id: uuid::Uuid::from_u128(0xB),
            title: "second".to_owned(),
            alerted_at: None,
            disposition: None,
            dispositioned_at: None,
            dispositioned_by: None,
            added_at: chrono::Utc::now(),
            analysis: AnalysisState::Running,
            tags: Vec::new(),
        },
    ];
    event
}

fn fixture_choices() -> EventChoices {
    EventChoices {
        statuses: vec![event_value(2, "CLOSED"), event_value(1, "OPEN")],
        types: vec![event_value(1, "phish"), event_value(2, HOSTILE)],
        vectors: vec![event_value(1, "corporate email")],
        prevention_tools: vec![event_value(1, "response team")],
        risk_levels: vec![event_value(4, "0"), event_value(1, "1")],
        owners: vec![EventOwnerChoice {
            id: ace_service::UserId(uuid::Uuid::from_u128(0xA1)),
            username: "alice".to_owned(),
            display_name: Some(HOSTILE.to_owned()),
        }],
        malware: vec![event_value(1, HOSTILE)],
        campaigns: vec![event_value(3, "APT-x")],
        tags: vec![HOSTILE.to_owned(), "kit".to_owned()],
    }
}

/// The view functions: the list draws ace3's columns with the event's alerts linked, its sort links and
/// arrows, its filters' form with what's chosen, First and Next, Export and Create Event; the event's
/// page its details, times, malware, threat types, alerts with their state, the still-analyzing note
/// and Close Event; and the close confirm. Every value is escaped and nothing is inline.
#[test]
fn the_event_list_and_page_views_draw_ace3_s_columns() {
    let event = hostile_event();
    let pairs = |text: &str| -> Vec<(String, String)> {
        serde_urlencoded::from_str(text).expect("a query")
    };
    let query = EventListQuery::parse(&pairs(
        "filtered=1&status=OPEN&owner=None&type=phish&malware=1&tag=kit&sort=risk_level&dir=asc&after=x",
    ))
    .expect("parses");
    assert_eq!(query.query.sort, EventSort::RiskLevel);
    assert!(!query.query.descending);
    assert_eq!(query.query.filters.owners, [EventOwnerFilter::Nobody]);
    assert_eq!(query.query.filters.kind.as_deref(), Some("phish"));
    let page = EventListPage {
        events: vec![event.clone()],
        next: Some("cursor".to_owned()),
        total: 7,
    };
    let html = drawn_safely(&EventListPageHtml {
        layout: Layout::signed_out("n"),
        view: event_list_view(
            Some(&page),
            &query,
            &fixture_choices(),
            None,
            true,
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(
        html.contains(&format!(
            r#"{HOSTILE_ESCAPED} - corporate email - <a href="/events/7">{HOSTILE_ESCAPED}</a>"#
        )),
        "{html}"
    );
    assert!(
        html.contains(r#"<a href="/events/7#alerts">2 alerts</a>"#),
        "{html}"
    );
    assert!(html.contains(r#"<input type="checkbox" form="export" name="id" value="7""#));
    assert!(html.contains(r#"<button type="submit" form="export">Export to CSV</button>"#));
    assert!(html.contains(r#"<a href="/events/add">Create Event</a>"#));
    assert!(html.contains("7 events."));
    assert!(html.contains(r#"<td><span class="badge disposition-danger">DAMAGE</span></td>"#));
    // the current sort turns around, another starts descending, and the filters go with each
    assert!(
        html.contains(r#"<a href="/events?filtered=1&#38;type=phish&#38;"#),
        "{html}"
    );
    assert!(html.contains("sort=risk_level\">Severity↑</a>"), "{html}");
    assert!(
        html.contains("sort=disposition\">Disposition</a>"),
        "{html}"
    );
    assert!(html.contains(r#">First</a>"#));
    assert!(
        html.contains(r#"after=cursor" rel="next">Next</a>"#),
        "{html}"
    );
    // the form, with what's chosen
    assert!(html.contains(r#"<option value="OPEN" selected>OPEN</option>"#));
    assert!(html.contains(r#"<option value="CLOSED">CLOSED</option>"#));
    assert!(html.contains(r#"<option value="None" selected>None</option>"#));
    assert!(html.contains(r#"<option value="phish" selected>phish</option>"#));
    assert!(html.contains(r#"<option value="ANY" selected>ANY</option>"#));
    assert!(html.contains(r#"<option value="kit" selected>kit</option>"#));
    assert!(html.contains(r#"name="malware" value="1" checked>"#));
    assert!(html.contains(r#"name="campaign" value="3">"#));
    assert!(html.contains(r#"<option value="ipv4">ipv4</option>"#));

    // a filter that can't be read: said, with the form and no rows; and without event:write, no Create
    let html = drawn_safely(&EventListPageHtml {
        layout: Layout::signed_out("n"),
        view: event_list_view(
            None,
            &EventListQuery::default(),
            &fixture_choices(),
            Some(HOSTILE.to_owned()),
            false,
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(html.contains(&format!("The filters couldn't be read: {HOSTILE_ESCAPED}")));
    assert!(html.contains("No events match."));
    assert!(!html.contains("Create Event"));
    assert!(!html.contains("rel=\"next\""));

    // the event's page
    let html = drawn_safely(&EventPageHtml {
        layout: Layout::signed_out("n"),
        view: event_view(
            &event,
            EventMay {
                write: true,
                disposition: true,
            },
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(
        html.contains(&format!("<h1>{HOSTILE_ESCAPED}</h1>")),
        "{html}"
    );
    assert!(html.contains(&format!("<strong>Description:</strong> {HOSTILE_ESCAPED}")));
    assert!(html.contains("<th>Alert Time (UTC)</th>"), "{html}");
    assert!(html.contains("2026-03-04 05:06:07"));
    assert!(html.contains("ALERTS ARE STILL ANALYZING!"));
    assert!(html.contains(r#"<a href="/events/7/close">Close Event</a>"#));
    assert!(html.contains(r#"<span class="badge">rat</span>"#));
    assert!(html.contains(&format!(
        r#"<a href="/alerts/{}">{HOSTILE_ESCAPED}</a>"#,
        uuid::Uuid::from_u128(0xA)
    )));
    assert!(html.contains("<td>Completed</td>") && html.contains("<td>Analyzing</td>"));
    assert!(html.contains("<td>OPEN</td>"), "an alert with none is open");
    assert!(html.contains(r#"<h2 id="alerts">Alerts</h2>"#));
    // closed, or without event:write: no Close Event; nothing running: no note
    let mut closed = event.clone();
    closed.status = "CLOSED".to_owned();
    for alert in &mut closed.alerts {
        alert.analysis = AnalysisState::Complete;
    }
    for (event, write) in [(&closed, true), (&event, false)] {
        let html = drawn_safely(&EventPageHtml {
            layout: Layout::signed_out("n"),
            view: event_view(
                event,
                EventMay {
                    write,
                    disposition: false,
                },
                &ace_service::Dispositions::ace3(),
            ),
        });
        assert!(!html.contains("Close Event"), "{html}");
    }
    let html = drawn_safely(&EventPageHtml {
        layout: Layout::signed_out("n"),
        view: event_view(
            &closed,
            EventMay {
                write: true,
                disposition: false,
            },
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(!html.contains("STILL ANALYZING"));

    // the confirm, and the confirm of one closed already
    let html = drawn_safely(&ClosePage {
        layout: Layout::signed_out("n"),
        view: close_view(&event),
    });
    assert!(
        html.contains(r#"<form method="post" action="/events/7/close""#),
        "{html}"
    );
    assert!(html.contains(&format!("Close 2026-03-04 - {HOSTILE_ESCAPED}")));
    let html = drawn_safely(&ClosePage {
        layout: Layout::signed_out("n"),
        view: close_view(&closed),
    });
    assert!(!html.contains("<form method=\"post\""));
    assert!(html.contains("closed already"));

    // a list URL that's hand-made wrongly
    for bad in [
        "sort=nope",
        "dir=up",
        "filtered=1&owner=bob",
        "filtered=1&malware=x",
        "filtered=1&campaign=1.5",
    ] {
        assert!(EventListQuery::parse(&pairs(bad)).is_err(), "{bad}");
    }
    // without the form's field it's ace3's opening list; with it, exactly what was chosen
    assert_eq!(
        EventListQuery::parse(&pairs(""))
            .expect("parses")
            .query
            .filters
            .statuses,
        ["OPEN"]
    );
    assert!(
        EventListQuery::parse(&pairs("filtered=1&type=ANY"))
            .expect("parses")
            .query
            .filters
            == ace_service::EventFilters::default()
    );
}

/// Through the server: signed out goes to the login; the list, an event's page and the export need
/// `event:read`, and Close Event `event:write`; the list filters, sorts and pages by its URL; a filter
/// that can't be read is said; an event is reached by its id or uuid; the export goes on to the API's;
/// and Close Event confirms, then closes in one audited write, from this site only, and each refusal
/// changes nothing.
#[tokio::test]
async fn the_event_list_and_an_event_s_page_through_the_server() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    let one = list_alert(&stack, HOSTILE, "2026-05-01T10:00:00Z", Some("DAMAGE")).await;
    let open = gui_event(&stack, HOSTILE, "2026-04-01", "OPEN").await;
    let closed = gui_event(&stack, "closed one", "2026-04-02", "CLOSED").await;
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(open)
        .bind(one)
        .execute(stack.test_db.db().pool())
        .await
        .expect("adds");
    // enough open events for a second page
    for n in 0..ace_gui::events::EVENTS_PAGE_SIZE {
        gui_event(&stack, &format!("filler {n:03}"), "2026-03-01", "OPEN").await;
    }
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let close = |id: i64, origin: &str| {
        let request = stack
            .http
            .post(format!("{}/events/{id}/close", stack.url))
            .header("origin", origin)
            .header("cookie", cookie(&session))
            .form(&[("x", "y")]);
        async move { request.send().await.expect("answered") }
    };

    // signed out
    for path in [
        "/events".to_owned(),
        format!("/events/{open}"),
        format!("/events/{open}/close"),
        format!("/events/export?id={open}"),
    ] {
        let response = stack.get(&path).send().await.expect("answered");
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(
            location(&response).starts_with("/login?next=%2Fevents"),
            "{path}"
        );
    }

    // without event:read: refused, and no link in the menu
    let audit = stack.audit_count().await;
    for path in [
        "/events".to_owned(),
        format!("/events/{open}"),
        format!("/events/export?id={open}"),
        format!("/events/{open}/close"),
    ] {
        assert_eq!(
            get(path.clone()).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let home = get("/preferences".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(!home.contains(r#"<a href="/events">Events</a>"#));
    assert_eq!(
        close(open, &stack.url).await.status(),
        StatusCode::FORBIDDEN
    );
    grant_to(&stack, &alice, "event", "read").await;
    let audit = audit + 1;
    assert_eq!(stack.audit_count().await, audit, "only the grant's row");
    let home = get("/preferences".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(home.contains(r#"<a href="/events">Events</a>"#), "{home}");

    // the list as ace3 opens it: the open events, newest first, a page of them, then the next
    let response = get("/events".to_owned()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(!page.contains(HOSTILE));
    assert!(page.contains("101 events."), "{page}");
    assert!(page.contains(&format!(
        r#"<a href="/events/{open}">{HOSTILE_ESCAPED}</a>"#
    )));
    assert!(page.contains(&format!(r#"<a href="/events/{open}#alerts">1 alert</a>"#)));
    assert!(!page.contains("closed one"));
    assert!(!page.contains("Create Event"), "no event:write");
    let next = page
        .split(r#"<a href=""#)
        .find_map(|tail| {
            let (href, rest) = tail.split_once('"')?;
            rest.starts_with(r#" rel="next">"#)
                .then(|| href.replace("&#38;", "&"))
        })
        .expect("a Next link");
    let second = get(next).await.text().await.expect("a page");
    assert!(second.contains("filler 000"), "{second}");
    assert!(
        !second.contains(&format!("/events/{open}\"")),
        "on the first page"
    );
    assert!(second.contains(">First</a>"));
    assert!(!second.contains(r#"rel="next""#));

    // filters and sorts by the URL
    let page = get("/events?filtered=1&status=CLOSED".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains("closed one") && page.contains("1 event."),
        "{page}"
    );
    let page = get("/events?filtered=1&disposition=DAMAGE&sort=date&dir=asc".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains("1 event.") && page.contains(&format!("/events/{open}\"")));
    let page = get(format!(
        "/events?filtered=1&observable_type=ANY&observable_value={}",
        "evil.example.com"
    ))
    .await
    .text()
    .await
    .expect("a page");
    assert!(
        page.contains("0 events."),
        "the fixture alert holds no observable"
    );
    // a filter that can't be read is said, with the form
    let response = get("/events?filtered=1&created=whenever".to_owned()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let page = response.text().await.expect("a page");
    assert!(page.contains("The filters couldn't be read"), "{page}");
    assert!(page.contains(r#"value="whenever""#));
    for bad in [
        "/events?sort=nope",
        "/events?dir=sideways",
        "/events?filtered=1&owner=bob",
        "/events?after=nope",
    ] {
        assert_eq!(
            get(bad.to_owned()).await.status(),
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }

    // an event's page, by id and by uuid
    let uuid: uuid::Uuid = sqlx::query_scalar("SELECT uuid FROM events.events WHERE id = $1")
        .bind(open)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads");
    for path in [format!("/events/{open}"), format!("/events/{uuid}")] {
        let response = get(path).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = response.text().await.expect("a page");
        assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
        assert!(!page.contains(HOSTILE));
        assert!(
            page.contains(&format!(r#"<a href="/alerts/{one}">{HOSTILE_ESCAPED}</a>"#)),
            "{page}"
        );
        assert!(page.contains(r#"<td><span class="badge disposition-warning">DAMAGE</span></td>"#));
        assert!(!page.contains("Close Event"), "no event:write");
    }
    assert_eq!(
        get(format!("/events/{}", i64::MAX)).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get("/events/nope".to_owned()).await.status(),
        StatusCode::BAD_REQUEST
    );

    // the export goes on to the API's, with the ticked ids
    let response = get(format!("/events/export?id={open}&id={closed}&id={open}")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        format!("/api/events/v1/events/export/csv?ids={open}%2C{closed}")
    );
    assert_eq!(
        get("/events/export".to_owned()).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get("/events/export?id=x".to_owned()).await.status(),
        StatusCode::BAD_REQUEST
    );
    let too_many = (0..=ace_service::MAX_EXPORT_EVENTS)
        .map(|n| format!("id={n}"))
        .collect::<Vec<_>>()
        .join("&");
    assert_eq!(
        get(format!("/events/export?{too_many}")).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // Close Event needs event:write
    assert_eq!(
        get(format!("/events/{open}/close")).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        close(open, &stack.url).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(stack.audit_count().await, audit);
    grant_to(&stack, &alice, "event", "write").await;
    let audit = audit + 1;
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains(&format!(
        r#"<a href="/events/{open}/close">Close Event</a>"#
    )));
    let list = get("/events".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(list.contains(r#"<a href="/events/add">Create Event</a>"#));
    let confirm = get(format!("/events/{open}/close")).await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let page = confirm.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(
        page.contains(&format!(r#"action="/events/{open}/close""#)),
        "{page}"
    );
    assert_eq!(
        get("/events/nope/close".to_owned()).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(format!("/events/{}/close", i64::MAX)).await.status(),
        StatusCode::NOT_FOUND
    );

    // from another site, refused; an unknown event, 404; neither changes anything
    assert_eq!(
        close(open, "https://evil.example").await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        close(i64::MAX, &stack.url).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(stack.audit_count().await, audit);
    let status = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT s.value FROM events.events e JOIN events.statuses s ON s.id = e.status_id
             WHERE e.id = $1",
        )
        .bind(open)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads")
    };
    assert_eq!(status().await, "OPEN");

    // closing: one audited write, back to the event's page, which has no Close Event now
    let response = close(open, &stack.url).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), format!("/events/{open}"));
    assert_eq!(status().await, "CLOSED");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "set_event_status");
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(!page.contains("Close Event</a>"));
    let page = get(format!("/events/{open}/close"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains("closed already"));
    // closing it again changes nothing
    assert_eq!(
        close(open, &stack.url).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(stack.audit_count().await, audit + 1);

    // the answer to an add links to the event's page
    let added = stack
        .http
        .post(format!("{}/events/add", stack.url))
        .header("origin", &stack.url)
        .header("cookie", cookie(&session))
        .form(&[("event", closed.to_string()), ("alert", one.to_string())])
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        added.contains(&format!(r#"<a href="/events/{closed}">"#)),
        "{added}"
    );
}

fn fixture_edit_choices() -> EventEditChoices {
    EventEditChoices {
        statuses: vec![
            event_value(2, "CLOSED"),
            event_value(3, "IGNORE"),
            event_value(1, "OPEN"),
        ],
        remediations: vec![event_value(1, "not remediated"), event_value(2, HOSTILE)],
        types: vec![event_value(1, "phish")],
        vectors: vec![event_value(1, "corporate email")],
        risk_levels: vec![event_value(4, "0")],
        prevention_tools: vec![event_value(1, "response team")],
        campaigns: vec![event_value(3, HOSTILE)],
        malware: vec![
            EventMalware {
                id: 1,
                name: HOSTILE.to_owned(),
                threat_types: vec!["rat".to_owned(), "wiper".to_owned()],
            },
            EventMalware {
                id: 2,
                name: "Plain".to_owned(),
                threat_types: Vec::new(),
            },
        ],
        threat_types: vec![
            ace_service::ThreatType {
                id: 6,
                name: "rat".to_owned(),
            },
            ace_service::ThreatType {
                id: 11,
                name: HOSTILE.to_owned(),
            },
        ],
        users: vec![EventOwnerChoice {
            id: ace_service::UserId(uuid::Uuid::from_u128(0xB0)),
            username: "bob".to_owned(),
            display_name: Some(HOSTILE.to_owned()),
        }],
    }
}

/// The view functions: the edit page draws ace3's fields with the event's values chosen, CLOSED only for
/// a closed event and the times only for one that isn't, each malware row with NEW, (none) and ace3's
/// labels, the Add slot, a disabled owner kept, and why a save was refused; the form reads back as the
/// edit it asks for; the event page offers Edit Event, Add Tag(s), Remove Alert(s) and Set Disposition
/// by what the viewer holds; the list its Edit links and Add Tag(s); and the tag answer. Every value is
/// escaped and nothing is inline.
#[test]
fn the_edit_views_draw_ace3_s_form() {
    let mut event = hostile_event();
    event.campaign = Some(HOSTILE.to_owned());
    let choices = fixture_edit_choices();
    let form = EditForm::of(&event);
    assert_eq!(form.version, event.edit_version());
    assert_eq!(
        form.malware.len(),
        2,
        "the event's malware and the Add slot"
    );
    let html = drawn_safely(&EventEditPage {
        layout: Layout::signed_out("n"),
        view: edit_view(&event, &choices, &form, Some(HOSTILE.to_owned())),
    });
    assert!(inline_free(&html.replace(HOSTILE_ESCAPED, "")), "{html}");
    assert!(
        html.contains(r#"<form method="post" action="/events/7/edit" class="edit-event">"#),
        "{html}"
    );
    assert!(html.contains(&format!(
        r#"<input type="hidden" name="version" value="{}">"#,
        event.edit_version()
    )));
    assert!(html.contains(&format!("The event wasn't saved: {HOSTILE_ESCAPED}")));
    assert!(html.contains(&format!(
        r#"maxlength="{}">{HOSTILE_ESCAPED}</textarea>"#,
        ace_service::MAX_EVENT_NAME_CHARS
    )));
    // ace3: an open event isn't offered CLOSED
    assert!(html.contains(r#"<option value="OPEN" selected>OPEN</option>"#));
    assert!(html.contains(r#"<option value="IGNORE">IGNORE</option>"#));
    assert!(!html.contains(r#"value="CLOSED""#), "{html}");
    // the event's type, not in the table, is kept as it is
    assert!(html.contains(&format!(
        r#"<option value="{HOSTILE_ESCAPED}" selected>{HOSTILE_ESCAPED}</option>"#
    )));
    // the owner: None, the enabled users, and the event's own, disabled, kept
    assert!(html.contains(r#"<option value="None">None</option>"#));
    assert!(html.contains(&format!(
        r#"<option value="{}">{HOSTILE_ESCAPED}</option>"#,
        uuid::Uuid::from_u128(0xB0)
    )));
    assert!(
        html.contains(&format!(
            r#"<option value="{}" selected>{HOSTILE_ESCAPED} (disabled)</option>"#,
            uuid::Uuid::from_u128(0xA1)
        )),
        "{html}"
    );
    // the campaign, chosen by its name
    assert!(html.contains(&format!(
        r#"<option value="3" selected>{HOSTILE_ESCAPED}</option>"#
    )));
    assert!(html.contains(r#"<option value="NEW">NEW</option>"#));
    // the times, as datetime-local values
    assert!(html.contains(
        r#"<input type="datetime-local" step="1" id="alert_time" name="alert_time" value="2026-03-04T05:06:07">"#
    ));
    // the event's malware row, chosen, labelled with its threat types; and the Add slot, NEW, open
    assert!(html.contains(&format!(
        r#"<option value="1" selected>{HOSTILE_ESCAPED}: rat, wiper</option>"#
    )));
    assert!(html.contains(r#"<option value="2">Plain</option>"#));
    assert!(html.contains(r#"<select id="malware_selection_1" name="malware_selection_1">"#));
    assert!(html.contains(r#"<option value="NEW" selected>NEW</option>"#));
    assert!(html.contains("<details open>"));
    assert!(html.contains(r#"name="threats_1" value="11">"#));
    assert!(
        html.contains(r#"<button type="submit" name="action" value="more">Add a threat</button>"#)
    );
    assert!(html.contains(r#"<button type="submit" name="action" value="save">Save</button>"#));

    // a closed event: CLOSED offered, and no times
    let mut closed = event.clone();
    closed.status = "CLOSED".to_owned();
    let html = drawn_safely(&EventEditPage {
        layout: Layout::signed_out("n"),
        view: edit_view(&closed, &choices, &EditForm::of(&closed), None),
    });
    assert!(html.contains(r#"<option value="CLOSED" selected>CLOSED</option>"#));
    assert!(!html.contains("datetime-local"));
    assert!(html.contains("The event is closed, so its times don't change."));
    assert!(!html.contains("wasn't saved"));

    // the form as sent reads back as the edit it asks for
    let sent =
        |text: &str| -> Vec<(String, String)> { serde_urlencoded::from_str(text).expect("a form") };
    let form = EditForm::parse(&sent(
        "version=v&event_name=n&event_status=OPEN&event_owner=None&event_remediation=r&event_type=t\
         &event_vector=v&event_risk_level=0&event_prevention=p&event_comment=c&campaign_id=NEW\
         &new_campaign=APT&event_time=2026-01-01T00:00&alert_time=\
         &malware_selection_2=NEW&mal_name_2=Fresh&threats_2=6&threats_2=11\
         &malware_selection_0=1&malware_selection_1=&malware_selection_3=NEW&mal_name_3=",
    ))
    .expect("parses");
    let edit = form.edit().expect("an edit");
    assert_eq!(edit.version, "v");
    assert_eq!(edit.owner, None);
    assert_eq!(
        edit.campaign,
        ace_service::CampaignChoice::New("APT".to_owned())
    );
    assert_eq!(
        edit.times.event_time,
        Some("2026-01-01T00:00:00Z".parse().expect("a time"))
    );
    assert_eq!(edit.times.alert_time, None, "empty keeps the stored one");
    assert_eq!(
        edit.malware,
        [
            ace_service::MalwareChoice::Existing(1),
            ace_service::MalwareChoice::New {
                name: "Fresh".to_owned(),
                threat_types: vec![6, 11],
            },
        ],
        "in their rows' order; (none) taken off and the untouched Add slot left out"
    );
    for bad in [
        "event_owner=bob",
        "campaign_id=x",
        "event_time=soon",
        "malware_selection_0=x",
        "malware_selection_0=NEW&mal_name_0=a&threats_0=x",
    ] {
        let form = EditForm::parse(&sent(bad)).expect("parses");
        assert!(form.edit().is_err(), "{bad}");
    }
    assert!(EditForm::parse(&sent("malware_selection_x=1")).is_err());
    let too_many = (0..=ace_service::MAX_EDIT_MALWARE + 1)
        .map(|n| format!("malware_selection_{n}=1"))
        .collect::<Vec<_>>()
        .join("&");
    assert!(EditForm::parse(&sent(&too_many)).is_err());

    // the event page: what the viewer holds decides what it offers
    let html = drawn_safely(&EventPageHtml {
        layout: Layout::signed_out("n"),
        view: event_view(
            &event,
            EventMay {
                write: true,
                disposition: true,
            },
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(
        html.contains(r#"<a href="/events/7/edit">Edit Event</a>"#),
        "{html}"
    );
    assert!(html.contains(r#"<form method="post" action="/events/7/tags" class="inline">"#));
    assert!(html.contains(
        r#"<button type="submit" formaction="/events/7/alerts/remove">Remove Alert(s)</button>"#
    ));
    assert!(html.contains(
        r#"<button type="submit" formaction="/alerts/disposition">Set Disposition</button>"#
    ));
    assert!(html.contains(r#"<input type="hidden" name="next" value="/events/7">"#));
    assert!(html.contains(&format!(
        r#"<input type="checkbox" form="event-alerts" name="alert" value="{}""#,
        uuid::Uuid::from_u128(0xA)
    )));
    assert!(html.contains(r#"<option value="FALSE_POSITIVE">FALSE_POSITIVE</option>"#));
    // alert:write only: Set Disposition and the boxes, nothing of event:write's
    let html = drawn_safely(&EventPageHtml {
        layout: Layout::signed_out("n"),
        view: event_view(
            &event,
            EventMay {
                write: false,
                disposition: true,
            },
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(html.contains("Set Disposition") && html.contains(r#"form="event-alerts""#));
    assert!(!html.contains("Remove Alert(s)") && !html.contains("Edit Event"));
    assert!(!html.contains("Add Tag(s)"));
    // neither: no form and no boxes
    let html = drawn_safely(&EventPageHtml {
        layout: Layout::signed_out("n"),
        view: event_view(
            &event,
            EventMay::default(),
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(!html.contains("event-alerts") && !html.contains("Set Disposition"));

    // the list: Edit links and Add Tag(s) of the ticked rows for event:write
    let page = EventListPage {
        events: vec![event.clone()],
        next: None,
        total: 1,
    };
    let query = EventListQuery::default();
    let html = drawn_safely(&EventListPageHtml {
        layout: Layout::signed_out("n"),
        view: event_list_view(
            Some(&page),
            &query,
            &fixture_choices(),
            None,
            true,
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(
        html.contains(r#"<a href="/events/7/edit" title="Edit Event">Edit</a>"#),
        "{html}"
    );
    assert!(html.contains(
        r#"<button type="submit" form="export" formmethod="post" formaction="/events/tags">Add Tag(s)</button>"#
    ));
    assert!(
        html.contains(
            r#"<input type="hidden" form="export" name="next" value="/events?filtered=1&#38;"#
        ),
        "{html}"
    );
    let html = drawn_safely(&EventListPageHtml {
        layout: Layout::signed_out("n"),
        view: event_list_view(
            Some(&page),
            &query,
            &fixture_choices(),
            None,
            false,
            &ace_service::Dispositions::ace3(),
        ),
    });
    assert!(!html.contains("/edit") && !html.contains("Add Tag(s)"));

    // the list's tag answer
    let html = drawn_safely(&TaggedPage {
        layout: Layout::signed_out("n"),
        view: TaggedView {
            tags: vec![HOSTILE.to_owned()],
            done: vec![(HOSTILE.to_owned(), "/events/7".to_owned())],
            failed: vec![(9, HOSTILE.to_owned())],
            next: "/events".to_owned(),
        },
    });
    assert!(inline_free(&html.replace(HOSTILE_ESCAPED, "")));
    assert!(html.contains("1 event tagged, 1 not."), "{html}");
    assert!(html.contains(&format!(r#"<a href="/events/7">{HOSTILE_ESCAPED}</a>"#)));
    assert!(html.contains(&format!("<li>9: {HOSTILE_ESCAPED}</li>")));
}

async fn event_uuid(stack: &Stack, id: i64) -> uuid::Uuid {
    sqlx::query_scalar("SELECT uuid FROM events.events WHERE id = $1")
        .bind(id)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads")
}

/// The edit form's fields that the page drew, as a browser would send them back: each input's and
/// textarea's value, each select's chosen option, and each ticked box.
fn drawn_form(page: &str) -> Vec<(String, String)> {
    let unescape = |text: &str| {
        text.replace("&#34;", "\"")
            .replace("&#39;", "'")
            .replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&#38;", "&")
    };
    let attr = |tag: &str, name: &str| {
        let key = format!(" {name}=\"");
        tag.find(&key).map(|at| {
            let rest = &tag[at + key.len()..];
            unescape(&rest[..rest.find('"').expect("closes")])
        })
    };
    let form = page
        .split(r#"class="edit-event">"#)
        .nth(1)
        .and_then(|rest| rest.split("</form>").next())
        .expect("the edit form");
    let mut fields = Vec::new();
    let mut select: Option<String> = None;
    for piece in form.split('<').skip(1) {
        let tag = piece.split('>').next().unwrap_or("");
        if tag.starts_with("select ") {
            select = attr(tag, "name");
        } else if tag.starts_with("/select") {
            select = None;
        } else if tag.starts_with("option ") && tag.ends_with(" selected") {
            if let (Some(name), Some(value)) = (&select, attr(tag, "value")) {
                fields.push((name.clone(), value));
            }
        } else if tag.starts_with("input ") {
            let checkbox = tag.contains(r#"type="checkbox""#);
            if checkbox && !tag.ends_with(" checked") {
                continue;
            }
            if let (Some(name), Some(value)) = (attr(tag, "name"), attr(tag, "value")) {
                fields.push((name, value));
            }
        } else if tag.starts_with("textarea ") {
            let text = piece.split_once('>').map_or("", |(_, text)| text);
            if let Some(name) = attr(tag, "name") {
                fields.push((name, unescape(text)));
            }
        }
    }
    fields
}

/// Through the server: signed out goes to the login; the edit, Remove Alert(s) and Add Tag(s) need
/// `event:write`, and Set Disposition `alert:write`; the edit page is the event as it is, Add a threat
/// draws it again with one more row and writes nothing, and Save edits it in one audited write and goes
/// back to its page; a refusal the form can fix draws it again with what was typed; a save over another
/// one is a 409; the alerts are removed and dispositioned, and the event tagged, from its page and the
/// list; and each refusal, a cross-site post among them, changes nothing.
#[tokio::test]
async fn an_event_is_edited_through_the_server() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    let one = list_alert(&stack, HOSTILE, "2026-05-01T10:00:00Z", None).await;
    let two = list_alert(&stack, "two", "2026-05-02T10:00:00Z", None).await;
    let open = gui_event(&stack, HOSTILE, "2026-04-01", "OPEN").await;
    let other = gui_event(&stack, "other", "2026-04-02", "OPEN").await;
    for alert in [one, two] {
        sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
            .bind(open)
            .bind(alert)
            .execute(stack.test_db.db().pool())
            .await
            .expect("adds");
    }
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let post = |path: String, form: Vec<(String, String)>, origin: String| {
        let request = stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", origin)
            .header("cookie", cookie(&session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };
    let here = stack.url.clone();
    let pairs = |list: &[(&str, &str)]| {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<Vec<_>>()
    };
    let edit_path = format!("/events/{open}/edit");

    // signed out
    let response = stack.get(&edit_path).send().await.expect("answered");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(location(&response).starts_with("/login?next=%2Fevents%2F"));

    // without event:write: refused, and nothing changes
    grant_to(&stack, &alice, "event", "read").await;
    let audit = stack.audit_count().await;
    assert_eq!(get(edit_path.clone()).await.status(), StatusCode::FORBIDDEN);
    for (path, form) in [
        (edit_path.clone(), pairs(&[("event_name", "x")])),
        (
            format!("/events/{open}/alerts/remove"),
            pairs(&[("alert", &one.to_string())]),
        ),
        (format!("/events/{open}/tags"), pairs(&[("tag", "x")])),
        (
            "/events/tags".to_owned(),
            pairs(&[("tag", "x"), ("id", &open.to_string())]),
        ),
        (
            "/alerts/disposition".to_owned(),
            pairs(&[("alert", &one.to_string()), ("disposition", "DAMAGE")]),
        ),
    ] {
        assert_eq!(
            post(path.clone(), form, here.clone()).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(!page.contains("Edit Event") && !page.contains("event-alerts"));
    assert_eq!(stack.audit_count().await, audit);
    grant_to(&stack, &alice, "event", "write").await;
    let audit = audit + 1;

    // the event's page links the edit, and the list each row's
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains(&format!(r#"<a href="/events/{open}/edit">Edit Event</a>"#)));
    assert!(page.contains("Remove Alert(s)") && !page.contains("Set Disposition"));
    let list = get("/events".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(list.contains(&format!(
        r#"<a href="/events/{open}/edit" title="Edit Event">Edit</a>"#
    )));

    // the edit page: the event as it is
    let response = get(edit_path.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(!page.contains(HOSTILE));
    assert!(
        !page.contains(r#"value="CLOSED""#),
        "an open event isn't offered CLOSED"
    );
    let mut form = drawn_form(&page);
    assert!(
        form.iter().any(|(k, v)| k == "event_name" && v == HOSTILE),
        "{form:?}"
    );
    assert!(
        form.iter()
            .any(|(k, v)| k == "malware_selection_0" && v == "NEW")
    );
    assert_eq!(
        get(format!("/events/{}/edit", i64::MAX)).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get("/events/nope/edit".to_owned()).await.status(),
        StatusCode::BAD_REQUEST
    );

    // Add a threat: the form again as sent, one more row, and nothing written
    set(&mut form, "event_comment", "typed, not saved");
    set(&mut form, "mal_name_0", "Fresh");
    let rat = sqlx::query_scalar::<_, i32>("SELECT id FROM events.threat_types WHERE name = 'rat'")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("a type");
    form.push(("threats_0".to_owned(), rat.to_string()));
    let mut more = form.clone();
    more.push(("action".to_owned(), "more".to_owned()));
    let response = post(edit_path.clone(), more, here.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(page.contains(">typed, not saved</textarea>"), "{page}");
    assert!(page.contains(r#"name="mal_name_0" value="Fresh""#));
    assert!(page.contains(&format!(r#"name="threats_0" value="{rat}" checked>"#)));
    assert!(
        page.contains(r#"name="malware_selection_1""#),
        "a second row"
    );
    assert_eq!(stack.audit_count().await, audit);

    // a refusal the form can fix: drawn again with what was typed, and why
    let mut bad = form.clone();
    set(&mut bad, "event_time", "2026-05-02T00:00");
    set(&mut bad, "alert_time", "2026-05-01T00:00");
    let response = post(edit_path.clone(), bad, here.clone()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let page = response.text().await.expect("a page");
    assert!(
        page.contains("The event wasn't saved: one or more of the times is out of order"),
        "{page}"
    );
    assert!(page.contains(">typed, not saved</textarea>"));
    let mut bad = form.clone();
    set(&mut bad, "event_time", "whenever");
    let response = post(edit_path.clone(), bad, here.clone()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        response
            .text()
            .await
            .expect("a page")
            .contains("isn&#39;t a time")
    );
    let mut bad = form.clone();
    set(&mut bad, "event_status", "CLOSED");
    assert_eq!(
        post(edit_path.clone(), bad, here.clone()).await.status(),
        StatusCode::BAD_REQUEST
    );
    // from another site
    assert_eq!(
        post(
            edit_path.clone(),
            form.clone(),
            "https://evil.example".to_owned()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(stack.audit_count().await, audit);

    // Save: one audited write, back to the event's page
    set(&mut form, "event_name", "<b>renamed</b>");
    set(&mut form, "event_comment", "saved");
    set(&mut form, "campaign_id", "NEW");
    set(&mut form, "new_campaign", "APT-new");
    let mut save = form.clone();
    save.push(("action".to_owned(), "save".to_owned()));
    let response = post(edit_path.clone(), save.clone(), here.clone()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), format!("/events/{open}"));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "edit_event");
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains("<h1>&#60;b&#62;renamed&#60;/b&#62;</h1>"),
        "{page}"
    );
    assert!(page.contains("<td>APT-new</td>"));
    assert!(page.contains(r#"<span class="badge">Fresh</span>"#));
    assert!(page.contains(r#"<span class="badge">rat</span>"#));

    // the same form again was drawn from the old version: a conflict, and nothing written
    let response = post(edit_path.clone(), save, here.clone()).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(
        response
            .text()
            .await
            .expect("a page")
            .contains("open its edit again")
    );
    assert_eq!(stack.audit_count().await, audit + 1);
    let audit = audit + 1;

    // Add Tag(s) on the event's page, split on whitespace
    let response = post(
        format!("/events/{open}/tags"),
        pairs(&[("tag", " kit  <i>x</i> ")]),
        here.clone(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), format!("/events/{open}"));
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains(r#"<span class="badge">&#60;i&#62;x&#60;/i&#62;</span>"#));
    assert!(page.contains(r#"<span class="badge">kit</span>"#));
    assert_eq!(stack.audit_count().await, audit + 1);
    for form in [pairs(&[("tag", "  ")]), pairs(&[])] {
        assert_eq!(
            post(format!("/events/{open}/tags"), form, here.clone())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    // and on the list's ticked rows, each its own write; an event that isn't there is said
    let response = post(
        "/events/tags".to_owned(),
        pairs(&[
            ("tag", "bulk"),
            ("id", &open.to_string()),
            ("id", &other.to_string()),
            ("id", &i64::MAX.to_string()),
            ("next", "/events?filtered=1"),
        ]),
        here.clone(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page.replace(HOSTILE_ESCAPED, "")));
    assert!(page.contains("2 events tagged, 1 not."), "{page}");
    assert!(page.contains(&format!(r#"<a href="/events/{other}">"#)));
    assert!(page.contains(r#"<a href="/events?filtered=1">Back to the list</a>"#));
    assert_eq!(stack.audit_count().await, audit + 3);
    assert_eq!(
        post(
            "/events/tags".to_owned(),
            pairs(&[("tag", "x"), ("id", "nope")]),
            here.clone()
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let audit = audit + 3;

    // Remove Alert(s) of the ticked alerts, back to the page's alerts
    let response = post(
        format!("/events/{open}/alerts/remove"),
        pairs(&[
            ("alert", &two.to_string()),
            ("disposition", "DAMAGE"),
            ("next", "/x"),
        ]),
        here.clone(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), format!("/events/{open}#alerts"));
    assert_eq!(alerts_in_event(&stack, open).await, BTreeSet::from([one]));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "remove_alerts");
    for form in [pairs(&[]), pairs(&[("alert", "x")])] {
        assert_eq!(
            post(format!("/events/{open}/alerts/remove"), form, here.clone())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        post(
            format!("/events/{}/alerts/remove", i64::MAX),
            pairs(&[("alert", &one.to_string())]),
            here.clone()
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let audit = audit + 1;

    // Set Disposition, for alert:write: the alert list's route, back to the event's page
    grant_to(&stack, &alice, "alert", "write").await;
    let audit = audit + 1;
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains(
        r#"<button type="submit" formaction="/alerts/disposition">Set Disposition</button>"#
    ));
    let response = stack
        .confirm_disposition(
            &session,
            vec![
                ("alert", one.to_string()),
                ("disposition", "DAMAGE".to_owned()),
                ("next", format!("/events/{open}")),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("a page");
    assert!(page.contains("1 alert dispositioned"), "{page}");
    assert!(page.contains(&format!(r#"<a href="/events/{open}">"#)));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "disposition");
    let page = get(format!("/events/{open}"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains(r#"<td><span class="badge disposition-warning">DAMAGE</span></td>"#));

    // closed: the edit offers CLOSED and no times; by uuid too
    let uuid = event_uuid(&stack, open).await;
    let response = post(format!("/events/{open}/close"), pairs(&[]), here.clone()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let page = get(format!("/events/{uuid}/edit"))
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(r#"<option value="CLOSED" selected>CLOSED</option>"#),
        "{page}"
    );
    assert!(!page.contains("datetime-local"));
}
