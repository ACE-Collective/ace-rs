use crate::common::*;

pub(crate) async fn set_preference_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-set-preference", &[]).await;
    let target = (
        "user_preference".to_owned(),
        format!("{}/theme", actor_id(&me).0),
    );
    service
        .set_preference(&me, &theme(Theme::Dark))
        .await
        .expect("needs no grant");
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "set_preference".to_owned(),
            target: target.clone(),
            before: None,
            after: Some(json!({"value": {"mode": "dark"}})),
            details: json!({}),
        }
    );
    service
        .set_preference(&me, &theme(Theme::Halloween))
        .await
        .expect("sets");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "set_preference".to_owned(),
            target,
            before: Some(json!({"value": {"mode": "dark"}})),
            after: Some(json!({"value": {"mode": "halloween"}})),
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    service
        .set_preference(&me, &theme(Theme::Halloween))
        .await
        .expect("a no-op");
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn reset_preference_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-reset-preference", &[]).await;
    service
        .set_preference(&me, &theme(Theme::Jd))
        .await
        .expect("sets");
    let reset = service
        .reset_preference(&me, PreferenceKey::Theme)
        .await
        .expect("needs no grant");
    assert_eq!(reset.value, theme(Theme::System));
    assert!(reset.is_default);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "reset_preference".to_owned(),
            target: (
                "user_preference".to_owned(),
                format!("{}/theme", actor_id(&me).0)
            ),
            before: Some(json!({"value": {"mode": "jd"}})),
            after: None,
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    service
        .reset_preference(&me, PreferenceKey::Theme)
        .await
        .expect("a no-op");
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

/// A user without a stored value has the default; a value is checked by its key, as ace3's schema
/// checks it; a stored value this release can't read is the default again, with no failure; and only a
/// user has preferences, each their own.
#[tokio::test]
async fn preferences_are_a_user_s_own_and_checked_by_key() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = holding(&service, db, "alice", &[]).await;
    let bob = holding(&service, db, "bob", &[]).await;

    let defaults = service.preferences(&alice).await.expect("reads");
    assert_eq!(defaults.len(), PreferenceKey::ALL.len());
    assert_eq!(defaults[0].value, theme(Theme::System));
    assert!(defaults[0].is_default);
    assert_eq!(defaults[0].updated_at, None);
    assert_eq!(service.theme(&alice).await.expect("reads"), Theme::System);

    let set = service
        .set_preference(&alice, &theme(Theme::Dark))
        .await
        .expect("sets");
    assert!(!set.is_default);
    assert!(set.updated_at.is_some());
    assert_eq!(
        service
            .preference(&alice, PreferenceKey::Theme)
            .await
            .expect("reads"),
        set
    );
    assert_eq!(service.theme(&alice).await.expect("reads"), Theme::Dark);
    assert_eq!(
        service.theme(&bob).await.expect("reads"),
        Theme::System,
        "one user's preference isn't another's"
    );

    // ace3's ThemePreference: `mode` defaults to "system", and nothing else is allowed.
    let key = PreferenceKey::named("theme").expect("a key");
    assert_eq!(
        key.parse(json!({})).expect("a default"),
        theme(Theme::System)
    );
    assert_eq!(
        key.parse(json!({"mode": "halloween"})).expect("valid"),
        theme(Theme::Halloween)
    );
    for invalid in [
        json!({"mode": "neon"}),
        json!({"mode": "DARK"}),
        json!({"mode": "dark", "extra": 1}),
        json!("dark"),
        json!([]),
    ] {
        assert!(
            matches!(
                key.parse(invalid.clone()),
                Err(ServiceError::InvalidRequest(_))
            ),
            "{invalid}"
        );
    }
    assert_eq!(
        PreferenceKey::named("manage_columns"),
        Some(PreferenceKey::ManageColumns)
    );
    assert_eq!(PreferenceKey::named("search_columns"), None);
    assert_eq!(PreferenceKey::named("Theme"), None);

    // A row this release can't read, as after a theme is removed: the default, and a set replaces it.
    sqlx::query(
        "UPDATE service.user_preferences SET value = '{\"mode\": \"retired\"}' WHERE user_id = $1",
    )
    .bind(actor_id(&alice).0)
    .execute(db.pool())
    .await
    .expect("stales the row");
    let stale = service
        .preference(&alice, PreferenceKey::Theme)
        .await
        .expect("reads");
    assert_eq!(stale.value, theme(Theme::System));
    assert!(stale.is_default);
    assert!(stale.updated_at.is_some());
    assert_eq!(service.theme(&alice).await.expect("reads"), Theme::System);
    service
        .set_preference(&alice, &theme(Theme::Light))
        .await
        .expect("replaces it");
    let row = last_audit(db).await;
    assert_eq!(row.before, Some(json!({"unreadable": true})));
    assert_eq!(row.after, Some(json!({"value": {"mode": "light"}})));

    // A row under a key this release doesn't have isn't given.
    sqlx::query(
        "INSERT INTO service.user_preferences (user_id, key, value) VALUES ($1, 'retired', '{}')",
    )
    .bind(actor_id(&alice).0)
    .execute(db.pool())
    .await
    .expect("adds a row");
    let all = service.preferences(&alice).await.expect("reads");
    assert_eq!(all.len(), 5);
    assert_eq!(all[0].value, theme(Theme::Light));
    assert_eq!(all[1].value.key(), PreferenceKey::AlertSections);
    assert!(all[1].is_default);
    assert_eq!(all[2].value.key(), PreferenceKey::ManageColumns);
    assert!(all[2].is_default);
    assert_eq!(all[3].value.key(), PreferenceKey::AlertCommonalities);
    assert!(all[3].is_default);
    assert_eq!(all[4].value.key(), PreferenceKey::Workspace);
    assert!(all[4].is_default);

    // Only a user has preferences. A key, even one of the user's own holding everything, and a
    // component are refused, and change nothing; their pages have the default theme.
    let boss = admin(db).await;
    let key = service
        .create_api_key(
            &boss,
            "alice's",
            Some(actor_id(&alice)),
            &[pattern("*", "*")],
        )
        .await
        .expect("makes a key");
    let as_key = service
        .authenticate_api_key(key.token.expose())
        .await
        .expect("authenticates");
    let component = Actor::Internal {
        id: Component::new("bootstrap").expect("a name"),
    };
    let rows = preference_rows(db).await;
    for actor in [&as_key, &component] {
        assert!(matches!(
            service.preferences(actor).await,
            Err(ServiceError::PermissionDenied { .. })
        ));
        assert!(matches!(
            service.preference(actor, PreferenceKey::Theme).await,
            Err(ServiceError::PermissionDenied { .. })
        ));
        assert!(matches!(
            service.set_preference(actor, &theme(Theme::Dark)).await,
            Err(ServiceError::PermissionDenied { .. })
        ));
        assert!(matches!(
            service.reset_preference(actor, PreferenceKey::Theme).await,
            Err(ServiceError::PermissionDenied { .. })
        ));
        assert_eq!(
            service.theme(actor).await.expect("a default"),
            Theme::System
        );
    }
    assert_eq!(preference_rows(db).await, rows);

    // A user's preferences go with the user, as their grants do.
    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(actor_id(&bob).0)
        .execute(db.pool())
        .await
        .expect("deletes bob");
    service
        .set_preference(&alice, &theme(Theme::Jd))
        .await
        .expect("sets");
    sqlx::query("DELETE FROM service.api_keys WHERE owner_id = $1")
        .bind(actor_id(&alice).0)
        .execute(db.pool())
        .await
        .expect("deletes alice's key");
    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(actor_id(&alice).0)
        .execute(db.pool())
        .await
        .expect("deletes alice");
    assert_eq!(preference_rows(db).await, []);
}

/// The list's fixtures: four alerts and a root that isn't one, as (A, B, C, D).
/// Puts each alert in its queue.
async fn set_queues(db: &Db, queues: &[(Uuid, &str)]) {
    for (root, queue) in queues {
        sqlx::query("UPDATE analysis.roots SET queue = $2 WHERE id = $1")
            .bind(root)
            .bind(queue)
            .execute(db.pool())
            .await
            .expect("sets the queue");
    }
}

/// The Done check's service half: the list filters and pages through fixture alerts, each filter matching
/// what it says, inverted matching exactly the rest, and every order total and stable.
#[tokio::test]
async fn the_alert_list_filters_and_pages_through_fixture_alerts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (a, b, c, d) = list_fixtures(db).await;
    let all = sorted(vec![a, b, c, d]);
    // queues (PLAN.md 7.13): B is in triage, C in external, and the viewer works triage
    set_queues(db, &[(b, "triage"), (c, "external")]).await;
    sqlx::query("UPDATE service.users SET queue = 'triage' WHERE id = $1")
        .bind(Uuid::from_u128(0xAD))
        .execute(db.pool())
        .await
        .expect("sets the viewer's queue");
    // a root's own tags, such as a hunt's or a collector's (PLAN.md decision 54), are the alert's
    sqlx::query("UPDATE analysis.roots SET tags = '{intel.feed:news}' WHERE id = $1")
        .bind(d)
        .execute(db.pool())
        .await
        .expect("tags the root");

    // no filter: every alert, newest first, the tie between B and C broken by the id
    let (newest, total) = every_alert(&service, &actor, &AlertQuery::default(), 2).await;
    assert_eq!(total, 4);
    let (bc_first, bc_second) = if b > c { (b, c) } else { (c, b) };
    assert_eq!(newest, [d, bc_first, bc_second, a]);

    let cases: Vec<(Vec<FilterEntry>, Vec<Uuid>)> = vec![
        (vec![text("Disposition", false, &["OPEN"])], vec![a, d]),
        (vec![text("Disposition", true, &["OPEN"])], vec![b, c]),
        (
            vec![text("Disposition", false, &["FALSE_POSITIVE", "DELIVERY"])],
            vec![b, c],
        ),
        // two entries of one filter are merged, so they mean either
        (
            vec![
                text("Disposition", false, &["OPEN"]),
                text("Disposition", false, &["DELIVERY"]),
            ],
            vec![a, c, d],
        ),
        (vec![text("Disposition By", false, &["alice"])], vec![b]),
        (vec![text("Disposition By", false, &["None"])], vec![a, d]),
        (vec![text("Disposition By", true, &["None"])], vec![b, c]),
        (
            vec![text("Disposition By", true, &["alice"])],
            vec![a, c, d],
        ),
        (vec![text("Description", false, &["PHISH"])], vec![a]),
        (vec![text("Description", true, &["report"])], vec![a, b, d]),
        // %, _ and \ are themselves, not patterns
        (vec![text("Description", false, &["%"])], vec![b]),
        (vec![text("Description", false, &["_"])], vec![b]),
        (vec![text("Description", false, &[r"\"])], vec![b]),
        (vec![text("Description", false, &["f_s"])], vec![b]),
        (vec![text("Description", false, &["o%f"])], vec![]),
        (vec![pair(false, "fqdn", "evil.example.com")], vec![a]),
        (vec![pair(true, "fqdn", "evil.example.com")], vec![b, c, d]),
        (vec![pair(false, "Any", "10.0.0.1")], vec![b]),
        (
            vec![pair(false, "url", "https://evil.example.com/a,b:c")],
            vec![b],
        ),
        (
            vec![pair(false, "file", &FILE_SHA256.to_ascii_uppercase())],
            vec![d],
        ),
        (vec![text("Tag", false, &["phish*"])], vec![a, c]),
        (vec![text("Tag", false, &["phish"])], vec![a]),
        (vec![text("Tag", false, &["whois"])], vec![a]),
        (vec![text("Tag", true, &["phish*"])], vec![b, d]),
        (vec![text("Tag", false, &["intel.feed:*"])], vec![d]),
        (vec![text("Tag", true, &["intel.feed:news"])], vec![a, b, c]),
        (vec![text("Queue", false, &["triage"])], vec![b]),
        (
            vec![text("Queue", false, &["triage", "external"])],
            vec![b, c],
        ),
        (vec![text("Queue", false, &["default"])], vec![a, d]),
        (vec![text("Queue", true, &["default"])], vec![b, c]),
        (vec![text("Queue", false, &["$USER_QUEUE"])], vec![b]),
        (
            vec![text("Queue", false, &["$USER_QUEUE", "external"])],
            vec![b, c],
        ),
        (vec![text("Queue", false, &["nobody's"])], vec![]),
        (vec![text("Analysis", false, &["rdap_analyzer"])], vec![a]),
        (
            vec![text("Analysis", true, &["rdap_analyzer"])],
            vec![b, c, d],
        ),
        (
            vec![text("Detection Point", false, &[SIGNATURE_ONE])],
            vec![a],
        ),
        (
            vec![text(
                "Detection Point",
                false,
                &[&format!("{}:v1", SIGNATURE_ONE.to_ascii_lowercase())],
            )],
            vec![a],
        ),
        (
            vec![text(
                "Detection Point",
                false,
                &[&format!("{SIGNATURE_ONE}:v2")],
            )],
            vec![],
        ),
        (
            vec![text("Detection Point", false, &[SIGNATURE_TWO])],
            vec![c],
        ),
        (
            vec![text("Detection Point", true, &[SIGNATURE_ONE])],
            vec![b, c, d],
        ),
        (vec![text("Alert Date", false, &["-24h"])], vec![d]),
        (vec![text("Alert Date", true, &["-24h"])], vec![a, b, c]),
        (
            vec![text(
                "Alert Date",
                false,
                &["01-11-2026 00:00 - 01-11-2026 23:59"],
            )],
            vec![b, c],
        ),
        (
            vec![text(
                "Event Date",
                false,
                &["01-10-2026 08:00 - 01-10-2026 09:30"],
            )],
            vec![a],
        ),
        // an alert with no event time is in the inverse
        (
            vec![text(
                "Event Date",
                true,
                &["01-10-2026 08:00 - 01-10-2026 09:30"],
            )],
            vec![b, c, d],
        ),
        (
            vec![text(
                "Disposition Date",
                false,
                &["01-12-2026 00:00 - 01-12-2026 23:59"],
            )],
            vec![b],
        ),
        (
            vec![
                text("Disposition", false, &["OPEN"]),
                text("Alert Date", false, &["-24h"]),
            ],
            vec![d],
        ),
    ];
    for (filters, expected) in cases {
        let shown = format!("{filters:?}");
        assert_eq!(
            matching(&service, &actor, filters.clone()).await,
            sorted(expected.clone()),
            "{shown}"
        );
        // and an entry inverted is exactly the rest, when it's the only one
        if let [entry] = filters.as_slice() {
            let mut inverse = entry.clone();
            inverse.inverted = !inverse.inverted;
            let rest: Vec<Uuid> = all
                .iter()
                .copied()
                .filter(|id| !expected.contains(id))
                .collect();
            assert_eq!(
                matching(&service, &actor, vec![inverse]).await,
                rest,
                "the inverse of {shown}"
            );
        }
    }

    // every order, both ways, paged two at a time: total, with the id breaking ties
    let summaries = every_alert(&service, &actor, &AlertQuery::default(), 10)
        .await
        .0;
    assert_eq!(summaries.len(), 4);
    // each row has its queue, the list's Queue column
    let mut queues: Vec<(Uuid, String)> = service
        .alerts(&actor, &AlertQuery::default(), Some(10), None)
        .await
        .expect("lists")
        .alerts
        .into_iter()
        .map(|alert| (alert.id, alert.queue))
        .collect();
    queues.sort();
    let mut expected_queues = vec![
        (a, "default".to_owned()),
        (b, "triage".to_owned()),
        (c, "external".to_owned()),
        (d, "default".to_owned()),
    ];
    expected_queues.sort();
    assert_eq!(queues, expected_queues);
    assert_eq!(
        service.alert(&actor, b).await.expect("reads").summary.queue,
        "triage"
    );
    let titles: std::collections::HashMap<Uuid, (&str, &str)> = [
        (a, ("Phish from evil.example.com", "OPEN")),
        (b, (r"100% off_sale \ invoice", "FALSE_POSITIVE")),
        (c, ("Weekly report", "DELIVERY")),
        (d, (HOSTILE_TITLE, "OPEN")),
    ]
    .into_iter()
    .collect();
    for sort in AlertSort::ALL {
        for descending in [false, true] {
            let query = AlertQuery {
                sort: *sort,
                descending,
                ..AlertQuery::default()
            };
            let mut expected = all.clone();
            match sort {
                AlertSort::AlertDate => {
                    let at = |id: &Uuid| newest.iter().position(|n| n == id).expect("listed");
                    expected.sort_by_key(|id| std::cmp::Reverse(at(id)));
                }
                AlertSort::Description => {
                    expected.sort_by(|x, y| {
                        (titles[x].0.as_bytes(), x).cmp(&(titles[y].0.as_bytes(), y))
                    });
                }
                AlertSort::Disposition => {
                    expected.sort_by(|x, y| (titles[x].1, x).cmp(&(titles[y].1, y)));
                }
                // ace3's Queue order (PLAN.md 7.13): A and D in default, C in external, B in triage
                AlertSort::Queue => {
                    let queue = |id: &Uuid| match id {
                        id if *id == b => "triage",
                        id if *id == c => "external",
                        _ => "default",
                    };
                    expected.sort_by(|x, y| (queue(x), x).cmp(&(queue(y), y)));
                }
                // nobody owns these (PLAN.md 7.17), so the owner order is the tie-break's: the id.
                // `ownership_tests::the_alert_list_sorts_by_owner` has owners
                AlertSort::Owner => expected.sort(),
            }
            if descending {
                expected.reverse();
            }
            for limit in [1, 2, 3] {
                let (seen, total) = every_alert(&service, &actor, &query, limit).await;
                assert_eq!(total, 4);
                assert_eq!(
                    seen, expected,
                    "{sort:?}, descending {descending}, {limit} a page"
                );
            }
        }
    }

    // an alert that arrives while a client pages is on the first page, and never shifts a later one
    let query = AlertQuery::default();
    let first = service
        .alerts(&actor, &query, Some(2), None)
        .await
        .expect("lists");
    listed(
        &db.clone(),
        Fixture {
            title: "late",
            alerted: &Utc::now().to_rfc3339(),
            ..Fixture::default()
        },
    )
    .await;
    let rest = service
        .alerts(&actor, &query, Some(2), first.next.as_deref())
        .await
        .expect("lists");
    let paged: Vec<Uuid> = first
        .alerts
        .iter()
        .chain(&rest.alerts)
        .map(|alert| alert.id)
        .collect();
    assert_eq!(paged, newest, "each once, and none that arrived meanwhile");
    assert_eq!(rest.next, None);
    assert_eq!(rest.total, 5, "the count is of now");

    // a disposition order's cursor holds the disposition it was read with
    let by_disposition = AlertQuery {
        sort: AlertSort::Disposition,
        ..AlertQuery::default()
    };
    let page = service
        .alerts(&actor, &by_disposition, Some(1), None)
        .await
        .expect("lists");
    let cursor = page.next.expect("more");
    assert!(cursor.starts_with("disposition.desc."), "{cursor}");
    // a cursor of another order, or one that isn't one, is refused
    for (query, cursor) in [
        (&query, cursor.as_str()),
        (
            &by_disposition,
            "alert_date.desc.00000000-0000-0000-0000-000000000000",
        ),
        (&by_disposition, "disposition.desc.not-a-uuid.OPEN"),
        (
            &by_disposition,
            "disposition.desc.00000000-0000-0000-0000-000000000000.open",
        ),
        (&query, "nonsense"),
        (&query, &Uuid::nil().to_string()),
    ] {
        assert!(
            matches!(
                service.alerts(&actor, query, Some(1), Some(cursor)).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{cursor}"
        );
    }
    // past the end, an empty page still says how many match
    let last = service
        .alerts(&actor, &query, Some(1), Some(&a.to_string()))
        .await
        .expect("lists");
    assert_eq!((last.alerts.len(), last.next, last.total), (0, None, 5));

    // a queue order's cursor holds the queue its last alert was read in, whatever text a queue's name
    // has: one with dots and a space pages like any other. An alert moved to a later queue between two
    // pages is met again there, and the page still starts after the queue it was read in, hiding none
    let by_queue = AlertQuery {
        sort: AlertSort::Queue,
        descending: false,
        ..AlertQuery::default()
    };
    set_queues(db, &[(a, "night.shift 2.0"), (d, "night.shift 2.0")]).await;
    let page = service
        .alerts(&actor, &by_queue, Some(4), None)
        .await
        .expect("lists");
    let (ad_first, ad_second) = if a < d { (a, d) } else { (d, a) };
    assert_eq!(
        page.alerts[1..]
            .iter()
            .map(|alert| alert.id)
            .collect::<Vec<_>>(),
        [c, ad_first, ad_second],
        "default (the late one), external, night.shift 2.0 twice by id; triage is next"
    );
    let cursor = page.next.expect("more");
    assert_eq!(cursor, format!("queue.asc.{ad_second}.night.shift 2.0"));
    set_queues(db, &[(ad_second, "zebra")]).await;
    let rest = service
        .alerts(&actor, &by_queue, Some(4), Some(&cursor))
        .await
        .expect("the cursor's own queue, not the alert's new one");
    assert_eq!(
        rest.alerts
            .iter()
            .map(|alert| (alert.id, alert.queue.as_str()))
            .collect::<Vec<_>>(),
        [(b, "triage"), (ad_second, "zebra")]
    );
    assert_eq!(rest.next, None);
    for cursor in [
        // no queue, an empty one, one too long, one with a control character, another order's key
        format!("queue.asc.{a}"),
        format!("queue.asc.{a}."),
        format!("queue.asc.{a}.{}", "q".repeat(65)),
        format!("queue.asc.{a}.a\u{7}b"),
        format!("queue.desc.{a}.default"),
        "queue.asc.not-a-uuid.default".to_owned(),
    ] {
        assert!(
            matches!(
                service
                    .alerts(&actor, &by_queue, Some(1), Some(&cursor))
                    .await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{cursor:?}"
        );
    }
    // a hostile queue in a cursor is a bound value
    let hostile = format!("queue.asc.{a}.'; DROP TABLE analysis.roots; --");
    service
        .alerts(&actor, &by_queue, Some(1), Some(&hostile))
        .await
        .expect("a queue's name is any text");
    assert_eq!(
        root_count(db).await,
        6,
        "five alerts and the root that isn't one"
    );
}

/// Values are data: whatever text a filter holds reaches the query as a bound parameter, a pattern's
/// characters are themselves, and a value past the bounds or of the wrong shape is refused, saying why.
#[tokio::test]
async fn hostile_filter_values_are_refused_or_are_data() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (_, _, _, d) = list_fixtures(db).await;
    let roots = root_count(db).await;

    // a title holding SQL is found by its text, and the text runs nothing
    assert_eq!(
        matching(
            &service,
            &actor,
            vec![text("Description", false, &[HOSTILE_TITLE])]
        )
        .await,
        [d]
    );
    for value in [
        "' OR '1'='1",
        "%' OR 1=1 --",
        "\"; SELECT pg_sleep(10); --",
        "*' OR '1'='1",
        "$1",
        "' UNION SELECT id FROM service.users --",
        "ünïcödé ✓",
    ] {
        for name in ["Description", "Tag", "Disposition By", "Analysis"] {
            let filters = vec![text(name, false, &[value])];
            match service
                .alerts(
                    &actor,
                    &AlertQuery {
                        filters,
                        ..AlertQuery::default()
                    },
                    None,
                    None,
                )
                .await
            {
                Ok(page) => assert!(page.alerts.is_empty(), "{name} {value:?}"),
                // Analysis takes only a module's name
                Err(ServiceError::InvalidRequest(why)) => {
                    assert_eq!(name, "Analysis", "{why}");
                }
                Err(error) => panic!("{name} {value:?}: {error}"),
            }
        }
        assert!(
            matching(&service, &actor, vec![pair(false, "Any", value)])
                .await
                .is_empty()
        );
    }
    assert_eq!(root_count(db).await, roots, "nothing ran");

    let refused = |filters: Vec<FilterEntry>| {
        let service = service.clone();
        let actor = actor.clone();
        async move {
            match service
                .alerts(
                    &actor,
                    &AlertQuery {
                        filters,
                        ..AlertQuery::default()
                    },
                    None,
                    None,
                )
                .await
            {
                Err(ServiceError::InvalidRequest(why)) => why,
                other => panic!("not refused: {other:?}"),
            }
        }
    };
    let long = "x".repeat(filter_model::MAX_FILTER_VALUE_CHARS + 1);
    let many: Vec<String> = (0..=filter_model::MAX_FILTER_VALUES)
        .map(|n| n.to_string())
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for (filters, says) in [
        (
            vec![text("Description", false, &[&long])],
            "at most 256 characters",
        ),
        (
            vec![text("Description", false, &["a\0b"])],
            "control character",
        ),
        (
            vec![text("Description", false, &["line\nbreak"])],
            "control character",
        ),
        (vec![text("Description", false, &[""])], "can't be empty"),
        (vec![text("Description", false, &many)], "1 to 64 values"),
        (
            vec![FilterEntry::new("Description", false, vec![])],
            "1 to 64 values",
        ),
        (vec![text("Nope", false, &["x"])], "no filter named"),
        (vec![text("Queue", false, &["  "])], "a queue needs a name"),
        (
            vec![text("Queue", false, &[&"q".repeat(65)])],
            "longer than 64 characters",
        ),
        // ace3's Reviewed filter isn't here yet; Owner came with 7.17, and takes no empty name
        (
            vec![text("Reviewed", false, &["CORRECT"])],
            "no step in PLAN.md",
        ),
        (vec![text("Owner", false, &["  "])], "can't be empty"),
        (
            vec![text("Alert Date", false, &["yesterday"])],
            "isn't a date",
        ),
        (vec![text("Alert Date", false, &["-7dd"])], "isn't a date"),
        (
            vec![text("Detection Point", false, &["not-a-uuid"])],
            "signature uuid",
        ),
        (
            vec![text(
                "Detection Point",
                false,
                &[&format!("{SIGNATURE_TWO}:")],
            )],
            "empty version",
        ),
        (
            vec![text("Disposition", false, &["open"])],
            "isn't a disposition",
        ),
        (
            vec![text("Analysis", false, &["Rdap Analyzer"])],
            "module's name",
        ),
        (vec![pair(false, "no_such_type", "x")], "Observable"),
        (vec![pair(false, "file", "not a sha256")], "sha256"),
        (
            vec![text("Observable", false, &["x"])],
            "[type, value] pair",
        ),
        (
            vec![FilterEntry::new(
                "Description",
                false,
                vec![FilterValue::Pair("a".to_owned(), "b".to_owned())],
            )],
            "not a pair",
        ),
    ] {
        let why = refused(filters.clone()).await;
        assert!(why.contains(says), "{filters:?}: {why}");
    }
    let too_many: Vec<FilterEntry> = (0..=filter_model::MAX_FILTER_ENTRIES)
        .map(|n| text("Description", n % 2 == 0, &[&n.to_string()]))
        .chain((0..filter_model::MAX_FILTER_ENTRIES).map(|n| text("Tag", false, &[&n.to_string()])))
        .collect();
    // merged, they're four entries, so that's allowed: a list is bounded once merged
    assert!(matching(&service, &actor, too_many).await.is_empty());
    let names = ["Description", "Tag", "Disposition By", "Analysis"];
    let wide: Vec<FilterEntry> = (0..=filter_model::MAX_FILTER_ENTRIES)
        .map(|n| text(names[n % 4], n % 8 >= 4, &["x"]))
        .collect();
    assert_eq!(
        filter_model::check(FilterScreen::Alerts, &wide)
            .expect("merges")
            .len(),
        8
    );
}

/// ace3's share-link encoding: `[!]<slug>:<v1>,<v2>`, with `:`, `,` and `%` percent-encoded in a value and
/// an observable's type colon literal, ace3's own examples among them.
#[test]
fn share_links_encode_and_decode_as_ace3_s_do() {
    let screen = FilterScreen::Alerts;
    let filters = vec![
        text("Disposition", false, &["OPEN", "FALSE_POSITIVE"]),
        text("Tag", true, &["whitelisted"]),
        text("Alert Date", false, &["-7d"]),
        pair(false, "url", "https://evil.com/a,b"),
        text("Description", false, &["50% off: now"]),
    ];
    let f = filter_model::encode(screen, &filters).expect("encodes");
    assert_eq!(
        f,
        [
            "disposition:OPEN,FALSE_POSITIVE",
            "!tag:whitelisted",
            "alert_date:-7d",
            "observable:url:https%3A%2F%2Fevil.com%2Fa%2Cb",
            "description:50%25%20off%3A%20now",
        ]
    );
    let (decoded, warnings) = filter_model::decode(screen, &f, true).expect("decodes");
    assert_eq!(decoded, filters);
    assert!(warnings.is_empty());

    // ace3's examples, as a wiki holds them
    let (decoded, _) = filter_model::decode(
        screen,
        &[
            "!tag:whitelisted".to_owned(),
            "observable:email_address:a%40b.example".to_owned(),
        ],
        true,
    )
    .expect("decodes");
    assert_eq!(
        decoded,
        [
            text("Tag", true, &["whitelisted"]),
            pair(false, "email_address", "a@b.example")
        ]
    );

    // a filter this list doesn't have is left out, saying why, unless the caller is strict
    let old = ["reviewed:CORRECT".to_owned(), "disposition:OPEN".to_owned()];
    let (decoded, warnings) = filter_model::decode(screen, &old, false).expect("decodes");
    assert_eq!(decoded, [text("Disposition", false, &["OPEN"])]);
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].contains("the Reviewed filter isn't here yet: a disposition has no review yet"),
        "{warnings:?}"
    );
    // the Queue filter came with 7.13, `$USER_QUEUE` and all
    let (decoded, warnings) =
        filter_model::decode(screen, &["queue:$USER_QUEUE,triage".to_owned()], true)
            .expect("decodes");
    assert_eq!(decoded, [text("Queue", false, &["$USER_QUEUE", "triage"])]);
    assert!(warnings.is_empty());
    assert!(filter_model::decode(screen, &old, true).is_err());
    assert!(
        filter_model::decode(screen, &["nonsense:x".to_owned()], false)
            .expect("decodes")
            .1[0]
            .contains("no filter")
    );

    // a malformed one is refused either way: showing more than its author meant isn't safe
    for broken in [
        "disposition",
        ":x",
        "tag:a,,b",
        "tag:",
        "observable:no-colon",
        "disposition:open",
    ] {
        assert!(
            filter_model::decode(screen, &[broken.to_owned()], false).is_err(),
            "{broken}"
        );
    }
    // the detection points screen has its own slugs
    let (decoded, _) = filter_model::decode(
        FilterScreen::DetectionPoints,
        &[
            format!("signature:{SIGNATURE_ONE}:abc"),
            "family:YARA".to_owned(),
        ],
        true,
    )
    .expect("decodes");
    assert_eq!(
        decoded,
        [
            text(
                "Signature",
                false,
                &[&format!("{}:abc", SIGNATURE_ONE.to_ascii_lowercase())]
            ),
            text("Family", false, &["yara"]),
        ]
    );
}

/// ace3's date range values: relative tokens resolved in the viewer's timezone at the moment of the read,
/// snaps toward the past, `@w` the Sunday before, and absolute endpoints as that zone's wall clock.
#[test]
fn date_ranges_resolve_as_ace3_s_do() {
    let at = |text: &str| -> chrono::DateTime<Utc> { text.parse().expect("a time") };
    // a Sunday, the morning New York moves to summer time
    let now = at("2026-03-08T12:00:00Z");
    let york: chrono_tz::Tz = "America/New_York".parse().expect("a zone");
    let window = |value: &str, tz| filter_model::date_window(value, now, tz).expect(value);
    assert_eq!(window("-7d", york), (at("2026-03-01T12:00:00Z"), now));
    assert_eq!(window("-7d - now", york), (at("2026-03-01T12:00:00Z"), now));
    assert_eq!(window("now", york), (now, now));
    assert_eq!(window("+1d", york), (now, at("2026-03-09T12:00:00Z")));
    assert_eq!(window("-8h30m", york), (at("2026-03-08T03:30:00Z"), now));
    assert_eq!(window("-1d 12h", york), (at("2026-03-07T00:00:00Z"), now));
    assert_eq!(window("-1Y", york), (at("2025-03-08T12:00:00Z"), now));
    // midnight on the change is still winter time, five hours behind
    assert_eq!(window("@d", york), (at("2026-03-08T05:00:00Z"), now));
    assert_eq!(window("now@d", york), (at("2026-03-08T05:00:00Z"), now));
    assert_eq!(window("-1d@d", york), (at("2026-03-07T05:00:00Z"), now));
    assert_eq!(window("@w", york), (at("2026-03-08T05:00:00Z"), now));
    assert_eq!(window("-1d@w", york), (at("2026-03-01T05:00:00Z"), now));
    assert_eq!(window("@mon", york), (at("2026-03-01T05:00:00Z"), now));
    assert_eq!(window("@y", york), (at("2026-01-01T05:00:00Z"), now));
    assert_eq!(window("@h", chrono_tz::Tz::UTC), (now, now));
    assert_eq!(
        window("@d", chrono_tz::Tz::UTC),
        (at("2026-03-08T00:00:00Z"), now)
    );
    assert_eq!(
        window("-1d@d - @d", york),
        (at("2026-03-07T05:00:00Z"), at("2026-03-08T05:00:00Z"))
    );
    // absolute endpoints are the zone's wall clock; 02:30 doesn't happen there that day
    assert_eq!(
        window("03-07-2026 08:00 - 03-08-2026 02:30", york),
        (at("2026-03-07T13:00:00Z"), at("2026-03-08T07:30:00Z"))
    );
    assert_eq!(
        window("-7d - 03-08-2026 08:00", chrono_tz::Tz::UTC),
        (at("2026-03-01T12:00:00Z"), at("2026-03-08T08:00:00Z"))
    );
    // 01:30 on the first Sunday of November happens twice in New York: the later, as pytz takes it
    assert_eq!(
        window("11-01-2026 01:30 - 11-01-2026 01:30", york).0,
        at("2026-11-01T06:30:00Z")
    );
    for bad in [
        "",
        "7d",
        "-7dd",
        "-d",
        "-",
        "@",
        "@x",
        "now@",
        "tomorrow",
        "-7d - now - 1d",
        "13-40-2026 00:00",
        "-9999999999y",
        "- 7d",
    ] {
        assert!(
            filter_model::date_window(bad, now, york).is_err(),
            "{bad:?}"
        );
    }
}

/// 5.6's detection points with 5.10's filters, `changed_since` and the count an export checks first.
#[tokio::test]
async fn detection_points_filter_and_count() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (a, _, c, _) = list_fixtures(db).await;
    // the alert's queue (PLAN.md 7.13): C is in external, and the viewer's queue is the default
    set_queues(db, &[(c, "external")]).await;
    let ids = |page: ace_service::DetectionPointPage| {
        page.detections.iter().map(|d| d.alert).collect::<Vec<_>>()
    };
    let filtered = |filters: Vec<FilterEntry>| DetectionPointFilter {
        filters,
        ..DetectionPointFilter::default()
    };
    for (filters, expected) in [
        (vec![], vec![a, c]),
        (vec![text("Signature", false, &[SIGNATURE_ONE])], vec![a]),
        (
            vec![text("Signature", false, &[&format!("{SIGNATURE_ONE}:v1")])],
            vec![a],
        ),
        (
            vec![text("Signature", false, &[&format!("{SIGNATURE_ONE}:v9")])],
            vec![],
        ),
        (vec![text("Signature", true, &[SIGNATURE_ONE])], vec![c]),
        (vec![text("Family", false, &["YARA"])], vec![a, c]),
        (vec![text("Family", true, &["yara"])], vec![]),
        (
            vec![text(
                "Alert Date",
                false,
                &["01-11-2026 00:00 - 01-12-2026 00:00"],
            )],
            vec![c],
        ),
        (vec![text("Queue", false, &["external"])], vec![c]),
        (vec![text("Queue", true, &["external"])], vec![a]),
        (vec![text("Queue", false, &["$USER_QUEUE"])], vec![a]),
    ] {
        let filter = filtered(filters.clone());
        let page = service
            .detection_points(&actor, &filter, None, None)
            .await
            .expect("lists");
        assert_eq!(ids(page), expected, "{filters:?}");
        assert_eq!(
            service
                .detection_point_count(&actor, &filter, 100)
                .await
                .expect("counts"),
            expected.len() as i64
        );
    }
    // the count stops one past its cap
    assert_eq!(
        service
            .detection_point_count(&actor, &DetectionPointFilter::default(), 0)
            .await
            .expect("counts"),
        1
    );
    // changed_since: a detection made, or whose root became an alert, at or after the time
    let since = DetectionPointFilter {
        changed_since: Some(Utc::now() + chrono::Duration::hours(1)),
        ..DetectionPointFilter::default()
    };
    assert!(
        service
            .detection_points(&actor, &since, None, None)
            .await
            .expect("lists")
            .detections
            .is_empty()
    );
    let since = DetectionPointFilter {
        changed_since: Some(Utc::now() - chrono::Duration::hours(1)),
        ..DetectionPointFilter::default()
    };
    assert_eq!(
        ids(service
            .detection_points(&actor, &since, None, None)
            .await
            .expect("lists")),
        [a, c],
        "both were made in the last hour"
    );
    // a filter of the alert screen isn't this screen's
    assert!(matches!(
        service
            .detection_points(
                &actor,
                &filtered(vec![text("Tag", false, &["x"])]),
                None,
                None
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .detection_point_count(&actor, &filtered(vec![text("Queue", false, &[&"q".repeat(65)])]), 10)
            .await,
        Err(ServiceError::InvalidRequest(why)) if why.contains("longer than 64")
    ));
    let outsider = user(UserId(Uuid::from_u128(0xDE8)));
    exists(db, &Holder::User(UserId(Uuid::from_u128(0xDE8)))).await;
    assert!(matches!(
        service
            .detection_point_count(&outsider, &DetectionPointFilter::default(), 10)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

/// ace3's saved filters: a person's own on a screen, checked for it, named once, pinned in order, and
/// changed or deleted only by their owner.
#[tokio::test]
async fn saved_filters_are_their_owner_s() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = holding(&service, db, "saver-alice", &[("alert", "read")]).await;
    let bob = holding(&service, db, "saver-bob", &[("alert", "read")]).await;
    let open = vec![text("Disposition", false, &["OPEN"])];
    let first = service
        .create_saved_filter(
            &alice,
            FilterScreen::Alerts,
            &ace_service::NewSavedFilter {
                name: "Open".to_owned(),
                description: Some("<b>mine</b>".to_owned()),
                filters: vec![
                    text("Disposition", false, &["OPEN"]),
                    text("Disposition", false, &["OPEN"]),
                ],
                quick_filter: true,
                quick_filter_indicator: true,
            },
        )
        .await
        .expect("saves");
    assert_eq!(first.filters, open, "merged and canonical");
    assert_eq!(first.quick_filter_order, Some(0));
    assert_eq!(first.description.as_deref(), Some("<b>mine</b>"));
    let second = service
        .create_saved_filter(
            &alice,
            FilterScreen::Alerts,
            &ace_service::NewSavedFilter {
                quick_filter: true,
                ..new_filter("Phish", vec![text("Tag", false, &["phish*"])])
            },
        )
        .await
        .expect("saves");
    assert_eq!(second.quick_filter_order, Some(1));
    let third = service
        .create_saved_filter(
            &alice,
            FilterScreen::Alerts,
            &new_filter("A later one", open.clone()),
        )
        .await
        .expect("saves");
    assert_eq!(third.quick_filter_order, None);
    // the same name on another screen is another filter
    service
        .create_saved_filter(
            &alice,
            FilterScreen::DetectionPoints,
            &new_filter("Open", vec![text("Family", false, &["yara"])]),
        )
        .await
        .expect("saves");
    assert!(matches!(
        service
            .create_saved_filter(&alice, FilterScreen::Alerts, &new_filter("Open", open.clone()))
            .await,
        Err(ServiceError::FilterNameTaken(name)) if name == "Open"
    ));
    // bob may use the name: it's alice's
    service
        .create_saved_filter(
            &bob,
            FilterScreen::Alerts,
            &new_filter("Open", open.clone()),
        )
        .await
        .expect("saves");
    let names = |saved: Vec<ace_service::SavedFilter>| {
        saved
            .into_iter()
            .map(|filter| filter.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(
            service
                .saved_filters(&alice, FilterScreen::Alerts)
                .await
                .expect("lists")
        ),
        ["Open", "Phish", "A later one"],
        "quick filters first, in order, then by name"
    );
    // checked for the screen, and never empty
    for (screen, filters) in [
        (FilterScreen::Alerts, vec![]),
        (FilterScreen::Alerts, vec![text("Family", false, &["yara"])]),
        (
            FilterScreen::DetectionPoints,
            vec![text("Tag", false, &["x"])],
        ),
    ] {
        assert!(matches!(
            service
                .create_saved_filter(&alice, screen, &new_filter("x", filters))
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    for name in ["", "   ", &"n".repeat(256)] {
        assert!(matches!(
            service
                .create_saved_filter(
                    &alice,
                    FilterScreen::Alerts,
                    &new_filter(name, open.clone())
                )
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }

    // only the owner sees, changes or deletes one
    assert_eq!(
        service.saved_filter(&alice, first.id).await.expect("reads"),
        first
    );
    assert!(matches!(
        service.saved_filter(&bob, first.id).await,
        Err(ServiceError::NotFound(_))
    ));
    let rename = ace_service::SavedFilterChange {
        name: Some("Mine".to_owned()),
        ..ace_service::SavedFilterChange::default()
    };
    assert!(matches!(
        service.update_saved_filter(&bob, first.id, &rename).await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        service.delete_saved_filter(&bob, first.id).await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        service
            .update_saved_filter(&alice, Uuid::nil(), &rename)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .update_saved_filter(
                &alice,
                first.id,
                &ace_service::SavedFilterChange {
                    name: Some("Phish".to_owned()),
                    ..ace_service::SavedFilterChange::default()
                }
            )
            .await,
        Err(ServiceError::FilterNameTaken(_))
    ));
    // a change is checked for the row's own screen
    assert!(matches!(
        service
            .update_saved_filter(
                &alice,
                first.id,
                &ace_service::SavedFilterChange {
                    filters: Some(vec![text("Family", false, &["yara"])]),
                    ..ace_service::SavedFilterChange::default()
                }
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let renamed = service
        .update_saved_filter(&alice, first.id, &rename)
        .await
        .expect("renames");
    assert_eq!(renamed.name, "Mine");

    // the quick filters are the whole ordered list
    let quick = service
        .set_quick_filters(&alice, FilterScreen::Alerts, &[third.id, first.id])
        .await
        .expect("pins");
    assert_eq!(names(quick), ["A later one", "Mine", "Phish"]);
    let rows = audit_rows(db).await.len();
    service
        .set_quick_filters(&alice, FilterScreen::Alerts, &[third.id, first.id])
        .await
        .expect("pins");
    assert_eq!(
        audit_rows(db).await.len(),
        rows,
        "the same list again changes nothing"
    );
    for ids in [vec![Uuid::nil()], vec![first.id, first.id]] {
        assert!(matches!(
            service
                .set_quick_filters(&alice, FilterScreen::Alerts, &ids)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let bobs = service
        .saved_filters(&bob, FilterScreen::Alerts)
        .await
        .expect("lists");
    assert!(
        matches!(
            service
                .set_quick_filters(&alice, FilterScreen::Alerts, &[bobs[0].id])
                .await,
            Err(ServiceError::InvalidRequest(_))
        ),
        "bob's isn't alice's to pin"
    );

    // a person's: a key with no owner, or a component, has none
    let ownerless = Actor::ApiKey {
        id: ApiKeyId(Uuid::from_u128(0x5AF)),
        name: "ownerless".to_owned(),
        owner: None,
    };
    exists(db, &Holder::ApiKey(ApiKeyId(Uuid::from_u128(0x5AF)))).await;
    grant(
        db,
        &Holder::ApiKey(ApiKeyId(Uuid::from_u128(0x5AF))),
        "alert",
        "read",
        Effect::Allow,
    )
    .await;
    assert!(matches!(
        service
            .saved_filters(&ownerless, FilterScreen::Alerts)
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        service
            .create_saved_filter(
                &ownerless,
                FilterScreen::Alerts,
                &new_filter("k", open.clone())
            )
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    // and it needs the screen's permission first
    let nobody = holding(&service, db, "saver-nobody", &[]).await;
    assert!(matches!(
        service.saved_filters(&nobody, FilterScreen::Alerts).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service
            .create_saved_filter(
                &nobody,
                FilterScreen::Alerts,
                &new_filter("n", open.clone())
            )
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.delete_saved_filter(&nobody, first.id).await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    service
        .delete_saved_filter(&alice, first.id)
        .await
        .expect("deletes");
    assert!(matches!(
        service.saved_filter(&alice, first.id).await,
        Err(ServiceError::NotFound(_))
    ));
    // a user's rows go with the user
    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(actor_id(&bob).0)
        .execute(db.pool())
        .await
        .expect("deletes bob");
    assert!(
        !saved_rows(db)
            .await
            .iter()
            .any(|row| row.contains(&actor_id(&bob).0.to_string()))
    );
}

/// A user has at most `MAX_SAVED_FILTERS` on a screen.
#[tokio::test]
async fn saved_filters_are_bounded() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = holding(&service, db, "bounded", &[("alert", "read")]).await;
    sqlx::query(
        "INSERT INTO service.saved_filters (id, user_id, screen, name, filters)
         SELECT gen_random_uuid(), $1, 'alerts', 'f' || n, '[]' FROM generate_series(1, $2) n",
    )
    .bind(actor_id(&alice).0)
    .bind(ace_service::MAX_SAVED_FILTERS as i32)
    .execute(db.pool())
    .await
    .expect("fills");
    assert!(matches!(
        service
            .create_saved_filter(
                &alice,
                FilterScreen::Alerts,
                &new_filter("one more", vec![text("Disposition", false, &["OPEN"])])
            )
            .await,
        Err(ServiceError::InvalidRequest(why)) if why.contains("at most 200")
    ));
}

/// ace3's `manage_columns`: normalized as its validators do, and a stored value from an older release
/// still reads.
#[tokio::test]
async fn manage_columns_is_normalized() {
    use ace_service::{ManageColumnsPreference, PreferenceKey, PreferenceValue};
    let normal = ManageColumnsPreference::default();
    assert_eq!(
        normal.order,
        [
            "date",
            "description",
            "remediation",
            "queue",
            "owner",
            "disposition",
            "status"
        ],
        "ace3's order"
    );
    assert!(normal.hidden.is_empty());
    let parsed = PreferenceKey::ManageColumns
        .parse(json!({
            "order": ["status", "remediation", "status", "description"],
            "hidden": ["description", "date", "owner", "date"],
        }))
        .expect("parses");
    let PreferenceValue::ManageColumns(columns) = parsed else {
        panic!("manage_columns")
    };
    assert_eq!(
        columns.order,
        [
            "status",
            "remediation",
            "description",
            "date",
            "queue",
            "owner",
            "disposition"
        ]
    );
    assert_eq!(
        columns.hidden,
        ["date", "owner"],
        "description is always shown"
    );
    assert_eq!(
        columns
            .visible()
            .iter()
            .map(|column| column.id)
            .collect::<Vec<_>>(),
        [
            "status",
            "remediation",
            "description",
            "queue",
            "disposition"
        ]
    );
    assert!(
        PreferenceKey::ManageColumns
            .parse(json!({"order": [], "extra": 1}))
            .is_err()
    );
    assert!(PreferenceKey::ManageColumns.parse(json!([])).is_err());

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = holding(&service, db, "columns", &[]).await;
    assert_eq!(service.manage_columns(&alice).await.expect("reads"), normal);
    service
        .set_preference(&alice, &PreferenceValue::ManageColumns(columns.clone()))
        .await
        .expect("sets");
    assert_eq!(
        service.manage_columns(&alice).await.expect("reads"),
        columns
    );
    // a key has only the default
    let key = key(ApiKeyId(Uuid::from_u128(0xC01)), None);
    assert_eq!(service.manage_columns(&key).await.expect("reads"), normal);
}

pub(crate) async fn create_saved_filter_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-save-filter", &[("alert", "read")]).await;
    let saved = service
        .create_saved_filter(
            &me,
            FilterScreen::Alerts,
            &ace_service::NewSavedFilter {
                name: "<b>Open</b>".to_owned(),
                description: Some("mine".to_owned()),
                filters: vec![text("Disposition", false, &["OPEN"])],
                quick_filter: true,
                quick_filter_indicator: false,
            },
        )
        .await
        .expect("saves");
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "create_saved_filter".to_owned(),
            target: ("saved_filter".to_owned(), saved.id.to_string()),
            before: None,
            after: Some(json!({
                "screen": "alerts",
                "owner": actor_id(&me).0,
                "name": "<b>Open</b>",
                "description": "mine",
                "filters": [{"name": "Disposition", "inverted": false, "values": ["OPEN"]}],
                "quick_filter_order": 0,
                "quick_filter_indicator": false,
            })),
            details: json!({}),
        }
    );
    "create_saved_filter".to_owned()
}

pub(crate) async fn update_saved_filter_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-update-filter", &[("alert", "read")]).await;
    let saved = service
        .create_saved_filter(
            &me,
            FilterScreen::Alerts,
            &new_filter("before", vec![text("Disposition", false, &["OPEN"])]),
        )
        .await
        .expect("saves");
    let change = ace_service::SavedFilterChange {
        name: Some("after".to_owned()),
        filters: Some(vec![pair(false, "url", "https://a.example/x,y")]),
        ..ace_service::SavedFilterChange::default()
    };
    service
        .update_saved_filter(&me, saved.id, &change)
        .await
        .expect("changes");
    let record = |name: &str, filters: Value| {
        json!({
            "screen": "alerts",
            "owner": actor_id(&me).0,
            "name": name,
            "description": null,
            "filters": filters,
            "quick_filter_order": null,
            "quick_filter_indicator": false,
        })
    };
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "update_saved_filter".to_owned(),
            target: ("saved_filter".to_owned(), saved.id.to_string()),
            before: Some(record(
                "before",
                json!([{"name": "Disposition", "inverted": false, "values": ["OPEN"]}])
            )),
            after: Some(record(
                "after",
                json!([{"name": "Observable", "inverted": false, "values": [["url", "https://a.example/x,y"]]}])
            )),
            details: json!({}),
        }
    );
    // the same change again changes nothing, and has no row
    let rows = audit_rows(db).await.len();
    service
        .update_saved_filter(&me, saved.id, &change)
        .await
        .expect("changes");
    assert_eq!(audit_rows(db).await.len(), rows);
    "update_saved_filter".to_owned()
}

pub(crate) async fn delete_saved_filter_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-delete-filter", &[("alert", "read")]).await;
    let saved = service
        .create_saved_filter(
            &me,
            FilterScreen::Alerts,
            &new_filter("gone", vec![text("Tag", true, &["noise"])]),
        )
        .await
        .expect("saves");
    service
        .delete_saved_filter(&me, saved.id)
        .await
        .expect("deletes");
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "delete_saved_filter".to_owned(),
            target: ("saved_filter".to_owned(), saved.id.to_string()),
            before: Some(json!({
                "screen": "alerts",
                "owner": actor_id(&me).0,
                "name": "gone",
                "description": null,
                "filters": [{"name": "Tag", "inverted": true, "values": ["noise"]}],
                "quick_filter_order": null,
                "quick_filter_indicator": false,
            })),
            after: None,
            details: json!({}),
        }
    );
    "delete_saved_filter".to_owned()
}

pub(crate) async fn set_quick_filters_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-quick", &[("alert", "read")]).await;
    let one = service
        .create_saved_filter(
            &me,
            FilterScreen::Alerts,
            &ace_service::NewSavedFilter {
                quick_filter: true,
                ..new_filter("one", vec![text("Disposition", false, &["OPEN"])])
            },
        )
        .await
        .expect("saves");
    let two = service
        .create_saved_filter(
            &me,
            FilterScreen::Alerts,
            &new_filter("two", vec![text("Disposition", false, &["IGNORE"])]),
        )
        .await
        .expect("saves");
    service
        .set_quick_filters(&me, FilterScreen::Alerts, &[two.id])
        .await
        .expect("pins");
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "set_quick_filters".to_owned(),
            target: (
                "quick_filters".to_owned(),
                format!("{}/alerts", actor_id(&me).0)
            ),
            before: Some(json!({"pinned": [one.id]})),
            after: Some(json!({"pinned": [two.id]})),
            details: json!({}),
        }
    );
    "set_quick_filters".to_owned()
}

pub(crate) async fn seed_saved_filters_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-seed", &[("alert", "read")]).await;
    let seeded = service
        .seed_saved_filters(&me, FilterScreen::Alerts)
        .await
        .expect("seeds");
    assert_eq!(seeded.len(), 2);
    let record = |name: &str, description: &str, window: &str, order: i32| {
        json!({
            "screen": "alerts",
            "owner": actor_id(&me).0,
            "name": name,
            "description": description,
            "filters": [
                {"name": "Queue", "inverted": false, "values": ["$USER_QUEUE"]},
                {"name": "Alert Date", "inverted": false, "values": [window]},
            ],
            "quick_filter_order": order,
            "quick_filter_indicator": false,
        })
    };
    assert_eq!(
        last_audit(db).await,
        AuditRow {
            actor: actor_json(&me),
            action: "seed_saved_filters".to_owned(),
            target: (
                "quick_filters".to_owned(),
                format!("{}/alerts", actor_id(&me).0)
            ),
            before: None,
            after: Some(json!({"filters": [
                record("Last 24h", "Alerts in your queue from the last 24 hours", "-24h", 0),
                record("Last 7d", "Alerts in your queue from the last 7 days", "-7d", 1),
            ]})),
            details: json!({}),
        }
    );
    "seed_saved_filters".to_owned()
}

/// ace3's `ensure_default_saved_filters` (PLAN.md 7.13): a person new to the alert list gets `Last 24h` and
/// `Last 7d` as quick filters, once. Each is the viewer's queue and a relative window, so it lists what its
/// name says for whoever has it. Someone who had filters already gets none, and someone who deletes the
/// two doesn't get them back.
#[tokio::test]
async fn a_person_new_to_the_alert_list_gets_ace3_s_quick_filters() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = holding(&service, db, "new-analyst", &[("alert", "read")]).await;
    let (a, b, _, d) = list_fixtures(db).await;
    // D alerted just now, A and B in January; the viewer works triage, where B and D are
    set_queues(db, &[(b, "triage"), (d, "triage")]).await;
    sqlx::query("UPDATE service.users SET queue = 'triage' WHERE id = $1")
        .bind(actor_id(&me).0)
        .execute(db.pool())
        .await
        .expect("sets the viewer's queue");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() - interval '3 days' WHERE id = $1")
        .bind(b)
        .execute(db.pool())
        .await
        .expect("B alerted three days ago");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() - interval '1 hour' WHERE id = $1")
        .bind(a)
        .execute(db.pool())
        .await
        .expect("A alerted an hour ago, in the default queue");

    assert!(
        service
            .saved_filters(&me, FilterScreen::Alerts)
            .await
            .expect("lists")
            .is_empty(),
        "reading seeds nothing"
    );
    let audits = audit_rows(db).await.len();
    let seeded = service
        .seed_saved_filters(&me, FilterScreen::Alerts)
        .await
        .expect("seeds");
    assert_eq!(audit_rows(db).await.len(), audits + 1, "one row for both");
    let listed = service
        .saved_filters(&me, FilterScreen::Alerts)
        .await
        .expect("lists");
    assert_eq!(seeded, listed);
    assert_eq!(
        listed
            .iter()
            .map(|filter| (
                filter.name.as_str(),
                filter.description.as_deref(),
                filter.quick_filter_order,
                filter.quick_filter_indicator
            ))
            .collect::<Vec<_>>(),
        [
            (
                "Last 24h",
                Some("Alerts in your queue from the last 24 hours"),
                Some(0),
                false
            ),
            (
                "Last 7d",
                Some("Alerts in your queue from the last 7 days"),
                Some(1),
                false
            ),
        ]
    );
    // each lists what it says: the viewer's queue, in its window
    assert_eq!(
        matching(&service, &me, listed[0].filters.clone()).await,
        [d]
    );
    assert_eq!(
        matching(&service, &me, listed[1].filters.clone()).await,
        sorted(vec![b, d])
    );

    // once: a second call adds nothing, and nor does one after the person deleted them
    let audits = audit_rows(db).await.len();
    assert!(
        service
            .seed_saved_filters(&me, FilterScreen::Alerts)
            .await
            .expect("nothing to do")
            .is_empty()
    );
    for filter in &listed {
        service
            .delete_saved_filter(&me, filter.id)
            .await
            .expect("deletes");
    }
    assert!(
        service
            .seed_saved_filters(&me, FilterScreen::Alerts)
            .await
            .expect("nothing to do")
            .is_empty()
    );
    assert!(
        service
            .saved_filters(&me, FilterScreen::Alerts)
            .await
            .expect("lists")
            .is_empty(),
        "deleted filters stay deleted"
    );
    assert_eq!(
        audit_rows(db).await.len(),
        audits + 2,
        "only the two deletes"
    );

    // someone with a saved filter already isn't new: they get none, then or later
    let settled = holding(&service, db, "settled-analyst", &[("alert", "read")]).await;
    let own = service
        .create_saved_filter(
            &settled,
            FilterScreen::Alerts,
            &new_filter("Last 24h", vec![text("Disposition", false, &["OPEN"])]),
        )
        .await
        .expect("saves");
    for _ in 0..2 {
        assert!(
            service
                .seed_saved_filters(&settled, FilterScreen::Alerts)
                .await
                .expect("nothing to do")
                .is_empty()
        );
    }
    service
        .delete_saved_filter(&settled, own.id)
        .await
        .expect("deletes");
    assert!(
        service
            .seed_saved_filters(&settled, FilterScreen::Alerts)
            .await
            .expect("nothing to do")
            .is_empty()
    );

    // a screen with no defaults has none, and seeding is a person's, under the screen's permission
    assert!(
        service
            .seed_saved_filters(&me, FilterScreen::DetectionPoints)
            .await
            .expect("nothing to do")
            .is_empty()
    );
    let outsider = holding(&service, db, "seed-outsider", &[]).await;
    assert!(matches!(
        service
            .seed_saved_filters(&outsider, FilterScreen::Alerts)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    let ace = component("alert_reader");
    grant(
        db,
        &Holder::Component(Component::new("alert_reader").expect("valid")),
        "alert",
        "read",
        Effect::Allow,
    )
    .await;
    assert!(matches!(
        service.seed_saved_filters(&ace, FilterScreen::Alerts).await,
        Err(ServiceError::Forbidden(_))
    ));
    let seeds: i64 = sqlx::query_scalar("SELECT count(*) FROM service.saved_filter_seeds")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(seeds, 2, "the two people, and nobody refused");
}

/// The `alert_commonalities` preference (PLAN.md decision 72) is checked as the other keys are: an object
/// of `shown` and `ignore`, at most `MAX_IGNORED` ignored, each 1 to `MAX_IGNORE_SPEC_CHARS` characters
/// with no NUL, one named twice kept once; a field it doesn't have is refused; and anyone but a user has
/// the default.
#[tokio::test]
async fn the_commonalities_preference_is_checked_as_the_others_are() {
    use ace_service::commonalities::MAX_IGNORED;
    use ace_service::{CommonalitiesPreference, MAX_IGNORE_SPEC_CHARS};
    let key = PreferenceKey::AlertCommonalities;
    assert_eq!(key.name(), "alert_commonalities");
    assert_eq!(PreferenceKey::named("alert_commonalities"), Some(key));
    assert_eq!(
        key.parse(json!({"shown": true, "ignore": ["user:jdoe", "fqdn:a.example", "user:jdoe"]}))
            .expect("takes it"),
        PreferenceValue::AlertCommonalities(CommonalitiesPreference {
            shown: true,
            ignore: vec!["user:jdoe".to_owned(), "fqdn:a.example".to_owned()],
        })
    );
    assert_eq!(
        key.parse(json!({})).expect("takes it"),
        PreferenceValue::AlertCommonalities(CommonalitiesPreference::default())
    );
    for bad in [
        json!({"shown": true, "expand": []}),
        json!({"shown": "yes"}),
        json!({"ignore": [""]}),
        json!({"ignore": ["nul\u{0}"]}),
        json!({"ignore": ["x".repeat(MAX_IGNORE_SPEC_CHARS + 1)]}),
        json!({"ignore": vec!["user:x"; MAX_IGNORED + 1]}),
        json!([true]),
    ] {
        assert!(
            matches!(key.parse(bad.clone()), Err(ServiceError::InvalidRequest(_))),
            "{bad}"
        );
    }

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = user(UserId(Uuid::from_u128(0xA11CE)));
    exists(db, &Holder::User(UserId(Uuid::from_u128(0xA11CE)))).await;
    assert!(
        service
            .commonalities_preference(&alice)
            .await
            .expect("reads")
            .is_default()
    );
    let kept = CommonalitiesPreference {
        shown: true,
        ignore: vec!["user:jdoe".to_owned()],
    };
    service
        .set_preference(&alice, &PreferenceValue::AlertCommonalities(kept.clone()))
        .await
        .expect("keeps it");
    assert_eq!(
        service
            .commonalities_preference(&alice)
            .await
            .expect("reads"),
        kept
    );
    assert!(
        service
            .commonalities_preference(&component("scheduler"))
            .await
            .expect("reads")
            .is_default()
    );
}

/// `analysis.filtered_alerts`, `analysis.jsonb_texts`, and `analysis.jsonb_timestamptzs` handle
/// SQL NULL, empty objects, and non-array JSONB values without erroring, and enforce caller rights
/// on `queue` when a remediation filter is supplied (migration 0110).
#[tokio::test]
async fn filtered_alerts_function_handles_null_non_array_and_ai_role() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let _fixtures = list_fixtures(db).await;

    // SQL NULL and `{}` both return all 4 alerted roots (excluding the unalerted root).
    let null_count: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.filtered_alerts(NULL)")
        .fetch_one(db.pool())
        .await
        .expect("filtered_alerts(NULL)");
    assert_eq!(null_count, 4);

    let empty_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.filtered_alerts('{}'::jsonb)")
            .fetch_one(db.pool())
            .await
            .expect("filtered_alerts({})");
    assert_eq!(empty_count, 4);

    // Helper functions return NULL for SQL NULL and non-array JSONB values (such as JSON null or
    // scalar strings) instead of throwing a jsonb_array_elements error.
    let texts_null: Option<Vec<String>> =
        sqlx::query_scalar("SELECT analysis.jsonb_texts(NULL::jsonb)")
            .fetch_one(db.pool())
            .await
            .expect("jsonb_texts(NULL)");
    assert_eq!(texts_null, None);

    let texts_json_null: Option<Vec<String>> =
        sqlx::query_scalar("SELECT analysis.jsonb_texts('null'::jsonb)")
            .fetch_one(db.pool())
            .await
            .expect("jsonb_texts('null')");
    assert_eq!(texts_json_null, None);

    let texts_scalar: Option<Vec<String>> =
        sqlx::query_scalar("SELECT analysis.jsonb_texts('\"not-an-array\"'::jsonb)")
            .fetch_one(db.pool())
            .await
            .expect("jsonb_texts(scalar)");
    assert_eq!(texts_scalar, None);

    let ts_null: Option<Vec<chrono::DateTime<Utc>>> =
        sqlx::query_scalar("SELECT analysis.jsonb_timestamptzs('null'::jsonb)")
            .fetch_one(db.pool())
            .await
            .expect("jsonb_timestamptzs('null')");
    assert_eq!(ts_null, None);

    // `ace_rs_ai` can run `analysis.filtered_alerts` under `force_generic_plan` with no
    // remediation filter, and is refused with permission denied when either remediation or
    // not_remediation is supplied.
    let ai_config = test_db.config().clone().role(ace_service::ai::role::ROLE);
    let ai_db = Db::connect(&ai_config)
        .await
        .expect("connects as ace_rs_ai");
    let mut tx = ai_db.pool().begin().await.expect("begins");
    sqlx::query("SET LOCAL plan_cache_mode = force_generic_plan")
        .execute(&mut *tx)
        .await
        .expect("sets force_generic_plan");
    let ai_count: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.filtered_alerts($1)")
        .bind(serde_json::json!({"disposition": ["OPEN"]}))
        .fetch_one(&mut *tx)
        .await
        .expect("filtered_alerts runs as ace_rs_ai under generic plan");
    assert_eq!(ai_count, 2);
    tx.rollback().await.expect("rolls back");

    for payload in [
        serde_json::json!({"remediation": {"sources": ["Any"], "states": ["none"]}}),
        serde_json::json!({"not_remediation": {"sources": ["Any"], "states": ["remediated"]}}),
    ] {
        let err = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM analysis.filtered_alerts($1)")
            .bind(&payload)
            .fetch_one(ai_db.pool())
            .await
            .expect_err("remediation filter must fail for ace_rs_ai")
            .to_string();
        assert!(
            err.contains("permission denied"),
            "expected permission denied for {payload}: {err}"
        );
    }
}

/// Date filters outside years `0001..=9999` (`01-01-0000 00:00`, `-3000y`, `+10000y`) format as
/// PostgreSQL `timestamptz` literals rather than failing `::timestamptz` parsing, and dates
/// outside PostgreSQL's `4714-11-24 BC..=294276-12-31` range fail as `InvalidRequest` (isolated
/// per filter in `Service::alert_counts`).
#[tokio::test]
async fn alert_date_filters_outside_four_digit_years_work_and_isolate_out_of_range() {
    use chrono_tz::Tz;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let actor = admin(db).await;
    let _fixtures = list_fixtures(db).await;

    let year_zero = vec![text("Alert Date", false, &["01-01-0000 00:00"])];
    let year_zero_window = vec![text(
        "Alert Date",
        false,
        &["01-01-0000 00:00 - 01-02-0000 00:00"],
    )];
    let bc_relative = vec![text("Alert Date", false, &["-3000y"])];
    let five_digit_year = vec![text("Alert Date", false, &["+10000y"])];
    let five_digit_inverted = vec![text("Alert Date", true, &["+10000y"])];
    let before_pg_min = vec![text("Alert Date", false, &["-10000y"])];

    for (filters, expected) in [
        (&year_zero, 4_i64),
        (&year_zero_window, 0_i64),
        (&bc_relative, 4_i64),
        (&five_digit_year, 0_i64),
        (&five_digit_inverted, 4_i64),
    ] {
        let page = svc
            .alerts(
                &actor,
                &AlertQuery {
                    filters: filters.clone(),
                    tz: Tz::UTC,
                    ..AlertQuery::default()
                },
                None,
                None,
            )
            .await
            .unwrap_or_else(|err| panic!("Service::alerts failed for {filters:?}: {err:?}"));
        assert_eq!(
            page.total, expected,
            "Service::alerts total for {filters:?}"
        );
    }

    let err = svc
        .alerts(
            &actor,
            &AlertQuery {
                filters: before_pg_min.clone(),
                tz: Tz::UTC,
                ..AlertQuery::default()
            },
            None,
            None,
        )
        .await
        .expect_err("date before PostgreSQL timestamptz lower bound must fail");
    assert!(
        matches!(err, ServiceError::InvalidRequest(_)),
        "expected InvalidRequest for -10000y, got {err:?}"
    );

    let batch: Vec<&[FilterEntry]> = vec![
        year_zero.as_slice(),
        year_zero_window.as_slice(),
        bc_relative.as_slice(),
        five_digit_year.as_slice(),
        five_digit_inverted.as_slice(),
        before_pg_min.as_slice(),
        &[],
    ];
    let counts = svc
        .alert_counts(&actor, &batch, Tz::UTC)
        .await
        .expect("alert_counts must not abort batch on wide or out-of-range dates");
    assert_eq!(counts.len(), 7);
    assert_eq!(counts[0].as_ref().expect("year_zero"), &4);
    assert_eq!(counts[1].as_ref().expect("year_zero_window"), &0);
    assert_eq!(counts[2].as_ref().expect("bc_relative"), &4);
    assert_eq!(counts[3].as_ref().expect("five_digit_year"), &0);
    assert_eq!(counts[4].as_ref().expect("five_digit_inverted"), &4);
    assert!(
        matches!(counts[5], Err(ServiceError::InvalidRequest(_))),
        "expected isolated InvalidRequest for -10000y, got {:?}",
        counts[5]
    );
    assert_eq!(counts[6].as_ref().expect("sibling unfiltered"), &4);
}

/// `Service::alert_counts` matches `Service::alerts` totals across filter families, enforces
/// `alert:read` once and `remediation:read` at most once per batch, isolates per-filter failures
/// (refused observable patterns, invalid filters, missing remediation permission, batch budget
/// cutoff), and counts without hydrating rows.
#[tokio::test(flavor = "current_thread")]
async fn alert_counts_matches_alert_list_and_isolates_failures_and_permissions() {
    use chrono_tz::Tz;
    let test_db = TestDb::new().await;
    let single_db = Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let svc = service(&single_db);
    let actor = admin(&single_db).await;
    let (a, b, c, d) = list_fixtures(&single_db).await;
    set_queues(&single_db, &[(b, "triage"), (c, "external")]).await;
    sqlx::query("UPDATE service.users SET queue = 'triage' WHERE id = $1")
        .bind(Uuid::from_u128(0xAD))
        .execute(single_db.pool())
        .await
        .expect("sets viewer queue");
    sqlx::query(
        "UPDATE analysis.roots SET tags = '{intel.feed:news}', owner_id = $2 WHERE id = $1",
    )
    .bind(d)
    .bind(Uuid::from_u128(0xAD))
    .execute(single_db.pool())
    .await
    .expect("tags and owns root");

    // Empty batch returns Ok(vec![]) for an authorized actor and PermissionDenied without alert:read.
    assert!(
        svc.alert_counts(&actor, &[], Tz::UTC)
            .await
            .expect("empty batch")
            .is_empty()
    );
    let nobody = holding(&svc, &single_db, "counts_nobody", &[]).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let denied = svc.alert_counts(&nobody, &[], Tz::UTC).await;
    let log_text = logs.text();
    drop(logs);
    assert!(
        matches!(
            &denied,
            Err(ServiceError::PermissionDenied { permission, .. })
                if permission.to_string() == "alert:read"
        ),
        "{denied:?}"
    );
    assert!(
        log_text.contains("permission denied")
            && log_text.contains("action=\"alert_counts\"")
            && log_text.contains("permission=alert:read"),
        "{log_text}"
    );

    // Batch cap check.
    let too_many: Vec<&[FilterEntry]> = vec![&[]; ace_service::MAX_ALERT_COUNTS + 1];
    assert!(matches!(
        svc.alert_counts(&actor, &too_many, Tz::UTC).await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // Parity with `Service::alerts` across filter families.
    let filter_lists: Vec<Vec<FilterEntry>> = vec![
        vec![],
        vec![text(
            "Alert Date",
            false,
            &["01-10-2026 00:00 - 01-10-2026 23:59"],
        )],
        vec![text(
            "Alert Date",
            true,
            &["01-10-2026 00:00 - 01-10-2026 23:59"],
        )],
        vec![text(
            "Event Date",
            false,
            &["01-10-2026 08:00 - 01-10-2026 10:00"],
        )],
        vec![text(
            "Event Date",
            true,
            &["01-10-2026 08:00 - 01-10-2026 10:00"],
        )],
        vec![text(
            "Disposition Date",
            false,
            &["01-12-2026 00:00 - 01-12-2026 23:59"],
        )],
        vec![text(
            "Disposition Date",
            true,
            &["01-12-2026 00:00 - 01-12-2026 23:59"],
        )],
        vec![text("Disposition", false, &["OPEN"])],
        vec![text("Disposition", true, &["OPEN"])],
        vec![text("Disposition By", false, &["alice"])],
        vec![text("Disposition By", false, &["None"])],
        vec![text("Disposition By", true, &["None"])],
        vec![text("Description", false, &["PHISH"])],
        vec![text("Description", false, &["%"])],
        vec![pair(false, "fqdn", "evil.example.com")],
        vec![pair(true, "fqdn", "evil.example.com")],
        vec![text("Tag", false, &["phish*"])],
        vec![text("Tag", false, &["intel.feed:*"])],
        vec![text("Queue", false, &["$USER_QUEUE"])],
        vec![text("Analysis", false, &["rdap_analyzer"])],
        vec![text("Detection Point", false, &[SIGNATURE_ONE])],
        vec![text("Owner", false, &["$USER"])],
        vec![text("Owner", false, &["None"])],
        vec![text("Owner", true, &["None"])],
        vec![FilterEntry::new(
            "Observable Pattern",
            false,
            vec![FilterValue::Pair(
                "fqdn".to_owned(),
                "*.example.com".to_owned(),
            )],
        )],
        vec![FilterEntry::new(
            "Observable Pattern",
            false,
            vec![FilterValue::Pair(
                "fqdn".to_owned(),
                "*.nomatch.invalid".to_owned(),
            )],
        )],
        vec![FilterEntry::new(
            "Observable Pattern",
            true,
            vec![FilterValue::Pair(
                "fqdn".to_owned(),
                "*.nomatch.invalid".to_owned(),
            )],
        )],
        vec![FilterEntry::new(
            "Remediation",
            false,
            vec![FilterValue::Pair("Any".to_owned(), "none".to_owned())],
        )],
        vec![FilterEntry::new(
            "Remediation",
            true,
            vec![FilterValue::Pair("Any".to_owned(), "remediated".to_owned())],
        )],
        vec![text("Unconfirmed Detections", false, &["False"])],
    ];
    let refs: Vec<&[FilterEntry]> = filter_lists.iter().map(Vec::as_slice).collect();
    let batched = svc
        .alert_counts(&actor, &refs, Tz::UTC)
        .await
        .expect("batched counts");
    assert_eq!(batched.len(), filter_lists.len());
    for (filters, outcome) in filter_lists.iter().zip(batched) {
        let count = outcome.unwrap_or_else(|e| panic!("filter {filters:?} failed: {e}"));
        let page = svc
            .alerts(
                &actor,
                &AlertQuery {
                    filters: filters.clone(),
                    tz: Tz::UTC,
                    ..AlertQuery::default()
                },
                Some(1),
                None,
            )
            .await
            .expect("alerts page");
        assert_eq!(count, page.total, "mismatch for filter {filters:?}");
    }

    // `remediation:read` checked at most once per batch: Remediation entries fail with
    // PermissionDenied while non-Remediation entries still succeed, and only one denial is logged.
    let alert_only = holding(&svc, &single_db, "counts_alert_only", &[("alert", "read")]).await;
    let f_open = vec![text("Disposition", false, &["OPEN"])];
    let f_rem1 = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair("Any".to_owned(), "remediated".to_owned())],
    )];
    let f_rem2 = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair("Any".to_owned(), "none".to_owned())],
    )];
    let f_phish = vec![text("Description", false, &["PHISH"])];
    let mixed: [&[FilterEntry]; 4] = [&f_open, &f_rem1, &f_rem2, &f_phish];
    let logs = ace_testkit::LogCapture::this_thread();
    let results = svc
        .alert_counts(&alert_only, &mixed, Tz::UTC)
        .await
        .expect("batch succeeds with per-entry remediation denials");
    let log_text = logs.text();
    drop(logs);
    assert_eq!(results.len(), 4);
    assert_eq!(results[0].as_ref().ok().copied(), Some(2));
    assert!(matches!(
        &results[1],
        Err(ServiceError::PermissionDenied { permission, .. })
            if permission.to_string() == "remediation:read"
    ));
    assert!(matches!(
        &results[2],
        Err(ServiceError::PermissionDenied { permission, .. })
            if permission.to_string() == "remediation:read"
    ));
    assert_eq!(results[3].as_ref().ok().copied(), Some(1));
    let rem_denials: Vec<&str> = log_text
        .lines()
        .filter(|line| line.contains("permission denied") && line.contains("remediation:read"))
        .collect();
    assert_eq!(
        rem_denials.len(),
        1,
        "expected exactly one remediation:read denial log for two remediation filters: {log_text}"
    );

    // Per-filter failure isolation: a refused Observable Pattern (>500 distinct observables) and
    // an invalid filter fail only their own entries while entries before and after still count.
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'h' || n || '.overflow.example' FROM generate_series(1, 501) n",
    )
    .bind(a)
    .execute(single_db.pool())
    .await
    .expect("inserts 501 observables");
    let f_refused = vec![FilterEntry::new(
        "Observable Pattern",
        false,
        vec![FilterValue::Pair(
            "fqdn".to_owned(),
            "*.overflow.example".to_owned(),
        )],
    )];
    let f_invalid = vec![text("No Such Filter", false, &["x"])];
    let isolated: [&[FilterEntry]; 4] = [&f_open, &f_refused, &f_invalid, &f_phish];
    let outcomes = svc
        .alert_counts(&actor, &isolated, Tz::UTC)
        .await
        .expect("isolated batch");
    assert_eq!(outcomes.len(), 4);
    assert_eq!(outcomes[0].as_ref().ok().copied(), Some(2));
    assert!(
        matches!(&outcomes[1], Err(ServiceError::FilterRefused(_))),
        "{:?}",
        outcomes[1]
    );
    assert!(
        matches!(&outcomes[2], Err(ServiceError::InvalidRequest(_))),
        "{:?}",
        outcomes[2]
    );
    assert_eq!(outcomes[3].as_ref().ok().copied(), Some(1));

    // Batch budget cutoff: a zero budget stops before running count queries.
    let timed = svc
        .alert_counts_with_budget(&actor, &[&f_open, &f_phish], Tz::UTC, Duration::ZERO)
        .await
        .expect("budget returns per-entry timeout");
    assert_eq!(timed.len(), 2);
    assert!(matches!(&timed[0], Err(ServiceError::InvalidRequest(_))));
    assert!(matches!(&timed[1], Err(ServiceError::InvalidRequest(_))));

    // Count-only and single-permission-check proof on the single-connection pool:
    // 5 filters run 0 `analysis.alert_comments` scans and the same `service.permissions` scans
    // as 1 filter.
    let read_scans = || {
        let pool = single_db.pool().clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears");
            let perms: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'service' AND relname = 'permissions'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads permissions scans");
            let comments: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'alert_comments'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads alert_comments scans");
            (perms, comments)
        }
    };
    let (p0, c0) = read_scans().await;
    let one = svc
        .alert_counts(&actor, &[&f_open], Tz::UTC)
        .await
        .expect("one");
    let (p1, c1) = read_scans().await;
    let five = svc
        .alert_counts(
            &actor,
            &[&f_open, &f_phish, &f_open, &f_phish, &f_open],
            Tz::UTC,
        )
        .await
        .expect("five");
    let (p2, c2) = read_scans().await;
    assert_eq!(one.len(), 1);
    assert_eq!(five.len(), 5);
    assert_eq!(c1 - c0, 0, "alert_counts must not hydrate alert comments");
    assert_eq!(c2 - c1, 0, "alert_counts must not hydrate alert comments");
    assert_eq!(
        p2 - p1,
        p1 - p0,
        "counting 5 filters must check permissions the same number of times as counting 1"
    );

    // Non-zero budget <= 9s enters the savepoint timeout-tightening branch and still returns
    // accurate counts.
    let tightened = svc
        .alert_counts_with_budget(
            &actor,
            &[&f_open, &f_phish],
            Tz::UTC,
            Duration::from_secs(5),
        )
        .await
        .expect("tightened budget counts");
    assert_eq!(tightened.len(), 2);
    assert_eq!(tightened[0].as_ref().ok().copied(), Some(2));
    assert_eq!(tightened[1].as_ref().ok().copied(), Some(1));

    // A non-isolated DB error inside a savepoint propagates out of `alert_counts` as a DB error
    // rather than being masked as a per-filter failure.
    sqlx::query(
        "ALTER TABLE queue.remediation_coverage_states RENAME TO remediation_coverage_states_gone",
    )
    .execute(single_db.pool())
    .await
    .expect("renames remediation_coverage_states");
    let db_err = svc
        .alert_counts(&actor, &[&f_open, &f_rem1, &f_phish], Tz::UTC)
        .await;
    assert!(
        matches!(
            &db_err,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ),
        "expected non-isolated DB error to propagate, got {db_err:?}"
    );

    // Deterministic SQL-level checks inside savepoints:
    // (a) `assert_tightened` proves `set_config('statement_timeout', ...)` actually tightened
    //     below 10s when budget <= 9s;
    // (b) `raise_timeout` raises Postgres SQLSTATE 57014 inside the middle savepoint, proving
    //     `timed_out` converts it to InvalidRequest and `sp.rollback()` clears the aborted
    //     subtransaction so the outer snapshot still counts the following filter.
    sqlx::query(
        r#"CREATE OR REPLACE FUNCTION analysis.remediation_coverage_matching(sources text[], states text[])
           RETURNS TABLE (root_id uuid)
           LANGUAGE plpgsql VOLATILE STRICT AS $$
           BEGIN
               IF sources = ARRAY['assert_tightened'] THEN
                   IF current_setting('statement_timeout') = '10s' THEN
                       RAISE EXCEPTION 'expected tightened statement_timeout, got 10s';
                   END IF;
               ELSIF sources = ARRAY['raise_timeout'] THEN
                   RAISE EXCEPTION 'canceling statement due to statement timeout'
                       USING ERRCODE = '57014';
               END IF;
               RETURN;
           END;
           $$"#,
    )
    .execute(single_db.pool())
    .await
    .expect("overrides remediation_coverage_matching");
    let f_assert_tightened = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair(
            "assert_tightened".to_owned(),
            "remediated".to_owned(),
        )],
    )];
    let tightened_sql = svc
        .alert_counts_with_budget(
            &actor,
            &[&f_open, &f_assert_tightened, &f_phish],
            Tz::UTC,
            Duration::from_secs(5),
        )
        .await
        .expect("set_config tightens savepoint statement_timeout below 10s");
    assert_eq!(tightened_sql.len(), 3);
    assert_eq!(tightened_sql[0].as_ref().ok().copied(), Some(2));
    assert_eq!(tightened_sql[1].as_ref().ok().copied(), Some(0));
    assert_eq!(tightened_sql[2].as_ref().ok().copied(), Some(1));

    let f_raise_timeout = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair(
            "raise_timeout".to_owned(),
            "remediated".to_owned(),
        )],
    )];
    let rolled_back = svc
        .alert_counts(&actor, &[&f_open, &f_raise_timeout, &f_phish], Tz::UTC)
        .await
        .expect("57014 inside savepoint rolls back and isolates middle filter");
    assert_eq!(rolled_back.len(), 3);
    assert_eq!(rolled_back[0].as_ref().ok().copied(), Some(2));
    assert!(
        matches!(&rolled_back[1], Err(ServiceError::InvalidRequest(_))),
        "expected SQLSTATE 57014 to become InvalidRequest, got {:?}",
        rolled_back[1]
    );
    assert_eq!(rolled_back[2].as_ref().ok().copied(), Some(1));
}

/// Regression test for R1-1: tightening `statement_timeout` inside one filter's savepoint must
/// not leak that timeout onto the outer transaction (`remediation:read` runs before the loop at
/// the outer 10s timeout, and the read-only savepoint rolls back on `Ok` to revert `SET LOCAL`).
#[tokio::test(flavor = "current_thread")]
async fn alert_counts_tightened_savepoint_does_not_leak_timeout_to_outer_tx() {
    use chrono_tz::Tz;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let actor = admin(db).await;
    let _ = list_fixtures(db).await;

    // Wrap `service.permissions` so any permission check that runs under a tightened timeout
    // (neither the pool's default '1min'/'0' before SET_LIST_TIMEOUT nor '10s' on the outer tx)
    // fails with 57014.
    sqlx::query(
        r#"CREATE FUNCTION service.assert_no_leaked_timeout() RETURNS boolean LANGUAGE plpgsql AS $$
           DECLARE
               t text := current_setting('statement_timeout');
           BEGIN
               IF t NOT IN ('0', '1min', '10s') THEN
                   RAISE EXCEPTION 'leaked statement_timeout on outer tx: %', t
                       USING ERRCODE = '57014';
               END IF;
               RETURN true;
           END;
           $$"#,
    )
    .execute(db.pool())
    .await
    .expect("creates timeout assertion function");
    sqlx::query("ALTER TABLE service.permissions RENAME TO permissions_base")
        .execute(db.pool())
        .await
        .expect("renames permissions");
    sqlx::query(
        "CREATE VIEW service.permissions AS
         SELECT * FROM service.permissions_base WHERE service.assert_no_leaked_timeout()",
    )
    .execute(db.pool())
    .await
    .expect("creates permissions view");

    // First filter tightens its savepoint (5s <= 9s); the following Remediation filter must not
    // see that tightened timeout during its `remediation:read` permission check.
    let f_open = vec![text("Disposition", false, &["OPEN"])];
    let f_rem = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair("Any".to_owned(), "none".to_owned())],
    )];
    let results = svc
        .alert_counts_with_budget(&actor, &[&f_open, &f_rem], Tz::UTC, Duration::from_secs(5))
        .await
        .expect("tightened savepoint must not leak timeout to outer permission check");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].as_ref().ok().copied(), Some(2));
    assert!(results[1].is_ok(), "{:?}", results[1]);

    // Also prove `sp.rollback()` reverts `SET LOCAL statement_timeout` on `Ok` even with a full
    // 10s budget (where the next filter does not tighten `statement_timeout` itself): filter 1
    // sets a local timeout inside its savepoint, and filter 2 asserts `statement_timeout` is back
    // to '10s'.
    sqlx::query(
        r#"CREATE OR REPLACE FUNCTION analysis.remediation_coverage_matching(sources text[], states text[])
           RETURNS TABLE (root_id uuid)
           LANGUAGE plpgsql VOLATILE STRICT AS $$
           BEGIN
               IF sources = ARRAY['probe_set'] THEN
                   PERFORM set_config('statement_timeout', '7777ms', true);
               ELSIF sources = ARRAY['probe_check'] THEN
                   IF current_setting('statement_timeout') <> '10s' THEN
                       RAISE EXCEPTION 'savepoint statement_timeout leaked to next filter: %',
                           current_setting('statement_timeout');
                   END IF;
               END IF;
               RETURN;
           END;
           $$"#,
    )
    .execute(db.pool())
    .await
    .expect("overrides remediation_coverage_matching");
    let f_probe_set = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair(
            "probe_set".to_owned(),
            "remediated".to_owned(),
        )],
    )];
    let f_probe_check = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair(
            "probe_check".to_owned(),
            "remediated".to_owned(),
        )],
    )];
    let probe_results = svc
        .alert_counts(&actor, &[&f_probe_set, &f_probe_check], Tz::UTC)
        .await
        .expect("savepoint rollback must revert SET LOCAL statement_timeout on Ok");
    assert_eq!(probe_results.len(), 2);
    assert_eq!(probe_results[0].as_ref().ok().copied(), Some(0));
    assert_eq!(probe_results[1].as_ref().ok().copied(), Some(0));
}

/// Regression test for R1-2: Observable Pattern lookups inside `alert_counts` must honor the
/// remaining batch budget instead of resetting `statement_timeout` to 1s per pattern, and a
/// cancellation under a batch-capped timeout shorter than 1s must not poison `Refusals`.
#[tokio::test(flavor = "current_thread")]
async fn alert_counts_caps_observable_pattern_lookups_to_batch_budget() {
    use chrono_tz::Tz;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let actor = admin(db).await;
    let (a, _, _, _) = list_fixtures(db).await;
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'cap-probe.example'),
                ($1, 'fqdn', 'full-timeout-probe.example')",
    )
    .bind(a)
    .execute(db.pool())
    .await
    .expect("inserts probe observables");

    // Deterministically check the `statement_timeout` `patterns::matched` installs under
    // `plan_cache_mode = 'force_custom_plan'` without sleeping:
    // - For `cap-probe.example`, return true if `statement_timeout` is still the uncapped 1s
    //   `PATTERN_LOOKUP_TIMEOUT` (so unfixed code returns Ok(1) and fails), and otherwise raise
    //   SQLSTATE 57014 to exercise the `capped_by_batch` timeout branch.
    // - For `full-timeout-probe.example`, assert `statement_timeout` is 1s and raise SQLSTATE
    //   57014 to check that a full-timeout cancellation still returns FilterRefused.
    sqlx::query(
        r#"CREATE FUNCTION analysis.probe_pattern_lookup(val text) RETURNS boolean
           LANGUAGE plpgsql VOLATILE AS $$
           BEGIN
               IF current_setting('plan_cache_mode') = 'force_custom_plan' THEN
                   IF val = 'cap-probe.example' THEN
                       IF current_setting('statement_timeout') = '1s' THEN
                           RETURN true;
                       END IF;
                       RAISE EXCEPTION 'canceling statement due to statement timeout'
                           USING ERRCODE = '57014';
                   ELSIF val = 'full-timeout-probe.example' THEN
                       IF current_setting('statement_timeout') <> '1s' THEN
                           RAISE EXCEPTION 'expected full 1s statement_timeout, got %',
                               current_setting('statement_timeout');
                       END IF;
                       RAISE EXCEPTION 'canceling statement due to statement timeout'
                           USING ERRCODE = '57014';
                   END IF;
               END IF;
               RETURN true;
           END;
           $$"#,
    )
    .execute(db.pool())
    .await
    .expect("creates pattern probe function");
    sqlx::query("ALTER TABLE analysis.observables RENAME TO observables_base")
        .execute(db.pool())
        .await
        .expect("renames observables");
    sqlx::query(
        "CREATE VIEW analysis.observables AS
         SELECT * FROM analysis.observables_base WHERE analysis.probe_pattern_lookup(value)",
    )
    .execute(db.pool())
    .await
    .expect("creates observables view");

    let f_cap_probe = vec![FilterEntry::new(
        "Observable Pattern",
        false,
        vec![FilterValue::Pair(
            "fqdn".to_owned(),
            "cap-probe.*".to_owned(),
        )],
    )];
    let f_full_timeout = vec![FilterEntry::new(
        "Observable Pattern",
        false,
        vec![FilterValue::Pair(
            "fqdn".to_owned(),
            "full-timeout-probe.*".to_owned(),
        )],
    )];
    let f_open = vec![text("Disposition", false, &["OPEN"])];

    // Under a 900ms batch budget (< 1s PATTERN_LOOKUP_TIMEOUT), the pattern lookup must tighten
    // `statement_timeout` below 1s and return InvalidRequest (timeout), not Ok(1) and not
    // FilterRefused. The following filter still returns Ok(2), proving both that the budget did
    // not expire before `probe_pattern_lookup` ran and that `sp.rollback()` cleared the aborted
    // subtransaction left by `with_settings`.
    let capped = svc
        .alert_counts_with_budget(
            &actor,
            &[&f_cap_probe, &f_open],
            Tz::UTC,
            Duration::from_millis(900),
        )
        .await
        .expect("batch returns per-entry timeout");
    assert_eq!(capped.len(), 2);
    assert!(
        matches!(&capped[0], Err(ServiceError::InvalidRequest(_))),
        "expected batch-capped pattern lookup to time out as InvalidRequest, got {:?}",
        capped[0]
    );
    assert_eq!(
        capped[1].as_ref().ok().copied(),
        Some(2),
        "expected following filter to succeed after savepoint rollback, got {:?}",
        capped[1]
    );

    // Under a 5s budget (>= 1s PATTERN_LOOKUP_TIMEOUT), a 57014 cancellation ran with the full 1s
    // timeout and is still refused as FilterRefused.
    let full = svc
        .alert_counts_with_budget(&actor, &[&f_full_timeout], Tz::UTC, Duration::from_secs(5))
        .await
        .expect("batch returns FilterRefused");
    assert_eq!(full.len(), 1);
    assert!(
        matches!(&full[0], Err(ServiceError::FilterRefused(_))),
        "expected full-timeout pattern cancellation to return FilterRefused, got {:?}",
        full[0]
    );

    // Restore `analysis.observables` and verify `cap-probe.*` was NOT cached in Refusals, while
    // `full-timeout-probe.*` WAS cached in Refusals.
    sqlx::query("DROP VIEW analysis.observables")
        .execute(db.pool())
        .await
        .expect("drops view");
    sqlx::query("ALTER TABLE analysis.observables_base RENAME TO observables")
        .execute(db.pool())
        .await
        .expect("restores observables");

    let after = svc
        .alert_counts(&actor, &[&f_cap_probe, &f_full_timeout], Tz::UTC)
        .await
        .expect("follow-up alert_counts");
    assert_eq!(after.len(), 2);
    assert_eq!(
        after[0].as_ref().ok().copied(),
        Some(1),
        "batch-capped cancellation must not poison Refusals: {:?}",
        after[0]
    );
    assert!(
        matches!(&after[1], Err(ServiceError::FilterRefused(_))),
        "full-timeout cancellation should stay refused in Refusals: {:?}",
        after[1]
    );
}

/// Regression test for R2-1: when a non-isolated database error terminates the Postgres backend
/// inside an `alert_counts` savepoint, `alert_counts` must return the original Postgres FATAL
/// error (SQLSTATE `57P01`) instead of masking it behind a secondary savepoint-rollback I/O error.
#[tokio::test(flavor = "current_thread")]
async fn alert_counts_preserves_fatal_db_error_when_savepoint_connection_drops() {
    use chrono_tz::Tz;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let actor = admin(db).await;
    let _ = list_fixtures(db).await;

    sqlx::query(
        r#"CREATE OR REPLACE FUNCTION analysis.remediation_coverage_matching(sources text[], states text[])
           RETURNS TABLE (root_id uuid)
           LANGUAGE plpgsql VOLATILE STRICT AS $$
           BEGIN
               IF sources = ARRAY['terminate_backend'] THEN
                   PERFORM pg_terminate_backend(pg_backend_pid());
               END IF;
               RETURN;
           END;
           $$"#,
    )
    .execute(db.pool())
    .await
    .expect("overrides remediation_coverage_matching");

    let f_terminate = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair(
            "terminate_backend".to_owned(),
            "remediated".to_owned(),
        )],
    )];

    let err = svc
        .alert_counts(&actor, &[&f_terminate], Tz::UTC)
        .await
        .expect_err("backend termination must fail alert_counts");
    let code = match &err {
        ServiceError::Orchestrator(OrchestratorError::Db(ace_core::DbError::Sqlx(
            sqlx::Error::Database(db_err),
        ))) => db_err.code().map(|c| c.into_owned()),
        _ => None,
    };
    assert_eq!(
        code.as_deref(),
        Some("57P01"),
        "expected original FATAL 57P01 error, got {err:?}"
    );
}

#[test]
fn workspace_keeps_only_a_stable_id() {
    let key = PreferenceKey::named("workspace").expect("workspace key");
    assert_eq!(key.default_value().to_json(), json!({"id": null}));
    let value = json!({"id": "trial-1_a"});
    assert_eq!(key.parse(value.clone()).expect("valid").to_json(), value);
    for invalid in [
        json!({"id": ""}),
        json!({"id": "TRIAL"}),
        json!({"id": "a&b"}),
        json!({"id": "a".repeat(65)}),
        json!({"id": "trial", "cursor": "next"}),
    ] {
        assert!(matches!(
            key.parse(invalid),
            Err(ServiceError::InvalidRequest(_))
        ));
    }
}
