use super::*;

#[tokio::test]
async fn casefile_is_only_available_to_trial_members() {
    let (stack, alice, session) = signed_in(trial("casefile")).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let paths = [
        "/?workspace=casefile".to_owned(),
        format!("/alerts/{id}?workspace=casefile"),
    ];
    for path in &paths {
        let denied = get(&stack, &session, path).await;
        assert_eq!(
            attribute(&denied, "data-renderer").as_deref(),
            Some("classic")
        );
        assert!(!denied.contains("/static/casefile."));
    }
    join_group(&stack, &alice, "Testers").await;
    for path in &paths {
        let screen = get(&stack, &session, path).await;
        assert_eq!(
            attribute(&screen, "data-renderer").as_deref(),
            Some("casefile")
        );
        assert!(screen.contains("/static/casefile."));
    }
    let default = get(&stack, &session, "/").await;
    assert_eq!(
        attribute(&default, "data-renderer").as_deref(),
        Some("classic")
    );
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn casefile_browser() {
    let (stack, alice, _, ids, domain) = mail_queue(trial("casefile")).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let db = stack.test_db.db().pool();
    let mut updates = sqlx::postgres::PgListener::connect_with(db).await.unwrap();
    updates.listen("ace_rs_results").await.unwrap();
    let mut browser = browser_check(&stack, "tests/casefile_browser.py", &[]);
    let taken = format!("{}/owner", ids[2]);
    loop {
        tokio::select! {
            status = &mut browser => panic!("browser exited before ownership change: {status:?}"),
            event = updates.recv() => if event.unwrap().payload() == taken { break; }
        }
    }
    drop(updates);
    let mut dns = stub_result("dns_analysis", "New DNS result");
    dns.observables.push(ace_results::NewObservable::new(
        ace_results::ObservableKind::Fqdn,
        "alias.example.org",
    ));
    land(
        &stack,
        ids[2],
        ace_core::tree::ObservableId(domain),
        "dns",
        &dns,
    )
    .await;
    let alias = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id=$1 AND value='alias.example.org'",
    )
    .bind(ids[2])
    .fetch_one(db)
    .await
    .unwrap();
    land(
        &stack,
        ids[2],
        ace_core::tree::ObservableId(alias),
        "alias",
        &stub_result("dns_analysis", "Alias details"),
    )
    .await;
    assert!(browser.await.unwrap().unwrap().success());
    let decisions: Vec<(uuid::Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.disposition, c.comment FROM analysis.roots r
         LEFT JOIN analysis.alert_comments c ON c.root_id=r.id
         WHERE r.disposition IS NOT NULL OR c.id IS NOT NULL ORDER BY r.alerted_at DESC",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        decisions,
        [
            (
                ids[1],
                "FALSE_POSITIVE".into(),
                Some("Checked sender".into())
            ),
            (ids[2], "FALSE_POSITIVE".into(), None),
            (ids[4], "REVIEWED".into(), None)
        ]
    );
    use sqlx::Row;
    let report = crate::workspace_metrics::baseline(&stack).await;
    for group in ["casefile expansion", "casefile investigation"] {
        assert!(
            report
                .iter()
                .any(|row| row.get::<&str, _>("cohort") == group
                    && row.get::<i64, _>("reviews") == 1),
            "{group}"
        );
    }
}

#[tokio::test]
async fn casefile_facets_count_matching_queues_and_keep_unavailable_links() {
    let (stack, alice, session) = signed_in(trial("casefile")).await;
    join_group(&stack, &alice, "Testers").await;
    list_alert(&stack, "Other", "2026-01-12T10:35:00Z", None).await;
    for n in 0..14 {
        let id = list_alert(
            &stack,
            "Invoice",
            "2026-01-12T10:35:00Z",
            (n == 1).then_some("FALSE_POSITIVE"),
        )
        .await;
        sqlx::query("UPDATE analysis.roots SET queue=$2 WHERE id=$1")
            .bind(id)
            .bind(format!("desk-{n}"))
            .execute(stack.test_db.db().pool())
            .await
            .unwrap();
    }
    let url = "?workspace=casefile&f=description:Invoice";
    let html = get(&stack, &session, &format!("/{url}")).await;
    let refresh = get(&stack, &session, &format!("/alerts/list{url}")).await;
    assert!(html.contains(&refresh));
    let mut counted = 0;
    let mut missing = 0;
    for facet in refresh.split("<a class=\"facet\"").skip(1) {
        let tag = facet.split("</a>").next().unwrap();
        let href = attribute(tag, "href").unwrap().replace("&#38;", "&");
        let matching = get(&stack, &session, &href).await;
        assert!(!matching.contains(">Other<"));
        let total = matching
            .split("<p class=\"count\">")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        if tag.contains("Unavailable") {
            missing += 1;
        } else {
            counted += 1;
            assert!(
                tag.contains(&format!("<b>{total}</b>")),
                "{tag} matched {total}"
            );
        }
    }
    assert_eq!(counted, 12);
    assert!(missing > 0);
}

#[tokio::test]
async fn casefile_report_preserves_deep_evidence_for_a_reader_without_write_access() {
    let (stack, alice, session) = signed_in(trial("casefile")).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let db = stack.test_db.db();
    let mut tx = db.begin().await.unwrap();
    let mut previous = None;
    for index in 0..24 {
        let observable = ace_results::NewObservable::new(
            ace_results::ObservableKind::Fqdn,
            format!("node-{index}.example.org"),
        );
        let node = ace_core::tree::upsert_observable(&mut tx, id, &observable)
            .await
            .unwrap()
            .id;
        if let Some(on) = previous {
            let result = ace_core::tree::insert_result(
                &mut tx,
                id,
                on,
                "dns",
                &stub_result("dns_analysis", "DNS response"),
            )
            .await
            .unwrap();
            ace_core::tree::add_result_addition(&mut tx, id, result, node, None)
                .await
                .unwrap();
        }
        previous = Some(node);
    }
    tx.commit().await.unwrap();
    let page = get(
        &stack,
        &session,
        &format!("/alerts/{id}?workspace=casefile"),
    )
    .await;
    let tree = page.split("id=\"alert-tree\"").nth(1).unwrap();
    assert!(tree.contains("node-23.example.org"));
    assert_eq!(tree.matches("data-module=\"dns\"").count(), 23);
    assert!(page.contains("Read only"));
    assert_eq!(page.matches(r#"id="owner-notice""#).count(), 1);
    let header = page
        .split_once(r#"<header class="alert-header""#)
        .unwrap()
        .1;
    assert!(
        header
            .split_once("</header>")
            .unwrap()
            .0
            .contains("owner-notice")
    );
    assert!(!page.contains("action=\"/alerts/owner\""));
    assert!(!page.contains("id=\"alert-disposition\""));
    assert!(!page.contains("Invalidate cache"));
}

#[tokio::test]
async fn casefile_explains_refused_searches_without_logging_the_pattern_per_facet() {
    let (stack, alice, session) = signed_in(trial("casefile")).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'host' || n || '.many.example' FROM generate_series(1, 501) n",
    )
    .bind(id)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    for path in ["/", "/alerts/list"] {
        let url = format!("{path}?workspace=casefile&f=observable_pattern:fqdn:%2A.many.example");
        let page = get(&stack, &session, &url).await;
        assert!(page.contains("matches more than 500 observables"));
        assert!(page.contains("<b>Unavailable</b>"));
        assert!(
            !logs
                .text()
                .lines()
                .any(|line| line.contains(" WARN ") && line.contains("many.example"))
        );
    }
}

#[tokio::test]
async fn casefile_count_failures_keep_links_and_report_each_error_once() {
    let (stack, alice, session) = signed_in(trial("casefile")).await;
    join_group(&stack, &alice, "Testers").await;
    list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", Some("REVIEWED")).await;
    let db = stack.test_db.db().pool();
    // The base list has no disposition filter. Fail only the facet queries.
    sqlx::raw_sql(
        "ALTER FUNCTION analysis.filtered_alerts(jsonb) RENAME TO real_alerts;
         CREATE FUNCTION analysis.filtered_alerts(f jsonb) RETURNS SETOF analysis.roots
         LANGUAGE plpgsql STABLE AS $$
         BEGIN
            IF f->'disposition' ? 'FALSE_POSITIVE' THEN
                RAISE EXCEPTION 'facet failure' USING ERRCODE = current_setting('test.failure');
            END IF;
            IF f->'disposition' ? 'IGNORE' AND current_setting('test.multiple') = 'yes' THEN
                RAISE EXCEPTION 'facet failure' USING ERRCODE = '57014';
            END IF;
            RETURN QUERY SELECT * FROM analysis.real_alerts(f);
         END $$;
         ALTER FUNCTION analysis.filtered_alerts(jsonb) SET test.failure = '57014';
         ALTER FUNCTION analysis.filtered_alerts(jsonb) SET test.multiple = 'no';",
    )
    .execute(db)
    .await
    .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    for (failures, setup) in [
        (Some(1), None),
        (
            Some(2),
            Some("ALTER FUNCTION analysis.filtered_alerts(jsonb) SET test.multiple = 'yes'"),
        ),
        (
            None,
            Some("ALTER FUNCTION analysis.filtered_alerts(jsonb) SET test.failure = '22023'"),
        ),
    ] {
        if let Some(setup) = setup {
            sqlx::raw_sql(setup).execute(db).await.unwrap();
        }
        logs.clear();
        let page = get(
            &stack,
            &session,
            "/?workspace=casefile&f=description:Invoice",
        )
        .await;
        assert!(page.contains(">Invoice<"));
        let facets: Vec<_> = page
            .split("<a class=\"facet\"")
            .skip(1)
            .map(|link| link.split("</a>").next().unwrap())
            .collect();
        let failed = facets
            .iter()
            .find(|link| link.contains(">FALSE_POSITIVE<"))
            .unwrap();
        assert!(
            attribute(failed, "href")
                .unwrap()
                .contains("FALSE_POSITIVE")
        );
        assert!(failed.contains("<b>Unavailable</b>"));
        let text = logs.text();
        let records: Vec<_> = text
            .lines()
            .filter(|line| line.contains("Casefile count"))
            .collect();
        assert_eq!(records.len(), 1, "{records:?}");
        let record = records[0];
        assert!(record.contains(&format!("actor={alice}")), "{record}");
        let unavailable = facets
            .iter()
            .filter(|link| link.contains("Unavailable"))
            .count();
        if let Some(failures) = failures {
            assert_eq!(unavailable, failures);
            assert!(
                facets
                    .iter()
                    .any(|link| link.contains(">REVIEWED<") && link.contains("<b>1</b>"))
            );
            contains_all(
                record,
                &[" WARN ", "took longer", &format!("affected={failures}")],
            );
        } else {
            assert_eq!(unavailable, facets.len());
            contains_all(record, &[" ERROR ", "facet failure", "error.sources="]);
        }
    }
}
