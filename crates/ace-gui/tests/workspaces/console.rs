use super::*;

#[tokio::test]
async fn console_requires_trial_access_on_both_screens() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let urls = [
        "/?workspace=console".to_string(),
        format!("/alerts/{id}?workspace=console"),
    ];
    for url in &urls {
        let page = get(&stack, &session, url).await;
        assert_eq!(
            attribute(&page, "data-renderer").as_deref(),
            Some("classic")
        );
        assert!(!page.contains("/static/console."));
    }
    join_group(&stack, &alice, "Testers").await;
    for url in &urls {
        let page = get(&stack, &session, url).await;
        assert_eq!(
            attribute(&page, "data-renderer").as_deref(),
            Some("console")
        );
        contains_all(&page, &["/static/console.", "id=\"bench-tabs\""]);
        assert!(!page.contains("/static/ace."));
    }
}

async fn set_rule(stack: &Stack, ids: &[uuid::Uuid], rule: &str) {
    sqlx::query(
        "UPDATE analysis.roots SET origin=jsonb_build_object('details',
         jsonb_build_object('hunt_metadata', jsonb_build_object('uuid',$2::text)))
         WHERE id=ANY($1)",
    )
    .bind(ids)
    .bind(rule)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback"]
async fn console_browser() {
    let (stack, alice, _, ids, domain) = mail_queue(trial("console")).await;
    set_rule(&stack, &ids[..4], "mail-delivery").await;
    set_rule(&stack, &ids[5..7], "account-activity").await;
    let check = |phase: &str| browser_check(&stack, "tests/console_browser.py", &[phase]);
    assert!(check("reader").await.unwrap().unwrap().success());
    grant_to(&stack, &alice, "alert", "write").await;
    let db = stack.test_db.db().pool();
    let mut updates = sqlx::postgres::PgListener::connect_with(db).await.unwrap();
    updates.listen("ace_rs_results").await.unwrap();
    let mut browser = check("analyst");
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
        ace_results::ObservableKind::Ipv4,
        "192.0.2.10",
    ));
    land(
        &stack,
        ids[2],
        ace_core::tree::ObservableId(domain),
        "dns",
        &dns,
    )
    .await;
    let reviewing = async {
        loop {
            if sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM workspace_metrics.events WHERE kind='selection' AND alert IS NULL",
            ).await > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        status = &mut browser => panic!("browser exited before bulk review: {status:?}"),
        () = reviewing => {}
    }
    let new = list_alert(
        &stack,
        "Mail review / Late delivery",
        "2026-01-12T10:46:00Z",
        None,
    )
    .await;
    set_rule(&stack, &[new], "mail-delivery").await;
    assert!(browser.await.unwrap().unwrap().success());
    let decisions: Vec<(uuid::Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.disposition, c.comment FROM analysis.roots r
         LEFT JOIN analysis.alert_comments c ON c.root_id=r.id
         WHERE r.disposition IS NOT NULL OR c.id IS NOT NULL",
    )
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        decisions,
        [(ids[0], "REVIEWED".into(), Some("Checked".into()))]
    );
}

#[tokio::test]
async fn console_groups_only_the_rules_on_this_page() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    join_group(&stack, &alice, "Testers").await;
    let mut ids = vec![];
    for i in 0..6 {
        let time = format!("2026-01-12T10:3{i}:00Z");
        ids.push(list_alert(&stack, "Same title", &time, None).await);
    }
    set_rule(&stack, &ids[2..], "mail<rule>").await;
    set_rule(&stack, &ids[..1], "  ").await;
    let path = "/?size=3&sort=alert_date&dir=desc&workspace=console";
    let page = get(&stack, &session, path).await;
    contains_all(
        &page,
        &["Rules on this page", "mail&#60;rule&#62;", "3 on this page"],
    );
    assert_eq!(page.matches("data-preview=").count(), 3);
    assert!(!page.contains(&ids[2].to_string()));
    let mut after = attribute(&page, "data-refresh").unwrap();
    after.push_str(&format!("&after=alert_date.desc.{}", ids[3]));
    let fragment = get(&stack, &session, &after).await;
    contains_all(&fragment, &["mail&#60;rule&#62;", "1 on this page"]);
    assert_eq!(fragment.matches("data-rule=").count(), 1);
    for id in &ids[..3] {
        assert!(fragment.contains(&format!("data-preview=\"{id}\"")));
    }
}

#[tokio::test]
async fn rule_lookup_checks_permissions_and_page_limits() {
    let (stack, alice, _) = signed_in(trial("console")).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    set_rule(&stack, &[id], "delivery").await;
    let bob = user(&stack, "bob").await;
    assert!(matches!(
        stack.service.alert_rules(&bob, &[id]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    let oversized = vec![id; ace_service::MAX_ALERTS_PAGE as usize + 1];
    assert!(matches!(
        stack.service.alert_rules(&alice, &oversized).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    set_rule(&stack, &[id], &"a".repeat(257)).await;
    assert!(
        stack
            .service
            .alert_rules(&alice, &[id])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn console_refresh_refuses_access_revoked_before_the_rule_lookup() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    join_group(&stack, &alice, "Testers").await;
    list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let url = "/alerts/list?workspace=console";
    assert!(get(&stack, &session, url).await.contains("Invoice"));

    // Hold the list query after the first read grant check.
    let mut lock = stack.test_db.db().pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE analysis.roots IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let refresh = stack.get(url).header("cookie", cookie(&session)).send();
    let revoke = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM pg_locks WHERE relation='analysis.roots'::regclass
             AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
             AND NOT granted)",
        )
        .fetch_one(&mut *lock)
        .await
        .unwrap()
        {}
        revoke_alert_grant(&stack, &alice, "read").await;
        lock.commit().await.unwrap();
    };
    let log = ace_testkit::LogCapture::this_thread();
    let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(refresh, revoke)
    })
    .await
    .expect("refresh blocked");
    assert_eq!(response.unwrap().status(), StatusCode::FORBIDDEN);
    assert!(log.text().lines().any(|line| line.contains("WARN")
        && line.contains("alert_rules")
        && line.contains("permission denied")));
    assert!(!log.text().contains("could not refresh alert rules"));
}

#[tokio::test]
async fn console_logs_a_failed_rule_lookup_on_load_and_refresh() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    sqlx::query("ALTER TABLE analysis.roots RENAME COLUMN origin TO missing_origin")
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let classic = get(&stack, &session, "/?workspace=classic").await;
    contains_all(&classic, &["Invoice", &id.to_string()]);

    for url in ["/?workspace=console", "/alerts/list?workspace=console"] {
        let log = ace_testkit::LogCapture::this_thread();
        let response = stack
            .get(url)
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{url}"
        );
        let logs = log.text();
        assert!(
            logs.lines().any(|line| {
                line.contains(" ERROR ")
                    && line.contains(r#"column "origin" does not exist"#)
                    && (url.starts_with("/?") || line.contains(&format!("actor={alice}")))
            }),
            "missing rule lookup failure for {url}: {logs}"
        );
    }
}

#[tokio::test]
async fn console_keeps_interleaved_rules_separate_on_load_and_refresh() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    join_group(&stack, &alice, "Testers").await;
    let first = list_alert(&stack, "Same title", "2026-01-12T10:35:00Z", None).await;
    let other = list_alert(&stack, "Same title", "2026-01-12T10:34:00Z", None).await;
    let last = list_alert(&stack, "Same title", "2026-01-12T10:33:00Z", None).await;
    set_rule(&stack, &[first, last], "sender").await;
    set_rule(&stack, &[other], "delivery").await;
    let page = get(
        &stack,
        &session,
        "/?workspace=console&sort=alert_date&dir=desc",
    )
    .await;
    let refresh = attribute(&page, "data-refresh").unwrap();
    for html in [page, get(&stack, &session, &refresh).await] {
        let groups: Vec<_> = html
            .split("<tbody>")
            .skip(1)
            .map(|body| {
                (
                    attribute(body, "data-rule").unwrap(),
                    crate::alert_list::row_ids(body),
                )
            })
            .collect();
        assert_eq!(
            groups,
            [
                (
                    "sender".to_owned(),
                    vec![first.to_string(), last.to_string()]
                ),
                ("delivery".to_owned(), vec![other.to_string()]),
            ]
        );
    }
}

#[tokio::test]
async fn console_sorts_alerts_in_the_saved_column_order() {
    let (stack, alice, session) = signed_in(trial("console")).await;
    join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    set_rule(&stack, &[id], "delivery").await;
    let columns = ace_service::PreferenceKey::ManageColumns
        .parse(serde_json::json!({"order": ["owner", "description", "date"], "hidden": []}))
        .unwrap();
    stack
        .service
        .set_preference(&alice, &columns)
        .await
        .unwrap();

    let page = get(
        &stack,
        &session,
        "/?workspace=console&sort=description&dir=desc",
    )
    .await;
    let refresh = attribute(&page, "data-refresh").unwrap();
    for html in [page, get(&stack, &session, &refresh).await] {
        let table = html
            .split_once(r#"<table class="console-list">"#)
            .unwrap()
            .1;
        let (header, rows) = table.split_once("</thead>").unwrap();
        assert!(
            header.contains(r#"sort=description&#38;dir=asc">Alert (1)↓</a>"#),
            "{header}"
        );
        let (left, right) = header.split_once(">Alert (1)").unwrap();
        assert!(left.contains(">Owner</a>"));
        assert!(right.contains(">Date ("));
        assert_eq!(
            attribute(rows, "colspan").unwrap(),
            header.matches("</th>").count().to_string()
        );
        let (before, after) = rows.split_once(&format!("data-preview=\"{id}\"")).unwrap();
        assert!(before.contains(r#"data-col-id="owner""#));
        assert!(after.contains(r#"data-col-id="date""#));
    }
}
