use crate::common::*;

fn qa_time(seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0).expect("a time")
}

fn fixture_qa_rule(
    uuid: &str,
    name: &str,
    status: ace_service::QaStatus,
) -> ace_service::QaRuleSummary {
    ace_service::QaRuleSummary {
        signature_uuid: uuid.to_owned(),
        name: name.to_owned(),
        status,
        enabled: Some(true),
        namespace: Some(HOSTILE.to_owned()),
        path: Some(HOSTILE.to_owned()),
        tags: vec![HOSTILE.to_owned()],
        match_count: 7,
        stored_count: 3,
        version_count: 2,
        first_match_at: Some(qa_time(0)),
        last_match_at: Some(qa_time(60)),
    }
}

fn fixture_qa_match(id: i64, uuid: &str, version: &str, alerted: bool) -> ace_service::QaMatch {
    ace_service::QaMatch {
        id,
        signature_uuid: uuid.to_owned(),
        signature_version: version.to_owned(),
        rule: HOSTILE.to_owned(),
        namespace: HOSTILE.to_owned(),
        ruleset: Some(HOSTILE.to_owned()),
        sha256: "ab".repeat(32),
        file_path: HOSTILE.to_owned(),
        file_size: Some(1536),
        root: uuid::Uuid::from_u128(9),
        alerted,
        observable_id: 1,
        hit_count: 2,
        first_seen: qa_time(0),
        last_seen: qa_time(30),
        expires_at: qa_time(86_400),
    }
}

/// The area's view functions, called directly: the hub, the list with its filters and pages, a rule's
/// page with its versions and files, with and without `signature:download` and `signature:qa_purge`, a
/// match's page with its meta, the purge's confirm and its answer, each with a rule's and a file's
/// hostile text escaped, a link only percent-encoded, and nothing inline.
#[test]
fn the_signatures_views_draw_rules_versions_files_and_purges() {
    use ace_gui::signatures::{
        ConfirmPurgePage, HubPage, ListForm, MatchPage, PurgedPage, RulePage, YaraQaPage,
        list_view, match_row, match_view, rule_href, rule_view, short_version, size,
    };
    use ace_service::{
        QaMatchDetail, QaMatchPage, QaMatchSummary, QaRuleDetail, QaRulePage, QaRuleset, QaStatus,
        QaStringSummary, QaVersion,
    };
    let layout = || {
        Layout::new(
            "n",
            Theme::default(),
            Some("analyst".to_owned()),
            "/signatures",
        )
    };
    let encoded = "%22%3E%3Cscript%3Ealert%28%27x%27%29%3C%2Fscript%3E%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E%26amp%3B";
    assert_eq!(
        rule_href(HOSTILE),
        format!("/signatures/yara-qa/rules/{encoded}")
    );
    assert_eq!(size(10), "10 B");
    assert_eq!(size(1536), "1.5 KB");
    assert_eq!(size(3 << 30), "3.0 GB");
    assert_eq!(short_version(&"c".repeat(40)), "cccccccccc");
    assert_eq!(short_version("unknown"), "unknown");

    let hub = drawn_safely(&HubPage {
        layout: layout(),
        modules: vec![ace_gui::admin::Module {
            href: "/signatures/yara-qa",
            title: "Yara QA Results",
            description: "d",
        }],
    });
    assert!(
        hub.contains(r#"<a href="/signatures/yara-qa"><b>Yara QA Results</b>"#),
        "{hub}"
    );

    // the list
    let ruleset = QaRuleset {
        key: "k".repeat(64),
        commit: "c".repeat(40),
        built_at: qa_time(0),
        qa_rules_recorded: true,
    };
    let page = QaRulePage {
        rules: vec![
            fixture_qa_rule(HOSTILE, HOSTILE, QaStatus::Qa),
            fixture_qa_rule("plain", "plain", QaStatus::NotQa),
        ],
        total: 5,
        ruleset: Some(ruleset.clone()),
    };
    let mut form =
        ListForm::parse("q=%3Cb%3E&status=&sort=match_count&descending=true&limit=2&offset=2")
            .expect("a form");
    assert_eq!(form.q, "<b>");
    assert_eq!(form.status, "");
    let list = drawn_safely(&YaraQaPage {
        layout: layout(),
        view: list_view(form.clone(), &page),
    });
    assert!(
        list.contains(&format!(
            r#"<a href="/signatures/yara-qa/rules/{encoded}"><b>{HOSTILE_ESCAPED}</b></a>"#
        )),
        "{list}"
    );
    assert!(list.contains(r#"<a href="/signatures/yara-qa/rules/plain">"#));
    assert!(list.contains(r#"value="&#60;b&#62;""#), "{list}");
    assert!(
        list.contains(r#"<option value="" selected>All</option>"#),
        "{list}"
    );
    assert!(
        list.contains(r#"<option value="match_count" selected>"#),
        "{list}"
    );
    assert!(list.contains("3–4 of 5"), "{list}");
    assert!(list.contains("q=%3Cb%3E&#38;status=&#38;has_matches=&#38;sort=match_count&#38;descending=true&#38;limit=2&#38;offset=0\" rel=\"prev\""), "{list}");
    assert!(list.contains("offset=4\" rel=\"next\""), "{list}");
    assert!(!list.contains("class=\"warning\""), "{list}");
    form.offset = 0;
    let none = QaRulePage {
        rules: vec![],
        total: 0,
        ruleset: None,
    };
    let empty = drawn_safely(&YaraQaPage {
        layout: layout(),
        view: list_view(form, &none),
    });
    assert!(empty.contains("No signatures match these filters."));
    assert!(empty.contains("No ruleset has been built yet"), "{empty}");
    assert!(!empty.contains("rel=\"prev\"") && !empty.contains("rel=\"next\""));
    for bad in [
        "status=missing",
        "sort=bogus",
        "has_matches=maybe",
        "limit=x",
        "offset=-1",
    ] {
        assert!(ListForm::parse(bad).is_err(), "{bad}");
    }
    let defaults = ListForm::parse("").expect("a form");
    assert_eq!(defaults.status, "qa");
    assert_eq!(defaults.limit, 50);

    // a rule's page
    let current = "c".repeat(40);
    let detail = QaRuleDetail {
        rule: fixture_qa_rule(HOSTILE, HOSTILE, QaStatus::Qa),
        versions: vec![
            QaVersion {
                signature_version: current.clone(),
                rule: HOSTILE.to_owned(),
                namespace: HOSTILE.to_owned(),
                match_count: 4,
                stored_count: 2,
                first_match_at: qa_time(0),
                last_match_at: qa_time(60),
            },
            QaVersion {
                signature_version: HOSTILE.to_owned(),
                rule: HOSTILE.to_owned(),
                namespace: HOSTILE.to_owned(),
                match_count: 3,
                stored_count: 1,
                first_match_at: qa_time(0),
                last_match_at: qa_time(10),
            },
        ],
        ruleset: Some(ruleset.clone()),
    };
    let matches = QaMatchPage {
        matches: vec![
            fixture_qa_match(12, HOSTILE, HOSTILE, true),
            fixture_qa_match(11, HOSTILE, &current, false),
        ],
        next: Some(11),
    };
    let full = drawn_safely(&RulePage {
        layout: layout(),
        view: rule_view(&detail, Some(HOSTILE), Some(20), &matches, true, true),
    });
    let rule = format!("/signatures/yara-qa/rules/{encoded}");
    // a query encodes a space as +
    let query = encoded.replace("%20", "+");
    for part in [
        format!(
            r#"<a href="{rule}?version=cccccccccccccccccccccccccccccccccccccccc"><code title="{current}">cccccccccc</code></a> <span class="badge current">current</span>"#
        ),
        format!(r#"<b><code title="{HOSTILE_ESCAPED}">{HOSTILE_ESCAPED}</code></b>"#),
        format!(
            r#"<a href="/api/yara-qa/v1/rules/{encoded}/download?version={query}" title="password: infected">Download all (this version)</a>"#
        ),
        format!(r#"<a href="{rule}/purge?version={query}">Purge this version…</a>"#),
        format!(
            r#"<a href="{rule}/purge?version={query}" title="every version but the one loaded now">Purge older versions… (1 files of 1 version)</a>"#
        ),
        format!(r#"<form method="get" action="{rule}/purge" id="qa-files">"#),
        r#"<input type="checkbox" name="match_id" value="12""#.to_owned(),
        format!(r#"<button type="submit" formaction="{rule}/download""#),
        "<button type=\"submit\">Purge selected…</button>".to_owned(),
        r#"<a href="/api/yara-qa/v1/matches/12/download" title="password: infected">Download</a>"#
            .to_owned(),
        format!(
            r#"<a href="/alerts/{}">Alert</a>"#,
            uuid::Uuid::from_u128(9)
        ),
        r#"<a href="/signatures/yara-qa/matches/11">Match</a>"#.to_owned(),
        format!(r#"<a href="{rule}?version={query}">First</a>"#),
        format!(r#"<a href="{rule}?version={query}&#38;after=11" rel="next">Next</a>"#),
        format!("<td class=\"qa-text\">{HOSTILE_ESCAPED}</td>"),
        "1.5 KB".to_owned(),
        "Loaded now: commit cccccccccc".to_owned(),
    ] {
        assert!(full.contains(&part), "{part}: {full}");
    }
    // the second file's root isn't an alert
    assert_eq!(full.matches(">Alert</a>").count(), 1);
    let reader = drawn_safely(&RulePage {
        layout: layout(),
        view: rule_view(&detail, None, None, &matches, false, false),
    });
    for absent in [
        "checkbox",
        "<form method=\"get\"",
        "/download",
        "/purge",
        "First</a>",
        "All versions",
    ] {
        assert!(!reader.contains(absent), "{absent}: {reader}");
    }
    assert!(reader.contains("rel=\"next\""));

    // a match's page
    let mut meta = serde_json::Map::new();
    meta.insert(
        "description".to_owned(),
        serde_json::Value::String(HOSTILE.to_owned()),
    );
    let shown = drawn_safely(&MatchPage {
        layout: layout(),
        view: match_view(
            &QaMatchDetail {
                qa_match: fixture_qa_match(12, HOSTILE, HOSTILE, true),
                summary: Some(QaMatchSummary {
                    meta,
                    tags: vec![HOSTILE.to_owned()],
                    commit: Some(HOSTILE.to_owned()),
                    strings: vec![QaStringSummary {
                        identifier: HOSTILE.to_owned(),
                        count: 3,
                        first_offset: 255,
                    }],
                }),
            },
            false,
        ),
    });
    for part in [
        format!(
            r#"<td class="qa-text"><code>{HOSTILE_ESCAPED}</code></td><td>3</td><td><code>0xff</code></td>"#
        ),
        format!(
            r#"<pre class="qa-meta">{{
  &#34;description&#34;: &#34;\{HOSTILE_ESCAPED}"#
        ),
        r#"<a href="/api/yara-qa/v1/matches/12/record">Full match record (JSON)</a>"#.to_owned(),
        format!(r#"<a href="{rule}">{HOSTILE_ESCAPED}</a>"#),
    ] {
        assert!(shown.contains(&part), "{part}: {shown}");
    }
    assert!(
        !shown.contains("/download"),
        "no download without signature:download"
    );
    let bare = drawn_safely(&MatchPage {
        layout: layout(),
        view: match_view(
            &QaMatchDetail {
                qa_match: fixture_qa_match(13, "u", "v", false),
                summary: None,
            },
            true,
        ),
    });
    assert!(bare.contains("The record isn't one the YARA module writes"));
    assert!(bare.contains("(not an alert)"));
    assert!(bare.contains(r#"href="/api/yara-qa/v1/matches/13/download""#));

    // the confirm and the answer
    let confirm = drawn_safely(&ConfirmPurgePage {
        layout: layout(),
        view: ace_gui::signatures::PurgeView {
            rule: HOSTILE.to_owned(),
            rule_href: rule.clone(),
            action: format!("{rule}/purge"),
            versions: vec![],
            matches: vec![match_row(
                &fixture_qa_match(12, HOSTILE, HOSTILE, true),
                false,
            )],
            files: 1,
            reason: HOSTILE.to_owned(),
            max_reason: 1024,
            problem: Some(HOSTILE.to_owned()),
        },
    });
    for part in [
        format!("<h1>Purge 1 stored file of {HOSTILE_ESCAPED}?</h1>"),
        format!(r#"<form method="post" action="{rule}/purge" class="fields">"#),
        r#"<input type="hidden" name="match_id" value="12">"#.to_owned(),
        format!(r#"maxlength="1024" rows="3">{HOSTILE_ESCAPED}</textarea>"#),
        format!("Nothing was purged: {HOSTILE_ESCAPED}"),
        format!(r#"<a href="{rule}">Cancel</a>"#),
    ] {
        assert!(confirm.contains(&part), "{part}: {confirm}");
    }
    let purged = drawn_safely(&PurgedPage {
        layout: layout(),
        uuid: HOSTILE.to_owned(),
        rule_href: rule.clone(),
        purged: 500,
        remaining: 3,
        again: Some(format!("{rule}/purge?version=v")),
    });
    assert!(
        purged.contains(&format!(
            "Purged 500 stored files of <code>{HOSTILE_ESCAPED}</code>. 3 more are left"
        )),
        "{purged}"
    );
    assert!(purged.contains(&format!(
        r#"<p data-workspace-return><a href="{rule}">Back to the rule</a>"#
    )));
    assert!(purged.contains(&format!(
        r#"<a href="{rule}/purge?version=v">Purge again…</a>"#
    )));
}

/// A kept QA match, as the core's recorder writes one, with a hostile file path and meta.
async fn gui_qa_match(
    stack: &Stack,
    uuid: &str,
    version: &str,
    alert: Option<uuid::Uuid>,
    n: u8,
) -> i64 {
    let root = alert.unwrap_or_else(uuid::Uuid::new_v4);
    sqlx::query_scalar(
        "INSERT INTO yara.qa_matches
             (signature_uuid, signature_version, rule, namespace, sha256, file_path, root_id,
              observable_id, match, expires_at)
         VALUES ($1, $2, $3, 'ns', $4, $5, $6, 1, $7, now() + interval '30 days')
         RETURNING id",
    )
    .bind(uuid)
    .bind(version)
    .bind(HOSTILE)
    .bind(format!("{n:02x}").repeat(32))
    .bind(HOSTILE)
    .bind(root)
    .bind(serde_json::json!({
        "rule": HOSTILE, "namespace": "ns",
        "meta": {"uuid": uuid, "modifiers": "qa", "description": HOSTILE},
        "tags": ["candidate"], "commit": version, "ruleset": null, "target": "a",
        "strings": [[4, "$a", {"base64": "RVZJTA=="}]], "context": [], "match_context": [],
    }))
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("a QA match")
}

async fn qa_rows(stack: &Stack) -> i64 {
    sqlx_count(&stack.test_db, "SELECT count(*) FROM yara.qa_matches").await
}

/// The area through the server: signed out goes to the login; without `signature:read` every page and
/// form is 403 and the layout has no Signatures link; with it the hub, the list, a rule with a hostile
/// uuid by its encoded link, and a match draw, with no downloads or purges; `signature:download` adds
/// the API's download links and Download selected, which goes on to the API; `signature:qa_purge` adds
/// the purges, whose confirm lists what goes and refuses what isn't the rule's, and whose post, from this
/// site only, removes it with one audit row carrying the reason. Each refusal changes nothing.
#[tokio::test]
async fn the_signatures_area_needs_signature_read_then_download_and_purge() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let pool = stack.test_db.db().pool().clone();
    sqlx::query(
        "INSERT INTO yara.rulesets
             (key, commit, tree, sources_sha256, yara_x_version, files, left_out, qa_rules)
         VALUES (repeat('b', 64), 'c0ffee', 'tree', 'sources', $1, '[]', '[]', $2)",
    )
    .bind(ace_core::rulesets::YARA_X_VERSION)
    .bind(serde_json::json!([
        {"namespace": "ns", "path": "ns/qa.yar", "name": "qa_rule", "uuid": HOSTILE,
         "enabled": true, "tags": ["candidate"]},
        {"namespace": "ns", "path": "ns/new.yar", "name": "never_matched", "uuid": "never",
         "enabled": false, "tags": []},
    ]))
    .execute(&pool)
    .await
    .expect("a ruleset");
    let alert_root = uuid::Uuid::new_v4();
    let first = gui_qa_match(&stack, HOSTILE, "c0ffee", Some(alert_root), 1).await;
    let second = gui_qa_match(&stack, HOSTILE, "old", None, 2).await;
    let third = gui_qa_match(&stack, HOSTILE, "old", None, 3).await;
    let other = gui_qa_match(&stack, "other-rule", "c0ffee", None, 4).await;
    let encoded = "%22%3E%3Cscript%3Ealert%28%27x%27%29%3C%2Fscript%3E%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E%26amp%3B";
    let rule = format!("/signatures/yara-qa/rules/{encoded}");

    for (path, back) in [
        ("/signatures", "/login?next=%2Fsignatures"),
        ("/signatures/yara-qa", "/login?next=%2Fsignatures%2Fyara-qa"),
    ] {
        let page = stack.get(path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(location(&page), back);
    }
    let post = stack
        .post(
            &format!("{rule}/purge"),
            &[("match_id", &first.to_string())],
        )
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&post), "/login");

    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    let purge = |form: Vec<(&'static str, String)>| {
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        stack
            .post(&format!("{rule}/purge"), &form)
            .header("cookie", cookie(&session))
            .send()
    };
    let audit = stack.audit_count().await;
    for path in [
        "/signatures".to_owned(),
        "/signatures/yara-qa".to_owned(),
        rule.clone(),
        format!("/signatures/yara-qa/matches/{first}"),
        format!("{rule}/purge?match_id={first}"),
        format!("{rule}/download?match_id={first}"),
    ] {
        let page = get(path.clone()).await.expect("answered");
        assert_eq!(page.status(), StatusCode::FORBIDDEN, "{path}");
        assert!(
            page.text()
                .await
                .expect("a page")
                .contains("signature:read"),
            "{path}"
        );
    }
    let refused = purge(vec![("match_id", first.to_string())])
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let home = get("/".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(!home.contains(r#"href="/signatures""#), "{home}");

    // signature:read: the pages, with no downloads or purges
    grant_to(&stack, &alice, "signature", "read").await;
    let hub = get("/signatures".to_owned()).await.expect("answered");
    assert_eq!(hub.status(), StatusCode::OK);
    let hub = hub.text().await.expect("a page");
    assert!(
        hub.contains(r#"<a href="/signatures" aria-current="page">Signatures</a>"#),
        "{hub}"
    );
    assert!(
        hub.contains(r#"<a href="/signatures/yara-qa"><b>Yara QA Results</b>"#),
        "{hub}"
    );
    let list = get("/signatures/yara-qa".to_owned())
        .await
        .expect("answered");
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.text().await.expect("a page");
    assert!(
        list.contains(&format!(r#"<a href="{rule}"><b>qa_rule</b></a>"#)),
        "{list}"
    );
    assert!(list.contains(r#"<a href="/signatures/yara-qa/rules/never"><b>never_matched</b></a>"#));
    assert!(
        !list.contains("other-rule"),
        "not in QA mode, so not listed by default"
    );
    assert!(!list.contains("<script>alert"), "{list}");
    let all = get(
        "/signatures/yara-qa?status=&has_matches=true&sort=match_count&descending=true".to_owned(),
    )
    .await
    .expect("answered")
    .text()
    .await
    .expect("a page");
    assert!(
        all.contains("other-rule") && !all.contains("never_matched"),
        "{all}"
    );
    assert!(all.contains("1–2 of 2"), "{all}");
    let paged = get("/signatures/yara-qa?status=&limit=1&offset=1".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        paged.contains("2–2 of 3")
            && paged.contains("rel=\"prev\"")
            && paged.contains("rel=\"next\""),
        "{paged}"
    );

    let page = get(rule.clone()).await.expect("answered");
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        page.contains(&format!(
            r#"<td class="qa-text"><code>{HOSTILE_ESCAPED}</code></td>"#
        )),
        "{page}"
    );
    assert!(
        page.contains(r#"<a href="/signatures/yara-qa/matches"#),
        "{page}"
    );
    // no root of that id is an alert, so no file links to one
    assert!(!page.contains(&format!("/alerts/{alert_root}")), "{page}");
    assert!(
        page.contains(r#"<span class="badge current">current</span>"#),
        "{page}"
    );
    for absent in ["checkbox", "/download", "/purge"] {
        assert!(!page.contains(absent), "{absent}: {page}");
    }
    let old = get(format!("{rule}?version=old"))
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        old.contains(&format!("matches/{second}\""))
            && !old.contains(&format!("matches/{first}\"")),
        "{old}"
    );
    let shown = get(format!("/signatures/yara-qa/matches/{first}"))
        .await
        .expect("answered");
    assert_eq!(shown.status(), StatusCode::OK);
    let shown = shown.text().await.expect("a page");
    assert!(shown.contains("<code>0x4</code>"), "{shown}");
    assert!(shown.contains(&format!(
        r#"<a href="/api/yara-qa/v1/matches/{first}/record">"#
    )));
    assert!(!shown.contains("<script>alert"), "{shown}");

    for (path, status) in [
        (
            "/signatures/yara-qa?sort=bogus".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/yara-qa?limit=0".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/yara-qa/rules/nothing-here".to_owned(),
            StatusCode::NOT_FOUND,
        ),
        (format!("{rule}?after=x"), StatusCode::BAD_REQUEST),
        (
            "/signatures/yara-qa/matches/x".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/signatures/yara-qa/matches/{}", other + 1000),
            StatusCode::NOT_FOUND,
        ),
        // the confirm needs qa_purge before anything else
        (
            format!("{rule}/purge?match_id={first}"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
    let refused = purge(vec![("match_id", first.to_string())])
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(
        refused
            .text()
            .await
            .expect("a page")
            .contains("signature:qa_purge")
    );
    assert_eq!(qa_rows(&stack).await, 4);
    assert_eq!(stack.audit_count().await, audit + 1, "only the grant");

    // signature:download: the API's downloads
    grant_to(&stack, &alice, "signature", "download").await;
    let page = get(rule.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains(&format!(r#"<a href="/api/yara-qa/v1/rules/{encoded}/download" title="password: infected">Download all</a>"#)), "{page}");
    assert!(page.contains(&format!(
        r#"<a href="/api/yara-qa/v1/matches/{first}/download""#
    )));
    assert!(page.contains(&format!(
        r#"<button type="submit" formaction="{rule}/download""#
    )));
    assert!(!page.contains("/purge"), "{page}");
    let sent = get(format!(
        "{rule}/download?match_id={first}&match_id={second}"
    ))
    .await
    .expect("answered");
    assert_eq!(sent.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&sent),
        format!("/api/yara-qa/v1/rules/{encoded}/download?match_ids={first}%2C{second}")
    );
    for path in [
        format!("{rule}/download"),
        format!("{rule}/download?match_id=x"),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }

    // signature:qa_purge: the confirm, then the purge
    grant_to(&stack, &alice, "signature", "qa_purge").await;
    let audit = stack.audit_count().await;
    let page = get(rule.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains(&format!(r#"<a href="{rule}/purge?version=old" title="every version but the one loaded now">Purge older versions… (2 files of 1 version)</a>"#)), "{page}");
    let confirm = get(format!("{rule}/purge?match_id={first}"))
        .await
        .expect("answered");
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirm = confirm.text().await.expect("a page");
    assert!(
        confirm.contains("<h1>Purge 1 stored file of qa_rule?</h1>"),
        "{confirm}"
    );
    assert!(confirm.contains(&format!(
        r#"<input type="hidden" name="match_id" value="{first}">"#
    )));
    let by_version = get(format!("{rule}/purge?version=old"))
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        by_version.contains("<h1>Purge 2 stored files of qa_rule?</h1>"),
        "{by_version}"
    );
    assert!(by_version.contains(r#"<input type="hidden" name="version" value="old">"#));
    for (path, status) in [
        (format!("{rule}/purge"), StatusCode::BAD_REQUEST),
        (
            format!("{rule}/purge?version=old&match_id={first}"),
            StatusCode::BAD_REQUEST,
        ),
        (format!("{rule}/purge?match_id=x"), StatusCode::BAD_REQUEST),
        (
            format!("{rule}/purge?match_id={other}"),
            StatusCode::NOT_FOUND,
        ),
        (format!("{rule}/purge?version=nope"), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }

    // refusals that change nothing: from another site, a reason too long, no target, both
    let cross = stack
        .http
        .post(format!("{}{rule}/purge", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("match_id", first.to_string())])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    let long = purge(vec![
        ("match_id", first.to_string()),
        ("reason", "x".repeat(1025)),
    ])
    .await
    .expect("answered");
    assert_eq!(long.status(), StatusCode::BAD_REQUEST);
    let long = long.text().await.expect("a page");
    assert!(
        long.contains("Nothing was purged: a reason is at most 1024 characters"),
        "{long}"
    );
    assert!(long.contains(&format!("rows=\"3\">{}</textarea>", "x".repeat(1025))));
    for form in [
        vec![("reason", "why".to_owned())],
        vec![
            ("match_id", first.to_string()),
            ("version", "old".to_owned()),
        ],
        vec![("match_id", "x".to_owned())],
    ] {
        let refused = purge(form.clone()).await.expect("answered");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{form:?}");
    }
    assert_eq!(qa_rows(&stack).await, 4);
    assert_eq!(stack.audit_count().await, audit);

    // another rule's match, named in this rule's purge, stays
    let elsewhere = purge(vec![("match_id", other.to_string())])
        .await
        .expect("answered");
    assert_eq!(elsewhere.status(), StatusCode::OK);
    assert!(
        elsewhere
            .text()
            .await
            .expect("a page")
            .contains("Purged 0 stored files")
    );
    assert_eq!(qa_rows(&stack).await, 4);
    assert_eq!(
        stack.audit_count().await,
        audit,
        "a purge that finds nothing has no row"
    );

    let done = purge(vec![
        ("match_id", first.to_string()),
        ("reason", "<b>false positive</b>".to_owned()),
    ])
    .await
    .expect("answered");
    assert_eq!(done.status(), StatusCode::OK);
    let done = done.text().await.expect("a page");
    assert!(
        done.contains(&format!(
            "Purged 1 stored file of <code>{HOSTILE_ESCAPED}</code>."
        )),
        "{done}"
    );
    assert!(!done.contains("Purge again"));
    assert_eq!(qa_rows(&stack).await, 3);
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "purge_qa_matches");
    let details: String =
        sqlx::query_scalar("SELECT details::text FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .expect("a row");
    assert!(details.contains("<b>false positive</b>"), "{details}");

    let versions = purge(vec![("version", "old".to_owned())])
        .await
        .expect("answered");
    assert_eq!(versions.status(), StatusCode::OK);
    assert!(
        versions
            .text()
            .await
            .expect("a page")
            .contains("Purged 2 stored files")
    );
    assert_eq!(qa_rows(&stack).await, 1);
    assert_eq!(stack.audit_count().await, audit + 2);
    let _ = third;
}

const SVS_SHA: &str = "abababababababababababababababababababababababababababababababab";

const SVS_RULE: &str = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";

fn fixture_sample(label: Option<SampleLabel>) -> Sample {
    let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a time");
    Sample {
        sha256: SVS_SHA.to_owned(),
        rule_uuid: SVS_RULE.to_owned(),
        rule_name: HOSTILE.to_owned(),
        namespace: Some(HOSTILE.to_owned()),
        file_path: HOSTILE.to_owned(),
        file_size: Some(2048),
        capture_count: 2,
        stored: 1,
        missing: 1,
        missing_data: 1,
        unknown_version: 1,
        first_captured: at,
        last_captured: at,
        updated_at: at,
        latest_capture_id: 2,
        label,
        label_source: label.map(|_| VoteStrength::InheritedMulti),
        votes: SampleVotes {
            tp_inherited_multi: 1,
            ..SampleVotes::default()
        },
        retired: true,
        retired_by: Some(RecordedActor {
            kind: "user".to_owned(),
            id: "x".to_owned(),
            name: Some(HOSTILE.to_owned()),
        }),
        retired_at: Some(at),
        retired_reason: Some(HOSTILE.to_owned()),
    }
}

fn fixture_detail(refusal: Option<&str>) -> SampleDetail {
    let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a time");
    let alert = uuid::Uuid::from_u128(7);
    SampleDetail {
        sample: fixture_sample(Some(SampleLabel::Tp)),
        captures: vec![SampleCapture {
            id: 2,
            alert,
            observable: Some(3),
            rule_name: HOSTILE.to_owned(),
            namespace: None,
            signature_version: HOSTILE.to_owned(),
            rule_content_hash: None,
            file_path: HOSTILE.to_owned(),
            file_size: Some(10),
            yara_meta_tags: vec![HOSTILE.to_owned()],
            state: CaptureState::Stored,
            missing_reason: Some(MissingReason::MatchRecord),
            has_record: true,
            match_summary: Some(serde_json::json!({"string_match_count": 3})),
            yara_version: Some("1".to_owned()),
            created_at: at,
            stored_at: Some(at),
            updated_at: at,
            detections: vec![SampleDetection {
                detection: 9,
                verdict: Some(Verdict::Tp),
                verdict_source: Some(VerdictSource::InheritedMulti),
                override_verdict: None,
                override_by: None,
                override_set_at: None,
            }],
        }],
        relabel_refusal: refusal.map(str::to_owned),
    }
}

/// The samples views, called directly: the list with its filters, sorts, pages, exports and missing
/// counts, a sample with its captures and the forms its viewer may use, the deletion's confirm and its
/// answer, each with hostile text escaped and nothing inline.
#[test]
fn the_samples_views_draw_samples_captures_and_deletions() {
    let layout = || {
        Layout::new(
            "n",
            Theme::default(),
            Some("analyst".to_owned()),
            "/signatures",
        )
    };
    assert_eq!(
        sample_href(SVS_SHA, "a b/c"),
        format!("/signatures/samples/{SVS_SHA}/a%20b%2Fc")
    );
    let query = SampleQuery {
        filters: vec![FilterEntry::text("Label", false, &["tp"])],
        ..SampleQuery::default()
    };
    let missing = [MissingCount {
        rule_uuid: SVS_RULE.to_owned(),
        rule_name: HOSTILE.to_owned(),
        reason: MissingReason::File,
        count: 4,
    }];
    let samples = [
        fixture_sample(Some(SampleLabel::Conflicted)),
        fixture_sample(None),
    ];
    let view = samples_view(
        &query,
        vec!["label:tp".to_owned()],
        &samples,
        Some("c1"),
        Some("c2"),
        true,
        &missing,
    );
    let page = drawn_safely(&SamplesPage {
        quick: Default::default(),
        layout: layout(),
        view,
    });
    assert!(
        page.contains(r#"value="tp" placeholder="tp, fp, conflicted, none""#),
        "{page}"
    );
    assert!(
        page.contains(r#"<span class="badge disposition-warning""#),
        "{page}"
    );
    assert!(
        page.contains(r#"<span class="muted">none</span>"#),
        "{page}"
    );
    assert!(page.contains(r#"<span class="badge disposition-secondary">retired</span>"#));
    assert!(page.contains(r#"<a href="/signatures/samples?f=label%3Atp&#38;sort=last_captured&#38;desc=true">First</a>"#), "{page}");
    assert!(page.contains(r#"cursor=c2" rel="next">Next</a>"#), "{page}");
    assert!(
        page.contains(r#"href="/api/svs/v1/samples/export/csv?f=label%3Atp"#),
        "{page}"
    );
    assert!(page.contains(r#"<a href="/api/svs/v1/samples/download?f=label%3Atp" title="password: infected">Download files</a>"#), "{page}");
    assert!(page.contains("<h2>Captures missing something</h2>"));
    let plain = samples_view(&query, Vec::new(), &[], None, None, false, &[]);
    let page = drawn_safely(&SamplesPage {
        quick: Default::default(),
        layout: layout(),
        view: plain,
    });
    assert!(page.contains("No samples."));
    assert!(
        !page.contains("Download files") && !page.contains("Next"),
        "{page}"
    );

    // a sample: a reader sees no forms
    let detail = fixture_detail(None);
    let page = drawn_safely(&SamplePage {
        layout: layout(),
        view: sample_view(&detail, false, false, false, None),
    });
    for absent in [
        r#"<form method="post" action="/signatures/samples"#,
        "Download the file",
        "Delete this file",
    ] {
        assert!(!page.contains(absent), "{absent}: {page}");
    }
    assert!(page.contains(r#"<a href="/api/svs/v1/samples/captures/2/record">Match record</a>"#));
    assert!(page.contains(r#"<a href="/alerts/00000000-0000-0000-0000-000000000007">"#));
    assert!(
        page.contains(r#"<span class="badge verdict-tp">tp</span> inherited_multi"#),
        "{page}"
    );
    // alert:write: the label forms, Confirm with an unconfirmed detection; svs:admin and download too
    let page = drawn_safely(&SamplePage {
        layout: layout(),
        view: sample_view(&detail, true, true, true, Some("relabeled")),
    });
    let href = sample_href(SVS_SHA, SVS_RULE);
    for form in [
        format!(
            r#"<form method="post" action="{href}/label" class="inline"><input type="hidden" name="verdict" value="fp">"#
        ),
        format!(r#"<form method="post" action="{href}/confirm" class="inline">"#),
        format!(r#"<form method="post" action="{href}/unretire" class="inline">"#),
        format!(r#"<a href="/signatures/samples/{SVS_SHA}/delete">"#),
        format!(r#"<a href="/api/svs/v1/samples/{SVS_SHA}/{SVS_RULE}/download""#),
    ] {
        assert!(page.contains(&form), "{form}: {page}");
    }
    assert!(page.contains("have the verdict"), "{page}");
    // a relabel that would be refused shows why in place of its forms
    let refused = drawn_safely(&SamplePage {
        layout: layout(),
        view: sample_view(
            &fixture_detail(Some("every detection is <b>FP</b>")),
            true,
            false,
            false,
            None,
        ),
    });
    assert!(
        refused.contains("every detection is &#60;b&#62;FP&#60;/b&#62;"),
        "{refused}"
    );
    assert!(!refused.contains("/label\""), "{refused}");

    let confirm = drawn_safely(&ConfirmDeletePage {
        layout: layout(),
        view: DeleteView {
            sha256: SVS_SHA.to_owned(),
            action: format!("/signatures/samples/{SVS_SHA}/delete"),
            rows: vec![sample_row(&fixture_sample(None))],
            reason: HOSTILE.to_owned(),
            max_reason: 4000,
            problem: Some(HOSTILE.to_owned()),
        },
    });
    assert!(confirm.contains(&format!(
        r#"<form method="post" action="/signatures/samples/{SVS_SHA}/delete" class="fields">"#
    )));
    assert!(confirm.contains(r#"<p class="error" role="alert">Nothing was deleted: "#));
    let deleted = drawn_safely(&DeletedPage {
        layout: layout(),
        sha256: SVS_SHA.to_owned(),
        capture_count: 1,
        rules: HOSTILE.to_owned(),
        purged: false,
    });
    assert!(deleted.contains("couldn't be purged yet"), "{deleted}");
    assert!(deleted.contains(r#"<p data-workspace-return><a href="/signatures/samples">"#));
}

/// A sample in the GUI's database, as the core's capture leaves one: a DELIVERY alert's file with two
/// rules' detections, a stored capture of each, and the bytes in the samples' pool.
async fn gui_sample(stack: &Stack) -> uuid::Uuid {
    let db = stack.test_db.db();
    let root = ace_core::tree::NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let observable: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value) VALUES ($1, 'file', $2) RETURNING id",
    )
    .bind(root.id)
    .bind(SVS_SHA)
    .fetch_one(db.pool())
    .await
    .expect("a file");
    for rule in [SVS_RULE, "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b"] {
        sqlx::query(
            "INSERT INTO analysis.detections (root_id, observable_id, description, signature_uuid)
             VALUES ($1, $2, 'matched', $3)",
        )
        .bind(root.id)
        .bind(observable)
        .bind(rule)
        .execute(db.pool())
        .await
        .expect("a detection");
        sqlx::query(
            "INSERT INTO svs.yara_captures (root_id, observable_id, sha256, rule_uuid, rule_name,
                                            signature_version, file_path, state, record, stored_at)
             VALUES ($1, $2, $3, $4, $5, 'c', $5, 'stored', '{}', now())",
        )
        .bind(root.id)
        .bind(observable)
        .bind(SVS_SHA)
        .bind(rule)
        .bind(HOSTILE)
        .execute(db.pool())
        .await
        .expect("a capture");
    }
    // the samples pool's index row, which a deletion purges; the bucket goes by the index
    sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ('svs_samples', $1, 1)")
        .bind(SVS_SHA)
        .execute(db.pool())
        .await
        .expect("an object");
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now(), disposition = 'DELIVERY',
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}' WHERE id = $1",
    )
    .bind(root.id)
    .execute(db.pool())
    .await
    .expect("dispositions it");
    root.id
}

/// The samples pages through the server: signed out goes to the login; without `signature:read` each
/// page and post is 403; with it the list and the sample with no forms, and the errors; `alert:write` adds
/// the label forms, whose posts relabel and reset; `svs:admin` retires, unretires and deletes behind a
/// confirm; a post from another site is refused; and each write has its audit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_samples_pages_need_signature_read_then_alert_write_and_svs_admin() {
    let cache = std::env::temp_dir().join(format!("ace-rs-gui-cache-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&cache).expect("a cache directory");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        ace_store::NodeCache::new(&cache, 1 << 30).expect("a cache"),
    )
    .await;
    let stack = stack_of_db(Catalog::new(vec![]), move |service, db| {
        let bucket = ace_core::bucket::Bucket::new(
            db.clone(),
            store,
            ace_core::bucket::BucketSettings::default(),
        );
        Gui::new(service.with_bucket(bucket), Transport::Plain)
    })
    .await;
    let alice = user(&stack, "alice").await;
    gui_sample(&stack).await;
    let sample = sample_href(SVS_SHA, SVS_RULE);

    for path in ["/signatures/samples".to_owned(), sample.clone()] {
        let page = stack.get(&path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&page).starts_with("/login?next="), "{path}");
    }
    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    let post = |path: String, form: Vec<(&'static str, &'static str)>| {
        stack
            .post(&path, &form)
            .header("cookie", cookie(&session))
            .send()
    };
    for path in [
        "/signatures/samples".to_owned(),
        sample.clone(),
        format!("/signatures/samples/{SVS_SHA}/delete"),
    ] {
        let page = get(path.clone()).await.expect("answered");
        assert_eq!(page.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let refused = post(format!("{sample}/label"), vec![("verdict", "fp")])
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    // signature:read: the pages, with no forms
    grant_to(&stack, &alice, "signature", "read").await;
    let audit = stack.audit_count().await;
    let hub = get("/signatures".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        hub.contains(r#"<a href="/signatures/samples"><b>Samples</b>"#),
        "{hub}"
    );
    let list = get("/signatures/samples".to_owned())
        .await
        .expect("answered");
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.text().await.expect("a page");
    assert!(list.contains(&format!(r#"<a href="{sample}">"#)), "{list}");
    assert!(!list.contains("<script>alert"), "{list}");
    assert!(!list.contains("Download files"), "{list}");
    let page = get(sample.clone()).await.expect("answered");
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        !page.contains(r#"<form method="post" action="/signatures/samples"#)
            && !page.contains("<script>alert"),
        "{page}"
    );
    // the filter form folds into a share link
    let folded = get("/signatures/samples?label=tp&sort=rule&desc=false".to_owned())
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&folded),
        "/signatures/samples?f=label%3Atp&sort=rule&desc=false"
    );
    for (path, status) in [
        (
            "/signatures/samples?sort=size".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/samples?f=label%3Amaybe".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/samples?cursor=nope".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/signatures/samples/zz/{SVS_RULE}"),
            StatusCode::BAD_REQUEST,
        ),
        (sample_href(SVS_SHA, "no-such-rule"), StatusCode::NOT_FOUND),
        // the confirm needs svs:admin before anything else
        (
            format!("/signatures/samples/{SVS_SHA}/delete"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
    for (path, form) in [
        (format!("{sample}/label"), vec![("verdict", "fp")]),
        (format!("{sample}/retire"), vec![("reason", "stale")]),
        (format!("{sample}/unretire"), vec![]),
        (
            format!("/signatures/samples/{SVS_SHA}/delete"),
            vec![("reason", "x")],
        ),
    ] {
        let refused = post(path.clone(), form).await.expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    // the samples page seeded alice's quick filters when it was first drawn, which is the one row
    assert_eq!(last_action(&stack).await, "seed_saved_filters");
    assert_eq!(stack.audit_count().await, audit + 1, "no refusal has a row");

    // alert:write: the label forms and their posts
    grant_to(&stack, &alice, "alert", "write").await;
    let audit = stack.audit_count().await;
    let page = get(sample.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(&format!(r#"action="{sample}/label""#)),
        "{page}"
    );
    assert!(
        page.contains(&format!(r#"action="{sample}/confirm""#)),
        "{page}"
    );
    assert!(
        !page.contains("/retire") && !page.contains("/delete"),
        "{page}"
    );
    let relabeled = post(format!("{sample}/label"), vec![("verdict", "fp")])
        .await
        .expect("answered");
    assert_eq!(relabeled.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&relabeled), format!("{sample}?done=relabeled"));
    let reset = post(format!("{sample}/label"), vec![("verdict", "reset")])
        .await
        .expect("answered");
    assert_eq!(location(&reset), format!("{sample}?done=reset"));
    let confirmed = post(format!("{sample}/confirm"), vec![])
        .await
        .expect("answered");
    assert_eq!(location(&confirmed), format!("{sample}?done=confirmed"));
    assert_eq!(stack.audit_count().await, audit + 3);
    let bad = post(format!("{sample}/label"), vec![("verdict", "maybe")])
        .await
        .expect("answered");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    // a post from another site is refused, and writes nothing
    let crossed = stack
        .http
        .post(format!("{}{sample}/label", stack.url))
        .header("cookie", cookie(&session))
        .header("origin", "https://evil.example")
        .form(&[("verdict", "tp")])
        .send()
        .await
        .expect("answered");
    assert_eq!(crossed.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit + 3);

    // svs:admin: retire, unretire, and a deletion behind its confirm
    grant_to(&stack, &alice, "svs", "admin").await;
    let audit = stack.audit_count().await;
    let retired = post(format!("{sample}/retire"), vec![("reason", "stale")])
        .await
        .expect("answered");
    assert_eq!(location(&retired), format!("{sample}?done=retired"));
    let empty = post(format!("{sample}/retire"), vec![("reason", " ")])
        .await
        .expect("answered");
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    let unretired = post(format!("{sample}/unretire"), vec![])
        .await
        .expect("answered");
    assert_eq!(location(&unretired), format!("{sample}?done=unretired"));
    let confirm = get(format!("/signatures/samples/{SVS_SHA}/delete"))
        .await
        .expect("answered");
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirm = confirm.text().await.expect("a page");
    assert!(
        confirm.contains(&format!("<h1>Delete <code>{SVS_SHA}</code> from SVS?</h1>")),
        "{confirm}"
    );
    let again = post(
        format!("/signatures/samples/{SVS_SHA}/delete"),
        vec![("reason", "")],
    )
    .await
    .expect("answered");
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    assert!(
        again
            .text()
            .await
            .expect("a page")
            .contains("Nothing was deleted")
    );
    let deleted = post(
        format!("/signatures/samples/{SVS_SHA}/delete"),
        vec![("reason", "legal request")],
    )
    .await
    .expect("answered");
    assert_eq!(deleted.status(), StatusCode::OK);
    let deleted = deleted.text().await.expect("a page");
    assert!(deleted.contains("2 captures removed"), "{deleted}");
    assert_eq!(stack.audit_count().await, audit + 3);
    assert_eq!(
        get(sample.clone()).await.expect("answered").status(),
        StatusCode::NOT_FOUND
    );
    std::fs::remove_dir_all(&cache).expect("removes the cache");
}

fn fixture_validation(state: ValidationState) -> Validation {
    let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a time");
    Validation {
        uuid: uuid::Uuid::from_u128(0x5a),
        repository: HOSTILE.to_owned(),
        base_sha: "a".repeat(40),
        head_sha: "b".repeat(40),
        branch: HOSTILE.to_owned(),
        pr_url: Some(format!("https://git.example/pr/{HOSTILE}")),
        state,
        requested_by: RecordedActor {
            kind: "api_key".to_owned(),
            id: "k".to_owned(),
            name: Some(HOSTILE.to_owned()),
        },
        created_at: at,
        started_at: Some(at),
        finished_at: Some(at),
        error: Some(HOSTILE.to_owned()),
        diffed: Some(true),
        regressions: Some(1),
        new_fps: Some(0),
        compile_errors: Some(1),
        counts: Some(
            [
                ("regression".to_owned(), 1),
                ("unchanged".to_owned(), 4),
                ("known_fp".to_owned(), 0),
            ]
            .into(),
        ),
        updated_at: at,
    }
}

fn fixture_result() -> ValidationResult {
    ValidationResult {
        id: 1,
        sha256: SVS_SHA.to_owned(),
        rule_uuid: SVS_RULE.to_owned(),
        rule_name: HOSTILE.to_owned(),
        namespace: Some(HOSTILE.to_owned()),
        label: Some("tp".to_owned()),
        label_source: Some("inherited_single".to_owned()),
        base: "match".to_owned(),
        head: "miss".to_owned(),
        raw_base: true,
        raw_head: true,
        category: "regression".to_owned(),
        note: Some(HOSTILE.to_owned()),
    }
}

/// A report as a worker stores one, with text from a rule repository in every field that can hold it.
fn fixture_report() -> serde_json::Value {
    serde_json::json!({
        "base": {"sha": "a".repeat(40), "namespaces": ["acme"], "rule_count": 2, "file_errors": [],
                 "not_loaded": [], "skipped_members": [], "warnings": [], "ruleset_error": null},
        "head": {"sha": "b".repeat(40), "namespaces": [HOSTILE], "rule_count": 1,
                 "file_errors": [{"file": HOSTILE, "namespace": "acme", "error": HOSTILE, "dropped": []}],
                 "not_loaded": [{"path": HOSTILE, "reason": HOSTILE}],
                 "skipped_members": [[HOSTILE, HOSTILE]], "warnings": [HOSTILE], "ruleset_error": HOSTILE},
        "added_rules": [{"uuid": "u", "name": HOSTILE, "file": HOSTILE}],
        "removed_rules": [], "changed_rules": [],
        "not_testable": [{"uuid": null, "name": HOSTILE, "file": HOSTILE, "reason": "no uuid"}],
        "full_path_rules": [],
        "skipped": [{"sha256": SVS_SHA, "file_path": HOSTILE, "reason": "unsafe_path", "detail": ""}],
        "files": 1, "units": 1, "samples": 1, "bytes": 10, "duration_seconds": 1.25,
    })
}

/// The validations views, called directly: the list with its filters, pages and exports, and a report with
/// its counts, both commits, the rules, what wasn't replayed and its rows, each with hostile text escaped
/// and nothing inline.
#[test]
fn the_validations_views_draw_validations_and_a_report() {
    let layout = || {
        Layout::new(
            "n",
            Theme::default(),
            Some("analyst".to_owned()),
            "/signatures",
        )
    };
    let validation = fixture_validation(ValidationState::Completed);
    let list = drawn_safely(&ValidationsPage {
        quick: Default::default(),
        layout: layout(),
        view: validations_view(
            &ValidationQuery::default(),
            vec!["state:completed".to_owned()],
            std::slice::from_ref(&validation),
            Some("c1"),
            Some("c2"),
        ),
    });
    let href = validation_href(validation.uuid);
    assert!(list.contains(&format!(r#"<a href="{href}">"#)), "{list}");
    assert!(
        list.contains(r#"<a href="/signatures/validations?f=state%3Acompleted">First</a>"#),
        "{list}"
    );
    assert!(list.contains(r#"<a href="/signatures/validations?f=state%3Acompleted&#38;cursor=c2" rel="next">Next</a>"#), "{list}");
    assert!(
        list.contains(r#"href="/api/svs/v1/yara/validations/export/csv?f=state%3Acompleted""#),
        "{list}"
    );
    assert!(
        list.contains(r#"<input type="text" id="filter-has_regressions""#),
        "{list}"
    );
    // a pull request that isn't http is no link
    let mut script = fixture_validation(ValidationState::Failed);
    script.pr_url = Some("javascript:alert(1)".to_owned());
    let refused = drawn_safely(&ValidationsPage {
        quick: Default::default(),
        layout: layout(),
        view: validations_view(&ValidationQuery::default(), vec![], &[script], None, None),
    });
    assert!(!refused.contains("javascript:"), "{refused}");
    assert!(refused.contains("disposition-danger"), "{refused}");

    let detail = ValidationDetail {
        validation,
        attempts: 1,
        claimed_by: Some(HOSTILE.to_owned()),
        corpus_version: Some("v".to_owned()),
        engine_fingerprint: Some("f".to_owned()),
        report: Some(fixture_report()),
    };
    let chosen = vec!["regression".to_owned()];
    let page = drawn_safely(&ValidationPage {
        layout: layout(),
        view: validation_view(
            &detail,
            &chosen,
            &[fixture_result()],
            None,
            Some("n1"),
            true,
        ),
    });
    assert!(page.contains(r#"<a href="/signatures/validations/00000000-0000-0000-0000-00000000005a?category=regression">regression</a>"#), "{page}");
    // a counted-only category has no rows to show, and a zero isn't listed
    assert!(
        page.contains("<td>unchanged</td>") && !page.contains("known_fp</td><td>0"),
        "{page}"
    );
    assert!(
        page.contains(&format!(
            r#"<a href="/signatures/samples/{SVS_SHA}/{SVS_RULE}">"#
        )),
        "{page}"
    );
    assert!(
        page.contains(r#"<option value="regression" selected>regression</option>"#),
        "{page}"
    );
    assert!(page.contains(r#"href="/api/svs/v1/yara/validations/00000000-0000-0000-0000-00000000005a/download?category=regression""#), "{page}");
    // ace3's Export links: the chosen categories' rows, every one of them, from the API
    assert!(
        page.contains(r#"Export the chosen categories' rows as <a href="/api/svs/v1/yara/validations/00000000-0000-0000-0000-00000000005a/results/export/csv?category=regression">CSV</a> or <a href="/api/svs/v1/yara/validations/00000000-0000-0000-0000-00000000005a/results/export/ndjson?category=regression">NDJSON</a>"#),
        "{page}"
    );
    assert!(page.contains("The ruleset would not load"), "{page}");
    assert!(page.contains("miss (matches, no detection)"), "{page}");
    assert!(
        page.contains("1 files, 1 scans, 1 samples, 10 bytes, in 1.2s"),
        "{page}"
    );
    assert!(page.contains(r#"rel="next">Next</a>"#), "{page}");
    // without signature:download, no download
    let plain = drawn_safely(&ValidationPage {
        layout: layout(),
        view: validation_view(&detail, &[], &[fixture_result()], None, None, false),
    });
    assert!(!plain.contains("/download"), "{plain}");
    // a queued validation has no report yet
    let queued = ValidationDetail {
        validation: fixture_validation(ValidationState::Queued),
        attempts: 0,
        claimed_by: None,
        corpus_version: None,
        engine_fingerprint: None,
        report: None,
    };
    let waiting = drawn_safely(&ValidationPage {
        layout: layout(),
        view: validation_view(&queued, &[], &[], None, None, true),
    });
    assert!(
        waiting.contains("No rows.") && !waiting.contains("/download"),
        "{waiting}"
    );
    assert!(
        waiting.contains(r#"Export every row as <a href="/api/svs/v1/yara/validations/"#)
            && waiting.contains(r#"/results/export/ndjson">NDJSON</a>"#),
        "{waiting}"
    );
}

/// A completed validation in the GUI's database with a hostile report and one row.
async fn gui_validation(stack: &Stack) -> uuid::Uuid {
    let db = stack.test_db.db();
    let uuid = uuid::Uuid::new_v4();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO svs.validations
             (uuid, repository, base_sha, head_sha, branch, requested_by, state, claimed_by, attempts,
              started_at, finished_at, counts, report, regressions, new_fps, compile_errors, diffed)
         VALUES ($1, 'rules', repeat('a', 40), repeat('b', 40), $2,
                 '{\"kind\": \"internal\", \"id\": \"test\"}', 'completed', 'node1', 1, now(), now(),
                 '{\"regression\": 1}', $3, 1, 0, 1, true)
         RETURNING id",
    )
    .bind(uuid)
    .bind(HOSTILE)
    .bind(fixture_report())
    .fetch_one(db.pool())
    .await
    .expect("a validation");
    sqlx::query(
        "INSERT INTO svs.validation_results
             (validation_id, sha256, rule_uuid, rule_name, base, head, raw_base, raw_head, category, note)
         VALUES ($1, $2, $3, $4, 'match', 'miss', true, false, 'regression', $4)",
    )
    .bind(id)
    .bind(SVS_SHA)
    .bind(SVS_RULE)
    .bind(HOSTILE)
    .execute(db.pool())
    .await
    .expect("a row");
    uuid
}

/// The validations pages through the server: signed out goes to the login; without `signature:read` each
/// is 403; with it the hub's tile, the list and a report, its rows and their errors; the filter form folds
/// into a share link; and `signature:download` adds the download of the rows' files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_validations_pages_need_signature_read() {
    let stack = stack_of_db(Catalog::new(vec![]), |service, _| {
        Gui::new(service, Transport::Plain)
    })
    .await;
    let alice = user(&stack, "alice").await;
    let uuid = gui_validation(&stack).await;
    let report = validation_href(uuid);

    for path in ["/signatures/validations".to_owned(), report.clone()] {
        let page = stack.get(&path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&page).starts_with("/login?next="), "{path}");
    }
    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    for path in ["/signatures/validations".to_owned(), report.clone()] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }

    grant_to(&stack, &alice, "signature", "read").await;
    let hub = get("/signatures".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        hub.contains(r#"<a href="/signatures/validations"><b>Validations</b>"#),
        "{hub}"
    );
    let list = get("/signatures/validations".to_owned())
        .await
        .expect("answered");
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.text().await.expect("a page");
    assert!(list.contains(&format!(r#"<a href="{report}">"#)), "{list}");
    assert!(!list.contains("<script>alert"), "{list}");
    let page = get(report.clone()).await.expect("answered");
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        page.contains(&format!(
            r#"<a href="/signatures/samples/{SVS_SHA}/{SVS_RULE}">"#
        )),
        "{page}"
    );
    assert!(
        !page.contains("<script>alert") && !page.contains("/download"),
        "{page}"
    );
    let folded = get("/signatures/validations?state=completed".to_owned())
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&folded),
        "/signatures/validations?f=state%3Acompleted"
    );
    let filtered = get("/signatures/validations?f=state%3Afailed".to_owned())
        .await
        .expect("answered");
    assert!(
        filtered
            .text()
            .await
            .expect("a page")
            .contains("No validations.")
    );
    for (path, status) in [
        (
            "/signatures/validations?f=state%3Adone".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/validations?cursor=nope".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/signatures/validations/nope".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("{report}?category=known_fp"),
            StatusCode::BAD_REQUEST,
        ),
        (validation_href(uuid::Uuid::new_v4()), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }

    grant_to(&stack, &alice, "signature", "download").await;
    let page = get(format!("{report}?category=regression"))
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(&format!(
            r#"href="/api/svs/v1/yara/validations/{uuid}/download?category=regression""#
        )),
        "{page}"
    );
}

/// ace3 `6f0db92e`'s GUI cases, and where each is here:
///
/// - `tests/app/analysis/views/test_tuning_dialog.py`: `test_each_signature_on_the_alert_is_a_checked_row`
///   and `test_an_alert_without_detections_lists_nothing` are `the_alert_page_lists_its_signatures_to_tune`;
///   `test_the_statuses_render_for_an_analyst_without_signature_read` and
///   `test_a_single_live_request_and_an_item_in_progress` are
///   `the_alert_page_says_where_each_signature_stands`; `test_withdraw_is_offered_to_whoever_may_withdraw_the_request`
///   is `withdraw_is_offered_to_whoever_may_withdraw_the_request`; `test_the_manage_page_lists_nothing` is
///   `the_list_s_bulk_form_asks_for_every_signature`.
/// - `tests/app/analysis/views/edit/test_disposition.py`'s tuning cases are
///   `set_disposition_requests_tuning_of_the_checked_signatures`, and its failure case
///   `a_failed_tuning_request_leaves_the_disposition_set`; `test_the_box_renders_unchecked_on_the_manage_page`
///   and `..._on_the_alert_page` are in the two page tests, whose box has no script to follow the disposition
///   chosen, so the `data-disposition-class` they check has no counterpart.
/// - `tests/app/signatures/test_signatures_smoke.py`'s `TestTuningPage` and
///   `tests/app/signatures/test_tuning_page_script.py`'s cases, which test the page's script, are
///   `the_tuning_pages_need_signature_read` and `an_item_page_lists_its_requests_and_withdraws_one`, over
///   pages the server draws. `test_the_card_follows_its_own_permission` has none: each tile here is
///   `signature:read`'s, the area's gate. The script's paging (`more`), its failed load and its
///   refresh after a withdrawal are the item page's First and Next links, an error page, and the redirect.
mod tuning_fixtures {
    use super::*;

    pub const SIG_A: &str = "aaaaaaaa-1212-4121-8121-aaaaaaaaaaaa";
    pub const SIG_B: &str = "bbbbbbbb-3434-4343-8343-bbbbbbbbbbbb";
    pub const SIG_C: &str = "cccccccc-5656-4565-8565-cccccccccccc";

    /// An alert with a detection of each (signature, description, family).
    pub async fn alert_with(
        stack: &Stack,
        disposition: Option<&str>,
        detections: &[(&str, &str, Option<&str>)],
    ) -> uuid::Uuid {
        let root = list_alert(stack, "tuned", "2026-01-01T10:00:00Z", disposition).await;
        for (signature, description, family) in detections {
            sqlx::query(
                "INSERT INTO analysis.detections (root_id, description, signature_uuid, signature_version,
                                                  signature_family)
                 VALUES ($1, $2, $3, 'v1', $4)",
            )
            .bind(root)
            .bind(description)
            .bind(signature)
            .bind(family)
            .execute(stack.test_db.db().pool())
            .await
            .expect("detects");
        }
        root
    }

    /// An FP alert with one detection of each signature.
    pub async fn fp_alert(stack: &Stack, signatures: &[&str]) -> uuid::Uuid {
        let detections: Vec<(&str, &str, Option<&str>)> = signatures
            .iter()
            .map(|signature| (*signature, "a rule", None))
            .collect();
        alert_with(stack, Some("FALSE_POSITIVE"), &detections).await
    }

    /// A user with a session, holding alert:read and alert:write and `more`.
    pub async fn analyst(stack: &Stack, name: &str, more: &[(&str, &str)]) -> (Actor, String) {
        let actor = user(stack, name).await;
        grant_to(stack, &actor, "alert", "read").await;
        grant_to(stack, &actor, "alert", "write").await;
        for (major, minor) in more {
            grant_to(stack, &actor, major, minor).await;
        }
        let session = session_of(stack, name).await;
        (actor, session)
    }

    pub async fn page(stack: &Stack, session: &str, path: &str) -> String {
        let response = stack
            .get(path)
            .header("cookie", cookie(session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.text().await.expect("a page")
    }

    /// The form's row of one signature.
    pub fn row<'a>(html: &'a str, signature: &str) -> &'a str {
        let marker = format!(r#"<tr data-tuning-signature="{signature}""#);
        let start = html
            .find(&marker)
            .unwrap_or_else(|| panic!("a row for {signature}: {html}"));
        let end = html[start..].find("</tr>").expect("the row ends") + start;
        &html[start..end]
    }

    pub async fn item_of(stack: &Stack, signature: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT id FROM tuning.items WHERE signature_uuid = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(signature)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("an item")
    }

    pub async fn request_of(stack: &Stack, root: uuid::Uuid, signature: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT id FROM tuning.requests WHERE root_id = $1 AND signature_uuid = $2",
        )
        .bind(root)
        .bind(signature)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("a request")
    }

    /// Every request as (alert, signature, comment), sorted.
    pub async fn requests(stack: &Stack) -> Vec<(uuid::Uuid, String, Option<String>)> {
        sqlx::query_as(
            "SELECT root_id, signature_uuid, comment FROM tuning.requests
             ORDER BY root_id, signature_uuid",
        )
        .fetch_all(stack.test_db.db().pool())
        .await
        .expect("reads")
    }

    pub async fn request(stack: &Stack, actor: &Actor, alerts: &[uuid::Uuid], signatures: &[&str]) {
        let signatures: Vec<String> = signatures.iter().map(|s| (*s).to_owned()).collect();
        stack
            .service
            .request_signature_tuning(actor, alerts, None, Some(&signatures))
            .await
            .expect("requests");
    }

    pub async fn set_state(
        stack: &Stack,
        tuner: &Actor,
        item: i64,
        state: TuningState,
        comment: Option<&str>,
    ) {
        stack
            .service
            .set_signature_tuning_state(tuner, item, state, comment, None)
            .await
            .expect("changes the state");
    }

    /// An engineer who holds `signature:tune`.
    pub async fn tuner(stack: &Stack) -> Actor {
        let tuner = user(stack, "tuning-fixture-tuner").await;
        grant_to(stack, &tuner, "signature", "tune").await;
        tuner
    }

    /// A form post to `path` with `session`.
    pub async fn post(
        stack: &Stack,
        session: &str,
        path: &str,
        form: &[(&str, String)],
    ) -> reqwest::Response {
        stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(session))
            .form(form)
            .send()
            .await
            .expect("answered")
    }

    pub fn when(time: chrono::DateTime<chrono::Utc>) -> String {
        time.format("%Y-%m-%d %H:%M:%S UTC").to_string()
    }

    pub async fn times(
        stack: &Stack,
        item: i64,
    ) -> (
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) {
        sqlx::query_as("SELECT opened_at, closed_at FROM tuning.items WHERE id = $1")
            .bind(item)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads")
    }
}

/// An alert's page lists each signature on it once, checked, described by one of its detections, with
/// its family, under the help that says the checked ones are requested; one with no signature lists
/// nothing and asks for every one. The box is unchecked.
#[tokio::test]
async fn the_alert_page_lists_its_signatures_to_tune() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (_, session) = analyst(&stack, "tuning-lister", &[]).await;
    let alert = alert_with(
        &stack,
        None,
        &[
            (SIG_A, "generic logo rule", Some("yara")),
            (SIG_A, "generic logo rule, on the host", Some("yara")),
            (SIG_B, "phish kit", None),
        ],
    )
    .await;

    let html = page(&stack, &session, &format!("/alerts/{alert}")).await;

    assert_eq!(html.matches(r#"name="tune_listed""#).count(), 1, "{html}");
    assert_eq!(html.matches("data-tuning-signature=").count(), 2, "{html}");
    let a = row(&html, SIG_A);
    assert!(
        a.contains(&format!(
            r#"<input type="checkbox" name="tune_signature" value="{SIG_A}" id="tune-signature-1" autocomplete="off" checked>"#
        )),
        "{a}"
    );
    assert!(
        a.contains(r#"<label for="tune-signature-1">generic logo rule</label>"#),
        "{a}"
    );
    assert!(a.contains(r#"<td class="muted">yara</td>"#), "{a}");
    assert!(
        a.contains(r#"<td class="tuning-status"></td>"#),
        "never queued: {a}"
    );
    assert!(row(&html, SIG_B).contains(">phish kit</label>"));
    assert!(html.contains(tuning_help::CHECKED), "{html}");
    assert!(!html.contains(tuning_help::EVERY), "{html}");
    assert!(
        html.contains(r#"<input type="checkbox" name="request_signature_tuning" value="1" autocomplete="off"> Request signature tuning"#),
        "unchecked: {html}"
    );
    assert!(inline_free(&html));

    let bare = alert_with(&stack, None, &[]).await;
    let html = page(&stack, &session, &format!("/alerts/{bare}")).await;
    assert!(
        !html.contains(r#"name="tune_listed""#) && !html.contains("data-tuning-signature"),
        "{html}"
    );
    assert!(html.contains(tuning_help::EVERY), "{html}");

    // a viewer who can't change the alert has no form, so no list
    let reader = user(&stack, "tuning-reader").await;
    grant_to(&stack, &reader, "alert", "read").await;
    let reading = session_of(&stack, "tuning-reader").await;
    let html = page(&stack, &reading, &format!("/alerts/{alert}")).await;
    assert!(!html.contains("request_signature_tuning"), "{html}");
}

mod tuning_help {
    pub const CHECKED: &str = "Queues the signatures checked below for tuning, with your comment.";
    pub const EVERY: &str =
        "Queues every signature that fired on the alert for tuning, with your comment.";
}

/// Each row says where its signature stands, for an analyst who holds nothing on signatures: an open item
/// with its live requests, one in progress with one, a tuned one with when, and its comment as the row's
/// tooltip, escaped.
#[tokio::test]
async fn the_alert_page_says_where_each_signature_stands() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (me, session) = analyst(&stack, "tuning-triager", &[]).await;
    let (alert, other) = (
        fp_alert(&stack, &[SIG_A, SIG_B, SIG_C]).await,
        fp_alert(&stack, &[SIG_A]).await,
    );
    request(&stack, &me, &[alert, other], &[SIG_A]).await;
    request(&stack, &me, &[alert], &[SIG_B]).await;
    let tuned = item_of(&stack, SIG_B).await;
    let engineer = tuner(&stack).await;
    set_state(
        &stack,
        &engineer,
        tuned,
        TuningState::Tuned,
        Some(r#"narrowed the <"strings">"#),
    )
    .await;

    let html = page(&stack, &session, &format!("/alerts/{alert}")).await;

    let (opened, _) = times(&stack, item_of(&stack, SIG_A).await).await;
    let a = row(&html, SIG_A);
    assert!(
        a.contains(&format!(
            r#"<td class="tuning-status">open · 2 live requests · opened {}</td>"#,
            when(opened)
        )),
        "{a}"
    );
    assert!(!a.contains("title="), "{a}");
    let (_, closed) = times(&stack, tuned).await;
    let b = row(&html, SIG_B);
    assert!(
        b.contains(&format!(
            r#"<td class="tuning-status">tuned {}</td>"#,
            when(closed.expect("closed"))
        )),
        "{b}"
    );
    assert!(
        b.starts_with(&format!(
            r#"<tr data-tuning-signature="{SIG_B}" title="narrowed the &#60;&#34;strings&#34;&#62;">"#
        )),
        "{b}"
    );
    assert!(row(&html, SIG_C).contains(r#"<td class="tuning-status"></td>"#));

    let single = fp_alert(&stack, &[SIG_C]).await;
    request(&stack, &me, &[single], &[SIG_C]).await;
    let item = item_of(&stack, SIG_C).await;
    set_state(&stack, &engineer, item, TuningState::InProgress, None).await;
    let (opened, _) = times(&stack, item).await;
    let html = page(&stack, &session, &format!("/alerts/{single}")).await;
    assert!(
        row(&html, SIG_C).contains(&format!(
            "in progress · 1 live request · opened {}</td>",
            when(opened)
        )),
        "{html}"
    );
}

/// Withdraw is on the row for the requester, and for a holder of `signature:tune` on anyone's, but not on
/// a colleague's for someone without it, nor on a closed item's, whose requests are its history.
#[tokio::test]
async fn withdraw_is_offered_to_whoever_may_withdraw_the_request() {
    use tuning_fixtures::*;
    for (case, (requester_is_viewer, tune, closed, offered)) in [
        (true, false, false, true),
        (false, false, false, false),
        (false, true, false, true),
        (true, true, true, false),
    ]
    .into_iter()
    .enumerate()
    {
        let stack = stack().await;
        let more: &[(&str, &str)] = if tune { &[("signature", "tune")] } else { &[] };
        let (me, session) = analyst(&stack, "tuning-viewer", more).await;
        let (colleague, _) = analyst(&stack, "tuning-colleague", &[]).await;
        let alert = fp_alert(&stack, &[SIG_A]).await;
        let requester = if requester_is_viewer { &me } else { &colleague };
        request(&stack, requester, &[alert], &[SIG_A]).await;
        let id = request_of(&stack, alert, SIG_A).await;
        if closed {
            set_state(
                &stack,
                &tuner(&stack).await,
                item_of(&stack, SIG_A).await,
                TuningState::Declined,
                None,
            )
            .await;
        }

        let html = page(&stack, &session, &format!("/alerts/{alert}")).await;

        let button = format!(
            r#"<button type="submit" formaction="/signatures/tuning/requests/{id}/withdraw" name="from_alert" value="1">Withdraw</button>"#
        );
        assert_eq!(
            row(&html, SIG_A).contains(&button),
            offered,
            "case {case}: {html}"
        );
    }
}

/// Withdraw from the alert page posts the disposition form to the request's path, which withdraws it and
/// comes back with that row unchecked, so Set Disposition doesn't ask for it again; the last request
/// withdrawn declines the item. A refusal says "Not withdrawn:" and why, and changes nothing.
#[tokio::test]
async fn a_withdrawal_from_the_alert_page_comes_back_with_the_row_unchecked() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (me, session) = analyst(&stack, "tuning-withdrawer", &[]).await;
    let (colleague, _) = analyst(&stack, "tuning-colleague", &[]).await;
    let alert = fp_alert(&stack, &[SIG_A, SIG_B]).await;
    request(&stack, &me, &[alert], &[SIG_A]).await;
    request(&stack, &colleague, &[alert], &[SIG_B]).await;
    let (mine, theirs) = (
        request_of(&stack, alert, SIG_A).await,
        request_of(&stack, alert, SIG_B).await,
    );
    let form = |from_alert: bool| {
        let mut form = vec![
            ("alert", alert.to_string()),
            ("next", format!("/alerts/{alert}")),
            ("disposition", "FALSE_POSITIVE".to_owned()),
            ("tune_listed", "1".to_owned()),
            ("tune_signature", SIG_A.to_owned()),
            ("tune_signature", SIG_B.to_owned()),
        ];
        if from_alert {
            form.push(("from_alert", "1".to_owned()));
        }
        form
    };
    let audit = stack.audit_count().await;

    let refused = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{theirs}/withdraw"),
        &form(true),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let text = refused.text().await.expect("a page");
    assert!(text.contains("Not withdrawn: "), "{text}");
    assert!(text.contains("another analyst"), "{text}");
    assert_eq!(stack.audit_count().await, audit, "a refusal writes nothing");

    let done = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{mine}/withdraw"),
        &form(true),
    )
    .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let back = location(&done).to_owned();
    assert_eq!(back, format!("/alerts/{alert}?untune={SIG_A}"));
    assert_eq!(stack.audit_count().await, audit + 1);
    let html = page(&stack, &session, &back).await;
    let a = row(&html, SIG_A);
    assert!(
        a.contains(&format!(
            r#"value="{SIG_A}" id="tune-signature-1" autocomplete="off">"#
        )) && !a.contains("Withdraw"),
        "unchecked, and nothing to withdraw: {a}"
    );
    assert!(a.contains(r#"<td class="tuning-status">declined "#), "{a}");
    assert!(
        a.contains(r#"title="all requests withdrawn""#),
        "the declined item's comment: {a}"
    );
    assert!(row(&html, SIG_B).contains(" checked>"), "{html}");

    // a request already gone, and one that isn't a number
    let gone = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{mine}/withdraw"),
        &form(true),
    )
    .await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let bad = post(
        &stack,
        &session,
        "/signatures/tuning/requests/x/withdraw",
        &form(true),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

/// A second withdrawal from the alert page keeps the first row unchecked: the page carries each row it
/// drew unchecked as a hidden `untune`, and Withdraw comes back with those and its own, so Set Disposition
/// asks for neither again.
#[tokio::test]
async fn a_second_withdrawal_keeps_the_first_row_unchecked() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (me, session) = analyst(&stack, "tuning-twice", &[]).await;
    let alert = fp_alert(&stack, &[SIG_A, SIG_B, SIG_C]).await;
    request(&stack, &me, &[alert], &[SIG_A, SIG_B]).await;
    let (first, second) = (
        request_of(&stack, alert, SIG_A).await,
        request_of(&stack, alert, SIG_B).await,
    );
    let hidden =
        |signature: &str| format!(r#"<input type="hidden" name="untune" value="{signature}">"#);
    // what the page's form posts: its fields, the rows' checkboxes left checked, and its hidden untunes
    let form = |html: &str| {
        let mut form = vec![
            ("alert", alert.to_string()),
            ("next", format!("/alerts/{alert}")),
            ("disposition", "FALSE_POSITIVE".to_owned()),
            ("tune_listed", "1".to_owned()),
            ("from_alert", "1".to_owned()),
        ];
        for signature in [SIG_A, SIG_B, SIG_C] {
            let row = row(html, signature);
            if row.contains(" checked>") {
                form.push(("tune_signature", signature.to_owned()));
            }
            if row.contains(&hidden(signature)) {
                form.push(("untune", signature.to_owned()));
            }
        }
        form
    };

    let html = page(&stack, &session, &format!("/alerts/{alert}")).await;
    assert!(
        !html.contains(r#"name="untune""#),
        "nothing unchecked yet: {html}"
    );
    let done = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{first}/withdraw"),
        &form(&html),
    )
    .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let back = location(&done).to_owned();
    assert_eq!(back, format!("/alerts/{alert}?untune={SIG_A}"));
    let html = page(&stack, &session, &back).await;
    assert!(row(&html, SIG_A).contains(&hidden(SIG_A)), "{html}");

    let done = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{second}/withdraw"),
        &form(&html),
    )
    .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let back = location(&done).to_owned();
    assert_eq!(
        back,
        format!("/alerts/{alert}?untune={SIG_A}&untune={SIG_B}")
    );
    let html = page(&stack, &session, &back).await;
    for signature in [SIG_A, SIG_B] {
        let row = row(&html, signature);
        assert!(
            !row.contains(" checked>") && row.contains(&hidden(signature)),
            "{signature} unchecked: {row}"
        );
    }
    assert!(row(&html, SIG_C).contains(" checked>"), "{html}");
    assert_eq!(
        form(&html)
            .iter()
            .filter(|(name, _)| *name == "tune_signature")
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>(),
        [SIG_C],
        "Set Disposition asks for the one left checked"
    );
}

/// When the alert's signatures can't be read, the alert page still draws, its form asking for every
/// signature as on an alert with none, and the failure is logged at ERROR with the alert and the error's
/// sources. Renaming the items table in this test's own database breaks the read.
#[tokio::test]
async fn the_alert_page_draws_when_its_signatures_to_tune_can_t_be_read() {
    use tuning_fixtures::*;
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let (_, session) = analyst(&stack, "tuning-unread", &[]).await;
    let alert = fp_alert(&stack, &[SIG_A]).await;
    sqlx::query("ALTER TABLE tuning.items RENAME TO items_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("breaks it");
    captured.clear();

    let html = page(&stack, &session, &format!("/alerts/{alert}")).await;

    assert!(
        html.contains(r#"name="request_signature_tuning""#),
        "the box: {html}"
    );
    assert!(html.contains(tuning_help::EVERY), "{html}");
    assert!(!html.contains("data-tuning-signature"), "{html}");
    let logs = captured.text();
    let line = logs
        .lines()
        .find(|line| line.contains("reading an alert's signatures to tune failed"))
        .unwrap_or_else(|| panic!("no line in {logs}"));
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains(&format!("alert={alert}")), "{line}");
    assert!(
        line.contains(r#"error.sources=[relation "tuning.items" does not exist"#),
        "{line}"
    );
}

/// The list's and an item's pages link their first page once past it, and their next while there's
/// more, each with the list's filters; an item's page has neither when its requests are hidden.
#[test]
fn the_tuning_pages_link_their_first_and_next_pages() {
    use ace_gui::signature_tuning::{tuning_item_view, tuning_list_view};
    use ace_service::{FilterEntry, FilterValue, TuningItem, TuningQuery, TuningState};
    let at = chrono::DateTime::parse_from_rfc3339("2026-11-05T12:00:00Z")
        .expect("a time")
        .to_utc();
    let item = TuningItem {
        id: 7,
        signature_uuid: "aaaaaaaa-1212-4121-8121-aaaaaaaaaaaa".to_owned(),
        signature_family: None,
        state: TuningState::Tuned,
        opened_at: at,
        last_requested_at: at,
        updated_at: at,
        closed_at: Some(at),
        closed_by: None,
        live_requests: 0,
        total_requests: 0,
        versions: Vec::new(),
        resolution_version: None,
        resolution_comment: None,
    };
    let query = TuningQuery {
        filters: vec![FilterEntry::new(
            "State",
            false,
            vec![FilterValue::Text("tuned".to_owned())],
        )],
        ..TuningQuery::default()
    };
    let filters = vec!["state:tuned".to_owned()];
    let list = |cursor: Option<&str>, next: Option<&str>| {
        let view = tuning_list_view(
            &query,
            filters.clone(),
            std::slice::from_ref(&item),
            cursor,
            next,
        );
        (view.first, view.next)
    };

    // the first page, with more to come
    assert_eq!(
        list(None, Some("c2")),
        (
            None,
            Some("/signatures/tuning?f=state%3Atuned&cursor=c2".to_owned())
        )
    );
    // a middle page
    assert_eq!(
        list(Some("c2"), Some("c3")),
        (
            Some("/signatures/tuning?f=state%3Atuned".to_owned()),
            Some("/signatures/tuning?f=state%3Atuned&cursor=c3".to_owned())
        )
    );
    // the last page
    assert_eq!(
        list(Some("c3"), None),
        (Some("/signatures/tuning?f=state%3Atuned".to_owned()), None)
    );
    // the only page
    assert_eq!(list(None, None), (None, None));

    let requests: &[ace_service::TuningRequest] = &[];
    let item_page = |requests: Option<&[ace_service::TuningRequest]>,
                     cursor: Option<&str>,
                     next: Option<&str>| {
        let view = tuning_item_view(&item, requests, cursor, next);
        (view.first, view.next)
    };
    assert_eq!(
        item_page(Some(requests), None, Some("r2")),
        (None, Some("/signatures/tuning/7?cursor=r2".to_owned()))
    );
    assert_eq!(
        item_page(Some(requests), Some("r2"), Some("r3")),
        (
            Some("/signatures/tuning/7".to_owned()),
            Some("/signatures/tuning/7?cursor=r3".to_owned())
        )
    );
    assert_eq!(
        item_page(Some(requests), Some("r3"), None),
        (Some("/signatures/tuning/7".to_owned()), None)
    );
    // without alert:read the requests are hidden, and so are their pages
    assert_eq!(item_page(None, Some("r2"), Some("r3")), (None, None));
}

/// Set Disposition with the box: an FP disposition from the alert page requests only the checked
/// signatures, with the comment; without the list, every signature on each alert dispositioned, and an
/// alert with none is named; with every one unchecked, none; a TP disposition, or the box left unchecked,
/// nothing. The answer says what it did in ace3's words, and the form that takes the alerts left alone
/// asks again.
#[tokio::test]
async fn set_disposition_requests_tuning_of_the_checked_signatures() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (_, session) = analyst(&stack, "tuning-dispositioner", &[]).await;
    let (owner, _) = analyst(&stack, "tuning-owner", &[]).await;
    let dispose = |form| stack.confirm_disposition(&session, form);
    let on_page = |alert: uuid::Uuid, disposition: &str| {
        vec![
            ("alert", alert.to_string()),
            ("next", format!("/alerts/{alert}")),
            ("disposition", disposition.to_owned()),
            ("comment", "benign updater".to_owned()),
            ("request_signature_tuning", "1".to_owned()),
        ]
    };

    // the checked ones
    let alert = alert_with(&stack, None, &[(SIG_A, "a", None), (SIG_B, "b", None)]).await;
    let mut form = on_page(alert, "FALSE_POSITIVE");
    form.extend([
        ("tune_listed", "1".to_owned()),
        ("tune_signature", SIG_B.to_owned()),
        ("tune_signature", SIG_C.to_owned()),
    ]);
    let answer = dispose(form).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let text = answer.text().await.expect("a page");
    assert!(
        text.contains(r#"<p class="tuning-result">queued 1 signatures for tuning</p>"#),
        "{text}"
    );
    assert_eq!(
        requests(&stack).await,
        [(alert, SIG_B.to_owned(), Some("benign updater".to_owned()))]
    );

    // none checked
    let unchecked = alert_with(&stack, None, &[(SIG_A, "a", None)]).await;
    let mut form = on_page(unchecked, "FALSE_POSITIVE");
    form.push(("tune_listed", "1".to_owned()));
    let text = dispose(form).await.text().await.expect("a page");
    assert!(
        text.contains("no signatures were checked, so none were queued for tuning"),
        "{text}"
    );
    assert_eq!(requests(&stack).await.len(), 1);

    // a TP disposition, or the box unchecked
    for (disposition, boxed) in [("DELIVERY", true), ("FALSE_POSITIVE", false)] {
        let quiet = alert_with(&stack, None, &[(SIG_C, "c", None)]).await;
        let mut form = on_page(quiet, disposition);
        if !boxed {
            form.retain(|(name, _)| *name != "request_signature_tuning");
        }
        let text = dispose(form).await.text().await.expect("a page");
        assert!(!text.contains("tuning-result"), "{disposition}: {text}");
    }
    assert_eq!(requests(&stack).await.len(), 1);

    // the list's form: every signature on each alert dispositioned, an alert with none named, and one
    // another analyst owns left alone, whose take-it form asks again
    let (first, second) = (
        alert_with(&stack, None, &[(SIG_A, "a", None), (SIG_B, "b", None)]).await,
        alert_with(&stack, None, &[(SIG_B, "b", None)]).await,
    );
    let bare = alert_with(&stack, None, &[]).await;
    let owned = alert_with(&stack, None, &[(SIG_C, "c", None)]).await;
    let Actor::User { id: owner_id, .. } = &owner else {
        panic!("a user")
    };
    sqlx::query("UPDATE analysis.roots SET owner_id = $2 WHERE id = $1")
        .bind(owned)
        .bind(owner_id.0)
        .execute(stack.test_db.db().pool())
        .await
        .expect("owns it");
    let answer = dispose(vec![
        ("alert", first.to_string()),
        ("alert", second.to_string()),
        ("alert", bare.to_string()),
        ("alert", owned.to_string()),
        ("next", "/".to_owned()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("request_signature_tuning", "1".to_owned()),
    ])
    .await;
    let text = answer.text().await.expect("a page");
    assert!(
        text.contains(&format!(
            r#"<p class="tuning-result">queued 2 signatures for tuning; no signatures to tune on {bare}</p>"#
        )),
        "{text}"
    );
    assert!(
        text.contains(r#"<input type="hidden" name="request_signature_tuning" value="1">"#),
        "the take-it form asks again: {text}"
    );
    let mut expected = vec![
        (alert, SIG_B.to_owned(), Some("benign updater".to_owned())),
        (first, SIG_A.to_owned(), None),
        (first, SIG_B.to_owned(), None),
        (second, SIG_B.to_owned(), None),
    ];
    expected.sort();
    assert_eq!(
        requests(&stack).await,
        expected,
        "none for the alert left alone"
    );
}

/// A tuning request that fails after the disposition leaves the disposition set, says so in ace3's words,
/// and logs it at ERROR with the alerts. A check that no row passes breaks the requests' insert in this
/// test's own database.
#[tokio::test]
async fn a_failed_tuning_request_leaves_the_disposition_set() {
    use tuning_fixtures::*;
    let captured = ace_testkit::LogCapture::all_threads();
    let stack = stack().await;
    let (_, session) = analyst(&stack, "tuning-unlucky", &[]).await;
    let alert = alert_with(&stack, None, &[(SIG_A, "a", None)]).await;
    sqlx::query("ALTER TABLE tuning.requests ADD CONSTRAINT broken CHECK (false) NOT VALID")
        .execute(stack.test_db.db().pool())
        .await
        .expect("breaks it");
    captured.clear();

    let answer = stack
        .confirm_disposition(
            &session,
            vec![
                ("alert", alert.to_string()),
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("request_signature_tuning", "1".to_owned()),
            ],
        )
        .await;

    assert_eq!(answer.status(), StatusCode::OK);
    let text = answer.text().await.expect("a page");
    assert!(
        text.contains(
            "the disposition was set, but the signature tuning request was not saved (review error logs)"
        ),
        "{text}"
    );
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(alert)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(disposition.as_deref(), Some("FALSE_POSITIVE"));
    assert!(requests(&stack).await.is_empty());
    let logs = captured.text();
    let logged: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("ERROR") && line.contains("signature tuning"))
        .collect();
    let line = logged
        .iter()
        .find(|line| line.contains(&format!("alert_uuids={alert}")))
        .unwrap_or_else(|| panic!("{logs}"));
    // the error with its sources, which name the broken check
    assert!(
        line.contains(
            r#"error.sources=[new row for relation "requests" violates check constraint "broken""#
        ),
        "{line}"
    );
}

/// The list's bulk form has the box, unchecked, which asks for every signature, and no list of them.
#[tokio::test]
async fn the_list_s_bulk_form_asks_for_every_signature() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (_, session) = analyst(&stack, "tuning-manager", &[]).await;
    fp_alert(&stack, &[SIG_A]).await;

    let html = page(&stack, &session, "/").await;

    assert!(
        html.contains(r#"<input type="checkbox" name="request_signature_tuning" value="1" autocomplete="off"> Request signature tuning</label>"#),
        "{html}"
    );
    assert!(html.contains(tuning_help::EVERY), "{html}");
    assert!(
        !html.contains(r#"name="tune_listed""#) && !html.contains(r#"name="tune_signature""#),
        "{html}"
    );
}

/// The tuning pages: signed out goes to the login, and without `signature:read` each is 403; with it the
/// hub's tile, and the list, which is the queue with no filter, gets the screen's filters folded into a
/// share link, and seeds ace3's quick filters once; each row says what became of its item, escaped.
#[tokio::test]
async fn the_tuning_pages_need_signature_read() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (me, _) = analyst(&stack, "tuning-requester", &[]).await;
    let reader = user(&stack, "tuning-signature-reader").await;
    let (first, second) = (
        fp_alert(&stack, &[SIG_A]).await,
        fp_alert(&stack, &[SIG_B]).await,
    );
    request(&stack, &me, &[first], &[SIG_A]).await;
    request(&stack, &me, &[second], &[SIG_B]).await;
    let (open, closed) = (item_of(&stack, SIG_A).await, item_of(&stack, SIG_B).await);
    set_state(
        &stack,
        &tuner(&stack).await,
        closed,
        TuningState::Declined,
        Some(HOSTILE),
    )
    .await;
    let paths = [
        "/signatures/tuning".to_owned(),
        format!("/signatures/tuning/{open}"),
    ];

    for path in &paths {
        let response = stack.get(path).send().await.expect("answered");
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&response).starts_with("/login?next="), "{path}");
    }
    let session = session_of(&stack, "tuning-signature-reader").await;
    for path in &paths {
        let response = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }

    grant_to(&stack, &reader, "signature", "read").await;
    let hub = page(&stack, &session, "/signatures").await;
    assert!(
        hub.contains(
            r#"<li><a href="/signatures/tuning"><b>Tuning</b><span class="muted">Signatures analysts asked to have tuned after dispositioning alerts as false positives, and what became of each request.</span></a></li>"#
        ),
        "{hub}"
    );
    let names = |stack: &Stack| {
        let pool = stack.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT name FROM service.saved_filters WHERE screen = 'signature_tuning' ORDER BY name",
            )
            .fetch_all(&pool)
            .await
            .expect("reads")
        }
    };
    assert!(names(&stack).await.is_empty());
    let queue = page(&stack, &session, "/signatures/tuning").await;
    assert_eq!(names(&stack).await, ["All", "Closed"]);
    page(&stack, &session, "/signatures/tuning").await;
    assert_eq!(names(&stack).await, ["All", "Closed"], "seeded once");
    assert!(
        queue.contains(&format!(
            r#"<td><a href="/signatures/tuning/{open}"><code>{SIG_A}</code></a></td>"#
        )),
        "{queue}"
    );
    assert!(
        !queue.contains(SIG_B),
        "the queue has no closed item: {queue}"
    );
    assert!(
        queue.contains(">Closed</a>") && queue.contains(">All</a>"),
        "{queue}"
    );
    assert!(
        queue.contains(r#"<a href="/api/signature-tuning/v1/items/export/csv">CSV</a>"#),
        "{queue}"
    );
    assert!(inline_free(&queue));

    let folded = stack
        .get("/signatures/tuning?state=declined")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&folded), "/signatures/tuning?f=state%3Adeclined");
    let declined = page(&stack, &session, "/signatures/tuning?f=state%3Adeclined").await;
    assert!(
        declined.contains(SIG_B) && !declined.contains(SIG_A),
        "{declined}"
    );
    assert!(declined.contains(HOSTILE_ESCAPED), "{declined}");
    assert!(!declined.contains("<script>alert"), "{declined}");
    let refused = stack
        .get("/signatures/tuning?f=state%3Aclosed")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
}

/// An item's page: its counts and what became of it; its requests, for a viewer with `alert:read`, each
/// with Withdraw where they may, which comes back to the page; a note instead without it; and 404 and 400
/// for an item that isn't one.
#[tokio::test]
async fn an_item_page_lists_its_requests_and_withdraws_one() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (me, session) = analyst(&stack, "tuning-item-viewer", &[("signature", "read")]).await;
    let (colleague, _) = analyst(&stack, "tuning-item-colleague", &[]).await;
    let (mine, theirs) = (
        fp_alert(&stack, &[SIG_A]).await,
        fp_alert(&stack, &[SIG_A]).await,
    );
    stack
        .service
        .request_signature_tuning(&me, &[mine], Some(HOSTILE), None)
        .await
        .expect("requests");
    request(&stack, &colleague, &[theirs], &[SIG_A]).await;
    let item = item_of(&stack, SIG_A).await;
    let href = format!("/signatures/tuning/{item}");

    let html = page(&stack, &session, &href).await;

    assert!(
        html.contains(&format!(
            "<h1>Tuning requests for <code>{SIG_A}</code></h1>"
        )),
        "{html}"
    );
    assert!(
        html.contains("<dt>Requests</dt><dd>2 live of 2</dd>"),
        "{html}"
    );
    assert!(
        html.contains("<dt>Versions requested</dt><dd>v1</dd>"),
        "{html}"
    );
    assert!(
        html.contains(HOSTILE_ESCAPED) && !html.contains("<script>alert"),
        "{html}"
    );
    let mine_id = request_of(&stack, mine, SIG_A).await;
    assert_eq!(
        html.matches(r#"/withdraw" class="inline">"#).count(),
        1,
        "only the viewer's own: {html}"
    );
    assert!(
        html.contains(&format!(
            r#"<form method="post" action="/signatures/tuning/requests/{mine_id}/withdraw" class="inline">"#
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(r#"<a href="/alerts/{theirs}">"#)),
        "{html}"
    );

    let done = post(
        &stack,
        &session,
        &format!("/signatures/tuning/requests/{mine_id}/withdraw"),
        &[("next", href.clone())],
    )
    .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&done), href);
    let html = page(&stack, &session, &href).await;
    assert!(
        html.contains("<dt>Requests</dt><dd>1 live of 1</dd>"),
        "{html}"
    );
    assert!(
        !html.contains(&format!(r#"<a href="/alerts/{mine}">"#)),
        "{html}"
    );

    // closed: when and by whom, the version and the comment
    stack
        .service
        .set_signature_tuning_state(
            &me_tuner(&stack).await,
            item,
            TuningState::Tuned,
            Some("narrowed"),
            Some("4f2a9c1"),
        )
        .await
        .expect("tunes");
    let html = page(&stack, &session, &href).await;
    let (_, closed) = times(&stack, item).await;
    assert!(
        html.contains(&format!(
            "<dt>Closed</dt><dd>{} by tuning-item-tuner</dd>",
            when(closed.expect("closed"))
        )),
        "{html}"
    );
    assert!(
        html.contains(r#"<dt>Tuned at version</dt><dd class="qa-text">4f2a9c1</dd>"#),
        "{html}"
    );
    assert!(
        !html.contains("/withdraw"),
        "a closed item's requests are its history: {html}"
    );

    // without alert:read, the counts and a note
    let reader = user(&stack, "tuning-item-reader").await;
    grant_to(&stack, &reader, "signature", "read").await;
    let reading = session_of(&stack, "tuning-item-reader").await;
    let html = page(&stack, &reading, &href).await;
    assert!(
        html.contains("<dt>Requests</dt><dd>1 live of 1</dd>"),
        "{html}"
    );
    assert!(
        html.contains(
            "Listing a signature's requests needs the alert:read permission, which you do not have."
        ),
        "{html}"
    );
    assert!(!html.contains("tuning-requests"), "{html}");

    for (path, status) in [
        ("/signatures/tuning/987654", StatusCode::NOT_FOUND),
        ("/signatures/tuning/x", StatusCode::BAD_REQUEST),
    ] {
        let response = stack
            .get(path)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), status, "{path}");
    }
}

/// A user holding signature:tune, who closes items in the item page's test.
async fn me_tuner(stack: &Stack) -> Actor {
    let tuner = user(stack, "tuning-item-tuner").await;
    grant_to(stack, &tuner, "signature", "tune").await;
    tuner
}

#[tokio::test]
async fn retry_and_takeover_keep_the_draft_and_tuning_without_repeating_successes() {
    use tuning_fixtures::*;
    let stack = stack().await;
    let (alice, session) = analyst(&stack, "alice", &[]).await;
    let (bob, _) = analyst(&stack, "bob", &[]).await;
    let detections = [(SIG_A, "a", None), (SIG_B, "b", None)];
    let done = alert_with(&stack, None, &detections).await;
    let stale = alert_with(&stack, None, &detections).await;
    let owned = alert_with(&stack, None, &detections).await;
    let draft = "Reviewed <maintenance> & backups";
    let review = stack
        .disposition_post(
            &session,
            &[
                ("alert", done.to_string()),
                ("alert", stale.to_string()),
                ("alert", owned.to_string()),
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("comment", draft.to_owned()),
                ("request_signature_tuning", "1".to_owned()),
                ("tune_listed", "1".to_owned()),
                ("tune_signature", SIG_B.to_owned()),
            ],
        )
        .await
        .text()
        .await
        .expect("review");
    stack
        .service
        .disposition(&alice, stale, "IGNORE", None, None)
        .await
        .expect("change");
    let Actor::User { id: owner, .. } = bob else {
        panic!("a user")
    };
    sqlx::query("UPDATE analysis.roots SET owner_id = $2, owned_at = now() WHERE id = $1")
        .bind(owned)
        .bind(owner.0)
        .execute(stack.test_db.db().pool())
        .await
        .expect("give to bob");
    let result = stack
        .disposition_post(&session, &confirmation(&review))
        .await;
    assert_eq!(result.status(), StatusCode::OK);
    let page = result.text().await.expect("mixed results");
    let mut expected = vec![(done, SIG_B.to_owned(), Some(draft.to_owned()))];
    assert_eq!(requests(&stack).await, expected);
    for (kind, target) in [("retry", stale), ("take-owned", owned)] {
        let marker = format!(r#"action="/alerts/disposition/review" class="{kind}">"#);
        let form = drawn_form(&page, &marker, None);
        let review = stack
            .disposition_post(&session, &form)
            .await
            .text()
            .await
            .expect("new review");
        let form = confirmation(&review);
        let ids: Vec<_> = form
            .iter()
            .filter(|(k, _)| k == "alert")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(ids, [&target.to_string()]);
        assert!(form.contains(&("comment".to_owned(), draft.to_owned())));
        if target == owned {
            assert!(form.contains(&("take_owned".to_owned(), format!("{owned}:{}", owner.0))));
        } else {
            assert!(!form.iter().any(|(k, _)| k == "take_owned"));
        }
        let result = stack.disposition_post(&session, &form).await;
        assert_eq!(result.status(), StatusCode::OK);
        expected.push((target, SIG_B.to_owned(), Some(draft.to_owned())));
        expected.sort();
        assert_eq!(requests(&stack).await, expected);
        let summary = stack
            .service
            .alert(&alice, target)
            .await
            .expect("alert")
            .summary;
        assert_eq!(summary.owner.expect("owner").username, "alice");
        assert_eq!(summary.comments.expect("comments")[0].comment, draft);
    }
    let summary = stack
        .service
        .alert(&alice, done)
        .await
        .expect("alert")
        .summary;
    assert_eq!(summary.comments.expect("comments").len(), 1);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM service.audit WHERE action = 'disposition' AND target_id = $1",
    )
    .bind(done.to_string())
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("audit");
    assert_eq!(audits, 1);
}
