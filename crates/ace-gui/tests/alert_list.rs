use crate::common::*;

/// The page's rows' ids, in order.
pub(crate) fn row_ids(page: &str) -> Vec<String> {
    page.split("id=\"alert-row-")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// The view function draws a page of alerts the service read: the viewer's columns in their order, the
/// headers that sort, the filter chips with links that remove them, the pager and the exports, every value
/// escaped, and nothing inline.
#[test]
fn the_list_view_draws_a_page_of_alerts() {
    let (one, two) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
    let page = ListedPage {
        alerts: vec![
            fixture_summary(one, HOSTILE, None),
            fixture_summary(two, "second", Some("FALSE_POSITIVE")),
        ],
        next: Some(format!("alert_date.desc.{two}")),
        total: 3,
    };
    let query = ListQuery {
        filters: vec![
            FilterEntry::text("Description", false, &[HOSTILE]),
            FilterEntry::text("Disposition", true, &["IGNORE", "DELIVERY"]),
        ],
        after: Some(format!("alert_date.desc.{}", uuid::Uuid::from_u128(9))),
        ..ListQuery::default()
    };
    let columns = ace_service::PreferenceKey::ManageColumns
        .parse(serde_json::json!({"order": ["disposition", "description"], "hidden": ["status"]}))
        .expect("a value");
    let ace_service::PreferenceValue::ManageColumns(columns) = columns else {
        panic!("manage_columns");
    };
    let view = list_view(
        &page,
        &query,
        &columns,
        &[],
        &std::collections::HashMap::new(),
        chrono_tz::Tz::UTC,
        vec!["a <warning>".to_owned()],
        None,
        &ace_service::Dispositions::ace3(),
        None,
    );
    let ids: Vec<&str> = view.list.headers.iter().map(|header| header.id).collect();
    assert_eq!(
        ids,
        [
            "disposition",
            "description",
            "date",
            "remediation",
            "queue",
            "owner"
        ],
        "the viewer's order, status hidden, and the columns the stored order predates last, in ace3's order"
    );
    // the Queue column (PLAN.md 7.13): its header sorts by it, ascending first, and a row's queue is a
    // link that narrows the list to it, keeping the other filters, as a click on a disposition does
    let queue = view
        .list
        .headers
        .iter()
        .find(|h| h.id == "queue")
        .expect("queue");
    assert_eq!((queue.label.as_str(), queue.arrow), ("Queue", ""));
    let sorts = queue.href.as_deref().expect("it sorts");
    assert!(
        sorts.contains("sort=queue") && sorts.contains("dir=asc") && !sorts.contains("after="),
        "{sorts}"
    );
    let cell = view.list.rows[0]
        .cells
        .iter()
        .find(|cell| cell.id == "queue")
        .expect("a queue cell");
    assert_eq!(cell.text, "<q>ueue & \"co\"");
    let narrows = cell.href.as_deref().expect("a link");
    assert!(
        narrows.contains("f=description") && narrows.contains("f=%21disposition"),
        "{narrows}"
    );
    let decoded = ListQuery::parse(
        &serde_urlencoded::from_str::<Vec<(String, String)>>(narrows.trim_start_matches("/?"))
            .expect("pairs"),
    )
    .expect("a list")
    .query
    .filters;
    assert_eq!(
        decoded.last(),
        Some(&FilterEntry::text("Queue", false, &["<q>ueue & \"co\""])),
        "the link holds the queue itself"
    );
    assert_eq!(view.chips.len(), 2);
    assert!(view.chips[1].inverted);
    let html = ListPage::new(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/"),
        view.clone(),
    )
    .render()
    .expect("renders");
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img"), "{html}");
    assert!(!html.contains("<warning>"));
    assert!(!html.contains("<q>"), "{html}");
    assert!(
        html.contains(">&#60;q&#62;ueue &#38; &#34;co&#34;</a></td>"),
        "{html}"
    );
    // the hostile title's handler is text: every_template_escapes_html checks the templates themselves
    assert!(!html.contains("style="), "{html}");
    assert_eq!(row_ids(&html), [one.to_string(), two.to_string()]);
    // the disposition links narrow the list to it, the title to the alert
    assert!(html.contains(&format!(r#"<a href="/alerts/{one}">"#)));
    assert!(
        html.contains(r#"class="badge disposition-light">OPEN</a>"#)
            && html.contains(r#"class="badge disposition-success">FALSE_POSITIVE</a>"#),
        "{html}"
    );
    // the pager: the first page, since this isn't it, and the next
    let next = view.list.next.as_deref().expect("a next page");
    assert!(
        next.contains(&format!("after=alert_date.desc.{two}")),
        "{next}"
    );
    assert!(
        view.list
            .first
            .as_deref()
            .is_some_and(|first| !first.contains("after="))
    );
    // a chip's link removes it and keeps the other
    let remove = &view.chips[0].remove;
    assert!(
        !remove.contains("description") && remove.contains("disposition"),
        "{remove}"
    );
    // the refresh reads the same list, and the export the same filters in the viewer's zone
    assert!(
        view.refresh.starts_with("/alerts/list?f=description"),
        "{}",
        view.refresh
    );
    assert!(view.refresh.contains("after="));
    assert!(
        view.export_csv
            .starts_with("/api/alerts/v1/alerts/export/csv?f=")
    );
    assert!(view.export_csv.ends_with("tz=UTC"));
    // the refresh's expression is fixed text, its URL an attribute
    assert!(
        html.contains(
            r#"data-on-interval__duration.30s="!document.hidden && @get(el.dataset.refresh)""#
        ),
        "{html}"
    );
    // a sorted header toggles its direction
    let date = view
        .list
        .headers
        .iter()
        .find(|h| h.id == "date")
        .expect("date");
    assert_eq!(date.arrow, "↓");
    assert!(
        date.href
            .as_deref()
            .is_some_and(|href| href.contains("dir=asc"))
    );

    // the fragment a refresh sends is the table alone, with the id Datastar morphs by
    let fragment = AlertListFragment {
        list: alert_list(
            &page,
            &query,
            &columns,
            chrono_tz::Tz::UTC,
            &ace_service::Dispositions::ace3(),
        ),
    }
    .render()
    .expect("renders");
    assert!(
        fragment.starts_with("<div id=\"alert-list\">"),
        "{fragment}"
    );
    assert!(
        html.contains(&fragment),
        "the page includes the same fragment"
    );

    // range selection (ace3 5fb36276): the page loads its scripts after Datastar, from this origin
    // with the nonce and deferred, and nothing inline. The script finds a row's box by what the bulk
    // form posts, and sends the page one event, whose handler is fixed text over the ids it names.
    let scripts = script_tags(&html);
    assert_eq!(
        scripts.len(),
        4,
        "Datastar, selection, disposition review and preview: {scripts:?}"
    );
    let select = asset_named(
        scripts[1]
            .split("src=\"/static/")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("a source"),
    )
    .expect("an embedded asset");
    assert!(select.name.starts_with("select."), "{}", select.name);
    assert_eq!(
        scripts[1],
        format!(r#"<script nonce="n0nce" src="{}" defer>"#, select.url())
    );
    assert!(
        html.contains(
            r#"data-on:ace-select="$_sel = $_sel.filter(id => !evt.detail.on.includes(id) && !evt.detail.off.includes(id)).concat(evt.detail.on)""#
        ),
        "{html}"
    );
    for id in [one, two] {
        assert!(
            html.contains(&format!(
                r#"<input type="checkbox" form="bulk" name="alert" value="{id}" aria-label="Tick this alert""#
            )),
            "{html}"
        );
    }
    let script = std::str::from_utf8(select.bytes).expect("text");
    contains_all(
        script,
        &[
            // the boxes it reads are the rows' own, and the event is the one the page handles
            r##"var BOXES = '#alert-list tr:not([hidden]) input[type="checkbox"][name="alert"]';"##,
            r#"document.getElementById("alert-page")"#,
            r#"new CustomEvent("ace-select", { detail: { on: on, off: off } })"#,
        ],
    );
    // it writes nothing into the page and evaluates no text, so no alert's text can become markup or code
    for never in [
        "innerHTML",
        "outerHTML",
        "insertAdjacent",
        "document.write",
        "eval(",
        "Function(",
        "setAttribute",
        "fetch(",
        "XMLHttpRequest",
        "http://",
        "https://",
    ] {
        assert!(!script.contains(never), "select.js has {never}");
    }
    // a refresh brings rows, never a script or the handler: both stay on the page around it
    assert!(script_tags(&fragment).is_empty(), "{fragment}");
    assert!(!fragment.contains("ace-select"), "{fragment}");
}

/// The Done check's GUI half: the list filters and pages through fixture alerts read from Postgres by the
/// service, through the server, its editor's form folding a filter into the URL, and its refresh sending
/// the same list as a fragment.
#[tokio::test]
async fn the_list_filters_and_pages_through_fixture_alerts() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let mut made = Vec::new();
    for n in 0..5 {
        let disposition = (n % 2 == 1).then_some("FALSE_POSITIVE");
        made.push(
            list_alert(
                &stack,
                &format!("fixture {n}"),
                &format!("2026-01-0{}T10:00:00Z", n + 1),
                disposition,
            )
            .await,
        );
    }
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };
    let ids = |list: &[uuid::Uuid]| list.iter().map(|id| id.to_string()).collect::<Vec<_>>();

    // every alert, newest first, two at a time
    let mut seen = Vec::new();
    let mut path = "/?size=2".to_owned();
    loop {
        let (status, page) = get(path.clone()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("5 alerts"), "{page}");
        seen.extend(row_ids(&page));
        let Some(next) = page
            .split(r#"rel="next""#)
            .next()
            .and_then(|before| before.rsplit("href=\"").next())
            .filter(|_| page.contains(r#"rel="next""#))
        else {
            break;
        };
        path = next
            .split('"')
            .next()
            .expect("a link")
            .replace("&#38;", "&");
        assert!(seen.len() <= 5, "paging ends");
    }
    let newest: Vec<uuid::Uuid> = made.iter().rev().copied().collect();
    assert_eq!(seen, ids(&newest));

    // a filter, as a share link writes it
    let (_, page) = get("/?f=disposition:OPEN".to_owned()).await;
    assert_eq!(row_ids(&page), ids(&[made[4], made[2], made[0]]));
    let (_, page) = get("/?f=!disposition:OPEN&sort=description&dir=asc".to_owned()).await;
    assert_eq!(row_ids(&page), ids(&[made[1], made[3]]));
    // the editor's form folds a filter into the URL and comes back to it
    let response = stack
        .get("/?f=disposition:OPEN&add=description&value=fixture%204")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let to = location(&response).to_owned();
    assert_eq!(to, "/?f=disposition%3AOPEN&f=description%3Afixture%25204");
    let (_, page) = get(to).await;
    assert_eq!(row_ids(&page), ids(&[made[4]]));
    // a filter the list doesn't have is left out, saying so; a broken one shows the list without filters
    let (status, page) = get("/?f=reviewed:CORRECT".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("a disposition has no review yet"), "{page}");
    assert_eq!(row_ids(&page).len(), 5);
    let (status, page) = get("/?f=tag:a,,b".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("That filter couldn"), "{page}");
    assert_eq!(row_ids(&page).len(), 5);
    let (status, _) = get("/?sort=status".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // range selection through the server: the page's policy is as strict as every page's, its script
    // is served from the binary under its hash, and a signed-out visitor is sent to the login
    let response = stack
        .get("/?f=disposition:OPEN")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("text")
        .to_owned();
    let page = response.text().await.expect("a page");
    let nonce = page
        .split("data-nonce=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the nonce");
    assert_eq!(policy, ace_gui::content_security_policy(nonce));
    assert!(!policy.contains("unsafe"), "{policy}");
    assert!(inline_free(&page), "{page}");
    let scripts = script_tags(&page);
    assert_eq!(scripts.len(), 4, "{scripts:?}");
    let preview_hash = hex::encode(Sha256::digest(include_bytes!("../static/preview.js")));
    assert_eq!(
        scripts[3],
        format!(
            r#"<script nonce="{nonce}" src="/static/preview.{}.js" defer>"#,
            &preview_hash[..16]
        )
    );
    let url = scripts[1]
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a source");
    assert_eq!(
        scripts[1],
        format!(r#"<script nonce="{nonce}" src="{url}" defer>"#)
    );
    let served = stack.get(url).send().await.expect("answered");
    assert_eq!(served.status(), StatusCode::OK, "{url}");
    assert_eq!(
        served.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(
        served.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    let bytes = served.bytes().await.expect("bytes");
    assert_eq!(
        &bytes[..],
        include_bytes!("../static/select.js"),
        "the list's script is the repository's file"
    );
    let hash = hex::encode(Sha256::digest(&bytes));
    assert_eq!(url, format!("/static/select.{}.js", &hash[..16]));
    let stale = stack
        .get("/static/select.js")
        .send()
        .await
        .expect("answered");
    assert_eq!(stale.status(), StatusCode::NOT_FOUND);
    let anonymous = stack.get("/").send().await.expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    // no other page loads it
    let (_, saved) = get("/filters/saved".to_owned()).await;
    assert_eq!(script_tags(&saved).len(), 1, "{saved}");

    // the refresh sends the same list as its fragment, and a request with no session gets 401
    let (status, fragment) = get("/alerts/list?f=disposition:OPEN".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fragment.starts_with("<div id=\"alert-list\">"),
        "{fragment}"
    );
    assert!(!fragment.contains("<html"));
    assert_eq!(row_ids(&fragment), ids(&[made[4], made[2], made[0]]));
    let anonymous = stack
        .get("/alerts/list")
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    // a viewer without alert:read sees no list
    let _bob = user(&stack, "bob").await;
    let bob = session_of(&stack, "bob").await;
    let refused = stack
        .get("/")
        .header("cookie", cookie(&bob))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}

/// ace3's bulk "Set Disposition": each ticked alert through the service on its own, with its permission
/// and its audit row, and the page says which it did and which it couldn't.
#[tokio::test]
async fn a_bulk_disposition_is_each_alert_s_own_write() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let one = list_alert(&stack, "one", "2026-01-01T10:00:00Z", None).await;
    let two = list_alert(&stack, "two", "2026-01-02T10:00:00Z", None).await;
    let post = |form| stack.confirm_disposition(&session, form);
    let form = |ids: &[String]| {
        let mut form = vec![
            ("disposition", "FALSE_POSITIVE".to_owned()),
            ("next", "/?f=disposition:OPEN".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.clone())));
        form
    };
    // without alert:write, each is refused and nothing changes
    let audit = stack.audit_count().await;
    let refused = post(form(&[one.to_string(), two.to_string()])).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let page = refused.text().await.expect("a page");
    assert!(page.contains("0 alerts dispositioned, 2 not"), "{page}");
    assert!(page.contains("alert:write"), "{page}");
    assert_eq!(stack.audit_count().await, audit);

    let Actor::User { id, .. } = &alice else {
        panic!("a user")
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new("alert", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let audit = stack.audit_count().await;
    let missing = uuid::Uuid::from_u128(77);
    let done = post(form(&[
        one.to_string(),
        two.to_string(),
        missing.to_string(),
        "x".to_owned(),
    ]))
    .await;
    assert_eq!(done.status(), StatusCode::OK);
    let page = done.text().await.expect("a page");
    assert!(page.contains("2 alerts dispositioned, 2 not"), "{page}");
    assert!(page.contains(&format!("{missing}: no alert")), "{page}");
    assert!(
        page.contains(r#"<a href="/?f=disposition:OPEN">Back to the list</a>"#),
        "{page}"
    );
    assert!(inline_free(&page));
    assert_eq!(stack.audit_count().await, audit + 2, "a row for each alert");
    let dispositions: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT disposition FROM analysis.roots WHERE id = ANY($1) ORDER BY alerted_at",
    )
    .bind(vec![one, two])
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(
        dispositions,
        [
            Some("FALSE_POSITIVE".to_owned()),
            Some("FALSE_POSITIVE".to_owned())
        ]
    );

    // a disposition of the wrong shape, none ticked, or too many, is refused whole
    for bad in [
        vec![
            ("disposition", "not one".to_owned()),
            ("alert", one.to_string()),
        ],
        vec![("disposition", "IGNORE".to_owned())],
        std::iter::once(("disposition", "IGNORE".to_owned()))
            .chain((0..=ace_gui::list::MAX_BULK).map(|_| ("alert", one.to_string())))
            .collect(),
    ] {
        let response = post(bad).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    // the site's dispositions: one it doesn't have, and one only ACE sets, are refused whole
    for bad in ["MALICIOUS", "SIMULATED", "SITE_SWEEP"] {
        let response = post(vec![
            ("disposition", bad.to_owned()),
            ("alert", one.to_string()),
        ])
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(stack.audit_count().await, audit + 2);
    // one with show_save_to_event offers Save to Event for the alerts dispositioned, to a viewer with
    // event:write only; and an alert whose disposition only ACE sets is refused on its own
    let with = |disposition: &str, ids: &[uuid::Uuid]| {
        let mut form = vec![
            ("disposition", disposition.to_owned()),
            ("next", "/".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form
    };
    let page = post(with("SITE_CHECKED", &[one]))
        .await
        .text()
        .await
        .expect("a page");
    assert!(page.contains("1 alert dispositioned"), "{page}");
    assert!(!page.contains("Save to Event"), "no event:write: {page}");
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new("event", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    sqlx::query("UPDATE analysis.roots SET disposition = 'SITE_SWEEP' WHERE id = $1")
        .bind(two)
        .execute(stack.test_db.db().pool())
        .await
        .expect("as ACE would");
    let answer = post(with("SITE_CHECKED", &[one, two])).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let page = answer.text().await.expect("a page");
    assert!(page.contains("1 alert dispositioned, 1 not"), "{page}");
    assert!(page.contains("set only by ACE"), "{page}");
    assert!(
        page.contains(r#"<form method="get" action="/events/add" class="save-to-event">"#),
        "{page}"
    );
    assert!(
        page.contains(&format!(
            r#"<input type="hidden" name="alert" value="{one}">"#
        )),
        "{page}"
    );
    assert!(
        !page
            .split_once(r#"class="save-to-event""#)
            .expect("event form")
            .1
            .contains(&format!(r#"name="alert" value="{two}""#)),
        "{page}"
    );
    let page = post(with("FALSE_POSITIVE", &[one]))
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        !page.contains("Save to Event"),
        "FALSE_POSITIVE doesn't offer it: {page}"
    );
    // the list's menu offers what an analyst may choose, the filter's suggestions every disposition
    let list = stack
        .http
        .get(format!("{}/", stack.url))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    let menu = list
        .split(r#"<select id="bulk-disposition" name="disposition">"#)
        .nth(1)
        .and_then(|rest| rest.split("</select>").next())
        .expect("the bulk menu");
    assert!(
        menu.contains(r#"<option value="SITE_CHECKED">SITE_CHECKED</option>"#),
        "{menu}"
    );
    assert!(
        menu.contains(r#"<option value="DAMAGE">DAMAGE</option>"#),
        "{menu}"
    );
    assert!(
        !menu.contains("SIMULATED") && !menu.contains("SITE_SWEEP"),
        "{menu}"
    );
    assert!(
        menu.find("OPEN") < menu.find("FALSE_POSITIVE")
            && menu.find("DAMAGE") < menu.find("SITE_CHECKED"),
        "ace3's order, the site's own after: {menu}"
    );
    let suggested = list
        .split(r#"<datalist id="filter-values">"#)
        .nth(1)
        .and_then(|rest| rest.split("</datalist>").next())
        .expect("the suggestions");
    assert!(
        suggested.contains(r#"<option value="SIMULATED">"#),
        "{suggested}"
    );
    assert!(
        suggested.contains(r#"<option value="SITE_SWEEP">"#),
        "{suggested}"
    );
    // a badge in the site's css: DAMAGE is warning here
    sqlx::query("UPDATE analysis.roots SET disposition = 'DAMAGE' WHERE id = $1")
        .bind(one)
        .execute(stack.test_db.db().pool())
        .await
        .expect("dispositions");
    let list = stack
        .http
        .get(format!("{}/?f=disposition:DAMAGE", stack.url))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        list.contains(r#"class="badge disposition-warning">DAMAGE</a>"#),
        "{list}"
    );
    // css is any class token, as ace3's is any text: the site's own class, which the stylesheet has no
    // rule for, so it shows as the plain badge
    sqlx::query("UPDATE analysis.roots SET disposition = 'SITE_CHECKED' WHERE id = $1")
        .bind(one)
        .execute(stack.test_db.db().pool())
        .await
        .expect("dispositions");
    let list = stack
        .http
        .get(format!("{}/?f=disposition:SITE_CHECKED", stack.url))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        list.contains(r#"class="badge disposition-site-checked_1">SITE_CHECKED</a>"#),
        "{list}"
    );
    let audit = stack.audit_count().await;
    // and another site can't post it
    let cross = stack
        .http
        .post(format!("{}/alerts/disposition/review", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("disposition", "IGNORE"), ("alert", &one.to_string())])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit);
}

/// The saved filter forms and the column chooser write through the service, and the list draws what they
/// wrote: a quick filter's badge with its count, and the columns in their new order.
#[tokio::test]
async fn saved_filters_and_columns_are_forms() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    list_alert(&stack, "open one", "2026-01-01T10:00:00Z", None).await;
    list_alert(&stack, "closed one", "2026-01-02T10:00:00Z", Some("IGNORE")).await;
    let post = |path: &str, form: Vec<(&str, &str)>| {
        let request = stack.post(path, &form).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let saved = post(
        "/filters/saved",
        vec![
            ("name", "Open <b>ones</b>"),
            ("f", "disposition:OPEN"),
            ("quick", "on"),
            ("indicator", "on"),
            ("next", "/?f=disposition:OPEN"),
        ],
    )
    .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&saved), "/?f=disposition:OPEN");
    let again = post(
        "/filters/saved",
        vec![("name", "Open <b>ones</b>"), ("f", "disposition:OPEN")],
    )
    .await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    let page = stack
        .get("/?f=disposition:OPEN")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(r#"<a class="badge current" href="/?f=disposition%3AOPEN">Open &#60;b&#62;ones&#60;/b&#62; <span class="count">1</span></a>"#),
        "{page}"
    );
    let filters = stack
        .service
        .saved_filters(&alice, FilterScreen::Alerts)
        .await
        .expect("lists");
    let id = filters[0].id.to_string();
    let unpinned = post(
        &format!("/filters/saved/{id}/quick"),
        vec![("pin", "false"), ("next", "/")],
    )
    .await;
    assert_eq!(unpinned.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        stack
            .service
            .saved_filters(&alice, FilterScreen::Alerts)
            .await
            .expect("lists")[0]
            .quick_filter_order,
        None
    );
    let deleted = post(&format!("/filters/saved/{id}/delete"), vec![("next", "/")]).await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert!(
        stack
            .service
            .saved_filters(&alice, FilterScreen::Alerts)
            .await
            .expect("lists")
            .is_empty()
    );

    // the columns: move the disposition first, past the owner (7.17), the queue, the remediation
    // (5.16), the alert and the date, hide the date, and reset
    for (column, action) in [
        ("disposition", "up"),
        ("disposition", "up"),
        ("disposition", "up"),
        ("disposition", "up"),
        ("disposition", "up"),
        ("date", "hide"),
    ] {
        let moved = post(
            "/preferences/manage-columns",
            vec![("column", column), ("action", action), ("next", "/")],
        )
        .await;
        assert_eq!(moved.status(), StatusCode::SEE_OTHER);
    }
    let columns = stack.service.manage_columns(&alice).await.expect("reads");
    assert_eq!(
        columns.order,
        [
            "disposition",
            "date",
            "description",
            "remediation",
            "queue",
            "owner",
            "status"
        ]
    );
    assert_eq!(columns.hidden, ["date"]);
    let page = stack
        .get("/")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    let headers: Vec<&str> = page
        .split("<th data-col-id=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert_eq!(
        headers,
        [
            "disposition",
            "description",
            "remediation",
            "queue",
            "owner",
            "status"
        ]
    );
    for bad in [
        vec![("column", "nope"), ("action", "up")],
        vec![("column", "date"), ("action", "drag")],
    ] {
        assert_eq!(
            post("/preferences/manage-columns", bad).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let reset = post(
        "/preferences/manage-columns",
        vec![("action", "reset"), ("next", "/")],
    )
    .await;
    assert_eq!(reset.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        stack.service.manage_columns(&alice).await.expect("reads"),
        ManageColumnsPreference::default()
    );
}

/// 7.13's queue pieces through the server, where ace3 has them: the list's Queue column and order, the
/// alert page's queue, the `Last 24h` and `Last 7d` quick filters a person new to the list gets when the
/// page is drawn (never from its refresh), and the `$USER_QUEUE` tip on the saved filters page.
#[tokio::test]
async fn the_queue_is_on_the_list_and_the_alert_and_new_people_get_ace3_s_quick_filters() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let db = stack.test_db.db();
    let hostile = "<q>ueue & \"co\"";
    let mut made = Vec::new();
    for (title, queue, age) in [
        ("in triage, old", "triage", "30 days"),
        ("in triage, new", "triage", "1 hour"),
        ("in default", "default", "2 hours"),
        ("in a hostile queue", hostile, "3 days"),
    ] {
        let id = list_alert(&stack, title, "2026-01-01T10:00:00Z", None).await;
        sqlx::query(
            "UPDATE analysis.roots SET queue = $2, alerted_at = now() - $3::interval WHERE id = $1",
        )
        .bind(id)
        .bind(queue)
        .bind(age)
        .execute(db.pool())
        .await
        .expect("sets its queue");
        made.push(id);
    }
    let (triage_old, triage_new, default, odd) = (made[0], made[1], made[2], made[3]);
    sqlx::query("UPDATE service.users SET queue = 'triage' WHERE username = 'alice'")
        .execute(db.pool())
        .await
        .expect("alice works triage");
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };
    let ids = |list: &[uuid::Uuid]| list.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    let saved = || async {
        stack
            .service
            .saved_filters(&alice, FilterScreen::Alerts)
            .await
            .expect("lists")
    };

    // the refresh writes nothing: a list that only refreshes seeds no filter
    let audits = stack.audit_count().await;
    let request = stack
        .get("/alerts/list")
        .header("cookie", cookie(&session))
        .header("datastar-request", "true");
    assert_eq!(
        request.send().await.expect("answered").status(),
        StatusCode::OK
    );
    assert!(saved().await.is_empty());
    assert_eq!(stack.audit_count().await, audits);

    // the page, drawn for someone new: the two quick filters, with one audit row, once
    let (status, page) = get("/".to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(stack.audit_count().await, audits + 1);
    let filters = saved().await;
    assert_eq!(
        filters
            .iter()
            .map(|filter| (filter.name.as_str(), filter.quick_filter_order))
            .collect::<Vec<_>>(),
        [("Last 24h", Some(0)), ("Last 7d", Some(1))]
    );
    // each is a badge on the page that drew them, a link to the list in the viewer's queue and window
    let badge = |name: &str| {
        let link = page
            .split(&format!(">{name}</a>"))
            .next()
            .and_then(|before| before.rsplit("href=\"").next())
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("no {name} badge in {page}"));
        link.replace("&#38;", "&")
    };
    let (day, week) = (badge("Last 24h"), badge("Last 7d"));
    assert!(day.contains("USER_QUEUE") && day.contains("-24h"), "{day}");
    let (_, listed) = get(day).await;
    assert_eq!(row_ids(&listed), ids(&[triage_new]));
    let (_, listed) = get(week).await;
    assert_eq!(
        row_ids(&listed),
        ids(&[triage_new]),
        "the old one is past it"
    );
    get("/".to_owned()).await;
    assert_eq!(stack.audit_count().await, audits + 1, "seeded once");
    assert_eq!(saved().await.len(), 2);

    // the Queue column: after the alert, before the disposition, each queue a link that narrows to it
    let headers: Vec<&str> = page
        .split("<th data-col-id=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert_eq!(
        headers,
        [
            "date",
            "description",
            "remediation",
            "queue",
            "owner",
            "disposition",
            "status"
        ]
    );
    assert!(!page.contains("<q>"), "{page}");
    assert!(
        page.contains(">&#60;q&#62;ueue &#38; &#34;co&#34;</a></td>"),
        "{page}"
    );
    let (_, narrowed) = get("/?f=queue:triage".to_owned()).await;
    assert_eq!(row_ids(&narrowed), ids(&[triage_new, triage_old]));
    // and its order, both ways, by the queue's bytes then the id: "<q>…" sorts before "default"
    let (first, second) = if triage_old < triage_new {
        (triage_old, triage_new)
    } else {
        (triage_new, triage_old)
    };
    let (status, sorted) = get("/?sort=queue&dir=asc".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row_ids(&sorted), ids(&[odd, default, first, second]));
    assert!(sorted.contains("Queue↑"), "{sorted}");
    let (_, sorted) = get("/?sort=queue".to_owned()).await;
    assert_eq!(row_ids(&sorted), ids(&[second, first, default, odd]));
    // paged one at a time, the cursor carries the queue, hostile text and all
    let mut seen = Vec::new();
    let mut path = "/?sort=queue&dir=asc&size=1".to_owned();
    loop {
        let (status, page) = get(path.clone()).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        seen.extend(row_ids(&page));
        let Some(next) = page
            .split(r#"rel="next""#)
            .next()
            .and_then(|before| before.rsplit("href=\"").next())
            .filter(|_| page.contains(r#"rel="next""#))
        else {
            break;
        };
        path = next
            .split('"')
            .next()
            .expect("a link")
            .replace("&#38;", "&");
        assert!(seen.len() <= 4, "paging ends");
    }
    assert_eq!(seen, ids(&[odd, default, first, second]));

    // the alert's page has its queue among its details, as text
    let (status, alert) = get(format!("/alerts/{odd}")).await;
    assert_eq!(status, StatusCode::OK, "{alert}");
    assert!(
        alert.contains("<th>Queue</th><td>&#60;q&#62;ueue &#38; &#34;co&#34;</td>"),
        "{alert}"
    );
    let (_, alert) = get(format!("/alerts/{triage_new}")).await;
    assert!(alert.contains("<th>Queue</th><td>triage</td>"), "{alert}");

    // the saved filters page has ace3's tip under its table
    let (status, manage) = get("/filters/saved".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        manage.contains("Tip: use <code>$USER_QUEUE</code> as a Queue value"),
        "{manage}"
    );
    assert!(manage.contains(">Last 24h</a>") && manage.contains(">Last 7d</a>"));

    // deleted, they stay deleted
    for filter in &filters {
        let deleted = stack
            .post(
                &format!("/filters/saved/{}/delete", filter.id),
                &[("next", "/")],
            )
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    }
    let (_, page) = get("/".to_owned()).await;
    assert!(!page.contains(">Last 24h</a>"), "{page}");
    assert!(saved().await.is_empty());

    // someone without alert:read is refused the page and is given nothing
    user(&stack, "bob").await;
    let bobs = session_of(&stack, "bob").await;
    let refused = stack
        .get("/")
        .header("cookie", cookie(&bobs))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let seeds = sqlx_count(
        &stack.test_db,
        "SELECT count(*) FROM service.saved_filter_seeds",
    )
    .await;
    assert_eq!(seeds, 1, "alice's");
}

/// The refresh is bounded as 5.8's stream is: past its places, in all or for one user, it answers 503 and
/// the page stays as it was, and a refresh holds its place only while it runs.
#[tokio::test(flavor = "multi_thread")]
async fn list_refreshes_are_bounded() {
    let stack =
        stack_from(|service| Gui::new(service, Transport::Plain).with_refresh_limits(4, 1)).await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "one", "2026-01-01T10:00:00Z", None).await;
    // a lock holds the first refresh's read, so it keeps its place
    let mut locker = stack.test_db.db().pool().begin().await.expect("begins");
    sqlx::query("LOCK TABLE service.user_preferences IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locker)
        .await
        .expect("locks");
    let refresh = || {
        stack
            .get("/alerts/list")
            .header("cookie", cookie(&session))
            .header("datastar-request", "true")
            .send()
    };
    let held = tokio::spawn(refresh());
    let guard = std::time::Duration::from_secs(30);
    tokio::time::timeout(guard, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_locks l JOIN pg_stat_activity a USING (pid)
                 WHERE a.datname = current_database() AND NOT l.granted
                   AND l.relation = 'service.user_preferences'::regclass)",
            )
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("read waiters");
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first refresh should reach the locked table");
    let refused = tokio::time::timeout(guard, refresh())
        .await
        .expect("refresh refused")
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let read = stack
        .get(&format!("/alerts/{id}/preview"))
        .header("cookie", cookie(&session))
        .send();
    let preview = tokio::time::timeout(guard, read)
        .await
        .expect("preview independent of refresh")
        .expect("answered");
    assert_eq!(preview.status(), StatusCode::OK);
    locker.rollback().await.expect("unlocks");
    let first = tokio::time::timeout(guard, held)
        .await
        .expect("refresh finishes")
        .expect("joins")
        .expect("answered");
    assert_eq!(first.status(), StatusCode::OK);
    // the place went back
    assert_eq!(refresh().await.expect("answered").status(), StatusCode::OK);
}

/// The views of ownership (ace3's `test_manage.py` owner column cases, and its Take and Assign Ownership
/// buttons): the list's Owner column, whose cell narrows the list to that owner and whose header sorts by
/// it; the bulk form's two buttons and the users Assign offers, for a viewer who may; Reset's owner half;
/// the alert page's owner and forms; and the pages that say what was left with its owner, with the form
/// that takes it. An owner's name is a person's text, drawn escaped.
#[test]
fn the_ownership_views_draw_owners_as_text() {
    let (one, two) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
    let at = chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time");
    let page = ListedPage {
        alerts: vec![
            AlertSummary {
                owner: Some(hostile_owner(7)),
                owned_at: Some(at),
                ..fixture_summary(one, "owned", None)
            },
            fixture_summary(two, "nobody's", None),
        ],
        next: None,
        total: 2,
    };
    let query = ListQuery {
        filters: vec![FilterEntry::text("Owner", false, &["None", "$USER"])],
        ..ListQuery::default()
    };
    let choices = [
        OwnerChoice {
            id: UserId(uuid::Uuid::from_u128(7)),
            name: HOSTILE.to_owned(),
            username: "jane".to_owned(),
        },
        OwnerChoice {
            id: UserId(uuid::Uuid::from_u128(8)),
            name: "plain".to_owned(),
            username: "plain".to_owned(),
        },
    ];
    let draw = |owners: Option<&[OwnerChoice]>| {
        let view = list_view(
            &page,
            &query,
            &ManageColumnsPreference::default(),
            &[],
            &std::collections::HashMap::new(),
            chrono_tz::Tz::UTC,
            Vec::new(),
            None,
            &ace_service::Dispositions::ace3(),
            owners,
        );
        let html = drawn_safely(&ListPage::new(
            Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/"),
            view.clone(),
        ));
        (view, html)
    };
    let (view, html) = draw(Some(&choices));

    // the column is where ace3 has it, between the queue and the disposition, and its header sorts
    let ids: Vec<&str> = view.list.headers.iter().map(|header| header.id).collect();
    assert_eq!(
        ids,
        [
            "date",
            "description",
            "remediation",
            "queue",
            "owner",
            "disposition",
            "status"
        ]
    );
    let header = &view.list.headers[4];
    assert_eq!(header.label, "Owner");
    assert!(
        header
            .href
            .as_deref()
            .is_some_and(|href| href.contains("sort=owner") && href.contains("dir=asc")),
        "{header:?}"
    );
    // the owner's cell: their name, and a link that puts the Owner filter in place of the one in effect
    let cell = view.list.rows[0]
        .cells
        .iter()
        .find(|cell| cell.id == "owner")
        .expect("the owner's cell");
    assert_eq!(cell.text, HOSTILE);
    let narrows = cell.href.as_deref().expect("a link");
    let decoded = ListQuery::parse(
        &serde_urlencoded::from_str::<Vec<(String, String)>>(narrows.trim_start_matches("/?"))
            .expect("pairs"),
    )
    .expect("a list")
    .query
    .filters;
    assert_eq!(decoded, [FilterEntry::text("Owner", false, &[HOSTILE])]);
    assert!(
        html.contains(&format!(r#"">{HOSTILE_ESCAPED}</a></td>"#)),
        "{html}"
    );
    // nobody's alert has an empty cell and no link
    let empty = view.list.rows[1]
        .cells
        .iter()
        .find(|cell| cell.id == "owner")
        .expect("the owner's cell");
    assert_eq!((empty.text.as_str(), &empty.href), ("", &None));
    assert!(html.contains(r#"<td data-col-id="owner"></td>"#), "{html}");

    // Reset is ace3's default (`_default_filters`): open, nobody's or the viewer's, in the viewer's queue
    // a share link's value is quoted, then the URL's: the `$` of `$USER` twice
    assert_eq!(
        view.reset,
        "/?f=disposition%3AOPEN&f=owner%3ANone%2C%2524USER&f=queue%3A%2524USER_QUEUE"
    );
    // the bulk form's buttons, and who Assign offers
    assert!(view.can_own);
    assert_eq!(
        view.owners,
        [
            OwnerOption {
                id: uuid::Uuid::from_u128(7),
                name: format!("{HOSTILE} (jane)"),
            },
            OwnerOption {
                id: uuid::Uuid::from_u128(8),
                name: "plain".to_owned(),
            },
        ]
    );
    assert!(
        html.contains(r#"<button type="submit" formaction="/alerts/owner" name="owner" value="me""#)
            && html.contains(
                r#"<button type="submit" formaction="/alerts/owner" name="owner" value="assign">Assign</button>"#
            )
            && html.contains(r#"<option value="">nobody (unassign)</option>"#)
            && html.contains(&format!(
                r#"<option value="00000000-0000-0000-0000-000000000007">{HOSTILE_ESCAPED} (jane)</option>"#
            )),
        "{html}"
    );
    // someone who can't write has neither
    let (reader, html) = draw(None);
    assert!(!reader.can_own && reader.owners.is_empty());
    assert!(
        !html.contains("/alerts/owner") && !html.contains("bulk-assignee"),
        "{html}"
    );

    // the alert's page: who owns it and since when, and the forms for a viewer who may
    let (mut tree, comments) = fixture_tree();
    tree.alert.summary.owner = Some(hostile_owner(7));
    tree.alert.summary.owned_at = Some(at);
    let id = tree.alert.summary.id;
    let alert_page = |tree: &AlertTree, ownership: Option<OwnershipForms>| {
        drawn_safely(
            &AlertPage::new(
                Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
                tree,
                &comments,
                &ObservableActions::empty(),
                &std::collections::BTreeMap::new(),
            )
            .expect("a page")
            .with_ownership(ownership),
        )
    };
    let users = || view.owners.clone();
    let theirs = alert_page(
        &tree,
        Some(OwnershipForms {
            mine: false,
            users: users(),
        }),
    );
    assert!(
        theirs.contains(&format!(
            "<th>Owner</th><td>{HOSTILE_ESCAPED}, since 2026-10-26 07:33:20 UTC</td>"
        )),
        "{theirs}"
    );
    assert!(
        theirs.contains(r#"<form method="post" action="/alerts/owner" class="inline ownership">"#)
            && theirs.contains(&format!(r#"<input type="hidden" name="alert" value="{id}">"#))
            && theirs.contains(&format!(
                r#"<input type="hidden" name="next" value="/alerts/{id}">"#
            ))
            && theirs.contains(r#"<button type="submit" name="owner" value="me""#)
            && theirs.contains(r#"<button type="submit" name="owner" value="assign">Assign</button>"#)
            && theirs.contains(&format!(
                r#"<option value="00000000-0000-0000-0000-000000000007">{HOSTILE_ESCAPED} (jane)</option>"#
            )),
        "{theirs}"
    );
    // their own alert has nothing to take, and can still be handed on
    let mine = alert_page(
        &tree,
        Some(OwnershipForms {
            mine: true,
            users: users(),
        }),
    );
    assert!(
        !mine.contains(r#"name="owner" value="me""#)
            && mine.contains(r#"name="owner" value="assign""#),
        "{mine}"
    );
    // a reader sees who owns it, and no form
    let read_only = alert_page(&tree, None);
    assert!(
        read_only.contains("<th>Owner</th><td>") && !read_only.contains("/alerts/owner"),
        "{read_only}"
    );
    tree.alert.summary.owner = None;
    tree.alert.summary.owned_at = None;
    assert!(alert_page(&tree, None).contains("<th>Owner</th><td>nobody</td>"));

    // what a bulk action left alone, in ace3's words, with the form that takes it
    let skipped = [
        SkippedAlert {
            alert: one,
            owner: UserId(uuid::Uuid::from_u128(7)),
            name: HOSTILE.to_owned(),
        },
        SkippedAlert {
            alert: two,
            owner: UserId(uuid::Uuid::from_u128(8)),
            name: "plain".to_owned(),
        },
    ];
    let left = LeftAlone::of(&skipped).expect("something was left alone");
    assert_eq!(
        left.summary,
        format!("left 2 alerts owned by other analysts alone ({HOSTILE} 1, plain 1)")
    );
    assert_eq!(
        left.take_owned,
        format!(
            "{one}:00000000-0000-0000-0000-000000000007,{two}:00000000-0000-0000-0000-000000000008"
        )
    );
    assert_eq!(LeftAlone::of(&[]), None);
    let layout = || Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/");
    let bulk = drawn_safely(&BulkPage {
        pin_days: None,
        evidence: None,
        layout: layout(),
        disposition: "FALSE_POSITIVE".to_owned(),
        comment: String::new(),
        done: vec![uuid::Uuid::from_u128(3)],
        failed: Vec::new(),
        left_alone: Some(left.clone()),
        next: "/?f=disposition:OPEN".to_owned(),
        save_to_event: false,
        tuning: None,
        tuning_fields: Vec::new(),
    });
    assert!(
        bulk.contains(&format!(
            "1 alert dispositioned; left 2 alerts owned by other analysts alone ({HOSTILE_ESCAPED} 1, plain 1)."
        )) && bulk.contains(&format!(
            r#"<li><a href="/alerts/{one}">{one}</a>: owned by {HOSTILE_ESCAPED}</li>"#
        )) && bulk.contains(r#"<form data-workspace-pending method="post" action="/alerts/disposition/review" class="take-owned">"#)
            && bulk.contains(&format!(
                r#"<input type="hidden" name="take_owned" value="{}">"#,
                left.take_owned
            ))
            && bulk.contains(r#"<input type="hidden" name="disposition" value="FALSE_POSITIVE">"#)
            && bulk.contains(&format!(r#"<input type="hidden" name="alert" value="{two}">"#)),
        "{bulk}"
    );
    // nothing left alone: no such form
    let plain = drawn_safely(&BulkPage {
        pin_days: None,
        evidence: None,
        layout: layout(),
        disposition: "FALSE_POSITIVE".to_owned(),
        comment: String::new(),
        done: vec![one],
        failed: Vec::new(),
        left_alone: None,
        next: "/".to_owned(),
        save_to_event: false,
        tuning: None,
        tuning_fields: Vec::new(),
    });
    assert!(
        plain.contains("1 alert dispositioned.") && !plain.contains("take_owned"),
        "{plain}"
    );
    let owned = drawn_safely(&OwnedPage {
        layout: layout(),
        heading: "Assign Ownership",
        message: format!("assigned 1 alerts to {HOSTILE}; {}", left.summary),
        applied: vec![uuid::Uuid::from_u128(3)],
        left_alone: left.clone(),
        owner: "assign",
        assignee: "00000000-0000-0000-0000-000000000009".to_owned(),
        next: "/".to_owned(),
    });
    assert!(
        owned.contains("<h1>Assign Ownership</h1>")
            && owned.contains(&format!("<p>assigned 1 alerts to {HOSTILE_ESCAPED}; left 2 alerts"))
            && owned.contains(r#"<form data-workspace-pending method="post" action="/alerts/owner" class="take-owned">"#)
            && owned.contains(r#"<input type="hidden" name="owner" value="assign">"#)
            && owned.contains(
                r#"<input type="hidden" name="assignee" value="00000000-0000-0000-0000-000000000009">"#
            )
            && owned.contains(&format!(
                r#"<input type="hidden" name="take_owned" value="{}">"#,
                left.take_owned
            )),
        "{owned}"
    );
}

/// Ownership through the server (PLAN.md 7.17): ace3's Take Ownership and Assign Ownership of the ticked
/// alerts and of one from its page, with what another analyst owns left alone until it's confirmed; a
/// bulk disposition doing the same (ace3's `test_set_disposition_leaves_alert_owned_by_another_alone`
/// and `test_set_disposition_takes_confirmed_alert`, and `test_bulk_set_disposition_respects_ownership`,
/// whose event page posts to the same route here); the Owner column, filter and order; and the tip.
#[tokio::test]
async fn ownership_is_taken_and_assigned_through_the_server() {
    let stack = stack().await;
    let db = stack.test_db.db();
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let jane = user(&stack, "jane").await;
    grant_alert_read(&stack, &jane).await;
    grant_to(&stack, &jane, "alert", "write").await;
    let id_of = |actor: &Actor| match actor {
        Actor::User { id, .. } => id.0,
        _ => panic!("a user"),
    };
    let (alice_id, jane_id) = (id_of(&alice), id_of(&jane));
    sqlx::query("UPDATE service.users SET display_name = $2 WHERE id = $1")
        .bind(jane_id)
        .bind(HOSTILE)
        .execute(db.pool())
        .await
        .expect("names her");
    let session = session_of(&stack, "alice").await;
    let mut alerts = Vec::new();
    for (title, at) in [
        ("one", "2026-01-01T10:00:00Z"),
        ("two", "2026-01-02T10:00:00Z"),
        ("three", "2026-01-03T10:00:00Z"),
        ("four", "2026-01-04T10:00:00Z"),
        ("five", "2026-01-05T10:00:00Z"),
    ] {
        alerts.push(list_alert(&stack, title, at, None).await);
    }
    let (one, two, three, four, five) = (alerts[0], alerts[1], alerts[2], alerts[3], alerts[4]);
    let give = async |alert: uuid::Uuid, user: uuid::Uuid| {
        sqlx::query("UPDATE analysis.roots SET owner_id = $2, owned_at = now() WHERE id = $1")
            .bind(alert)
            .bind(user)
            .execute(db.pool())
            .await
            .expect("sets the owner");
    };
    let owner_of = async |alert: uuid::Uuid| -> Option<uuid::Uuid> {
        sqlx::query_scalar("SELECT owner_id FROM analysis.roots WHERE id = $1")
            .bind(alert)
            .fetch_one(db.pool())
            .await
            .expect("reads")
    };
    let disposition_of = async |alert: uuid::Uuid| -> Option<String> {
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(alert)
            .fetch_one(db.pool())
            .await
            .expect("reads")
    };
    give(two, jane_id).await;
    give(three, jane_id).await;
    let post = |path: &'static str, form: Vec<(&'static str, String)>| {
        let request = stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(&session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };
    let take = |ids: &[uuid::Uuid], take_owned: Option<String>| {
        let mut form = vec![("owner", "me".to_owned()), ("next", "/?size=10".to_owned())];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form.extend(take_owned.map(|pairs| ("take_owned", pairs)));
        form
    };
    let escaped = HOSTILE_ESCAPED;

    // signed out, a post goes to the login; a reader's is refused, and the reader's pages have no forms
    let signed_out = stack
        .post(
            "/alerts/owner",
            &[("owner", "me"), ("alert", &one.to_string())],
        )
        .send()
        .await
        .expect("answered");
    assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);
    assert!(location(&signed_out).starts_with("/login"));
    let audit = stack.audit_count().await;
    let refused = post("/alerts/owner", take(&[one], None)).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(owner_of(one).await, None);
    assert_eq!(stack.audit_count().await, audit);
    let (status, list) = get("/".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list.contains("/alerts/owner"), "{list}");
    // the Owner column, where ace3 has it, with the owner's name as text
    assert!(
        list.contains(
            r#"<th data-col-id="owner"><a href="/?sort=owner&#38;dir=asc">Owner</a></th>"#
        ),
        "{list}"
    );
    assert_eq!(list.matches(&format!("{escaped}</a></td>")).count(), 2);
    let (_, page) = get(format!("/alerts/{two}")).await;
    assert!(
        page.contains(&format!("<th>Owner</th><td>{escaped}, since "))
            && !page.contains("/alerts/owner"),
        "{page}"
    );

    // alert:write: the forms
    grant_to(&stack, &alice, "alert", "write").await;
    let (_, list) = get("/".to_owned()).await;
    assert!(
        list.contains(r#"formaction="/alerts/owner" name="owner" value="me""#)
            && list.contains(&format!(
                r#"<option value="{jane_id}">{escaped} (jane)</option>"#
            ))
            && list.contains(&format!(r#"<option value="{alice_id}">alice</option>"#)),
        "{list}"
    );
    assert!(inline_free(&list.replace(escaped, "")), "{list}");

    // take: jane's alert is left alone, in ace3's words, and the page has the form that takes it
    let audit = stack.audit_count().await;
    let taken = post("/alerts/owner", take(&[one, two], None)).await;
    assert_eq!(taken.status(), StatusCode::OK);
    let page = taken.text().await.expect("a page");
    assert!(
        page.contains("<h1>Take Ownership</h1>")
            && page.contains(&format!(
                "<p>took ownership of 1 alerts; left 1 alert owned by {escaped} alone.</p>"
            ))
            && page.contains(&format!(
                r#"<li><a href="/alerts/{two}">{two}</a>: owned by {escaped}</li>"#
            ))
            && page.contains(&format!(
                r#"<input type="hidden" name="take_owned" value="{two}:{jane_id}">"#
            ))
            && page.contains(r#"<a href="/?size=10">Back</a>"#),
        "{page}"
    );
    assert!(!page.contains("<script>alert") && inline_free(&page.replace(escaped, "")));
    assert_eq!(owner_of(one).await, Some(alice_id));
    assert_eq!(owner_of(two).await, Some(jane_id));
    assert_eq!(stack.audit_count().await, audit + 1, "the one that changed");
    assert_eq!(last_action(&stack).await, "change_alert_owner");

    // a confirmation that names someone who doesn't have it changes nothing
    let stale = post(
        "/alerts/owner",
        take(&[two], Some(format!("{two}:{alice_id}"))),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::OK);
    assert_eq!(owner_of(two).await, Some(jane_id));
    // confirmed: taken, and back where it came from
    let confirmed = post(
        "/alerts/owner",
        take(&[two], Some(format!("{two}:{jane_id}"))),
    )
    .await;
    assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&confirmed), "/?size=10");
    assert_eq!(owner_of(two).await, Some(alice_id));

    // assign to jane, and to nobody
    let assign = |ids: &[uuid::Uuid], assignee: String| {
        let mut form = vec![
            ("owner", "assign".to_owned()),
            ("assignee", assignee),
            ("disposition", "IGNORE".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form
    };
    let assigned = post("/alerts/owner", assign(&[four, one], jane_id.to_string())).await;
    assert_eq!(assigned.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&assigned), "/");
    assert_eq!(owner_of(four).await, Some(jane_id));
    assert_eq!(owner_of(one).await, Some(jane_id));
    assert_eq!(
        disposition_of(four).await,
        None,
        "the form's other fields do nothing"
    );
    let unassigned = post("/alerts/owner", assign(&[two], String::new())).await;
    assert_eq!(unassigned.status(), StatusCode::SEE_OTHER);
    assert_eq!(owner_of(two).await, None);
    // unassigning someone else's is left alone too
    let left = post("/alerts/owner", assign(&[four], String::new())).await;
    assert_eq!(left.status(), StatusCode::OK);
    let page = left.text().await.expect("a page");
    assert!(
        page.contains("<h1>Assign Ownership</h1>")
            && page.contains(&format!(
                "unassigned 0 alerts; left 1 alert owned by {escaped} alone"
            ))
            && page.contains(r#"<input type="hidden" name="owner" value="assign">"#)
            && page.contains(r#"<input type="hidden" name="assignee" value="">"#),
        "{page}"
    );
    assert_eq!(owner_of(four).await, Some(jane_id));

    // requests that aren't ones
    let audit = stack.audit_count().await;
    for bad in [
        vec![("owner", "them".to_owned()), ("alert", five.to_string())],
        vec![("alert", five.to_string())],
        vec![("owner", "me".to_owned())],
        vec![("owner", "me".to_owned()), ("alert", "x".to_owned())],
        assign(&[five], "x".to_owned()),
        // a user who isn't there
        assign(&[five], uuid::Uuid::new_v4().to_string()),
        std::iter::once(("owner", "me".to_owned()))
            .chain((0..=ace_gui::list::MAX_BULK).map(|_| ("alert", five.to_string())))
            .collect(),
    ] {
        let response = post("/alerts/owner", bad.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // another site's page can't take an alert with alice's cookie
    let cross = stack
        .http
        .post(format!("{}/alerts/owner", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("owner", "me"), ("alert", &five.to_string())])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    assert_eq!(owner_of(five).await, None);
    // and a GET is refused and changes nothing (ace3's `test_http_verbs.py`, whose `set_owner` once
    // wrote from a query string)
    let (status, _) = get(format!("/alerts/owner?owner=me&alert={five}")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(owner_of(five).await, None);
    assert_eq!(stack.audit_count().await, audit);

    // a bulk disposition leaves jane's alert alone and takes the one nobody owned
    let dispose = |ids: &[uuid::Uuid], take_owned: Option<String>| {
        let mut form = vec![
            ("disposition", "FALSE_POSITIVE".to_owned()),
            ("next", "/".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form.extend(take_owned.map(|pairs| ("take_owned", pairs)));
        form
    };
    let done = stack
        .confirm_disposition(&session, dispose(&[three, five], None))
        .await;
    assert_eq!(done.status(), StatusCode::OK);
    let page = done.text().await.expect("a page");
    assert!(
        page.contains(&format!(
            "<p>1 alert dispositioned; left 1 alert owned by {escaped} alone.</p>"
        )) && page.contains(&format!(
            r#"<input type="hidden" name="take_owned" value="{three}:{jane_id}">"#
        )) && page.contains(
            r#"<form data-workspace-pending method="post" action="/alerts/disposition/review" class="take-owned">"#
        ),
        "{page}"
    );
    assert!(inline_free(&page.replace(escaped, "")), "{page}");
    assert_eq!(disposition_of(three).await, None);
    assert_eq!(owner_of(three).await, Some(jane_id));
    assert_eq!(
        disposition_of(five).await.as_deref(),
        Some("FALSE_POSITIVE")
    );
    assert_eq!(
        owner_of(five).await,
        Some(alice_id),
        "a disposition takes it"
    );
    // the take_owned field is the analyst agreeing to take the alert from its owner
    let done = stack
        .confirm_disposition(
            &session,
            dispose(&[three], Some(format!("{three}:{jane_id}"))),
        )
        .await;
    assert_eq!(done.status(), StatusCode::OK);
    let page = done.text().await.expect("a page");
    assert!(
        page.contains("<p>1 alert dispositioned.</p>") && !page.contains("take_owned"),
        "{page}"
    );
    assert_eq!(
        disposition_of(three).await.as_deref(),
        Some("FALSE_POSITIVE")
    );
    assert_eq!(owner_of(three).await, Some(alice_id));

    // the list by owner: $USER is alice, and the order is by what each owner is called
    let ids = |list: &[uuid::Uuid]| list.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    let (status, mine) = get("/?f=owner:$USER".to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(row_ids(&mine), ids(&[five, three]));
    let (_, nobodys) = get("/?f=owner:None".to_owned()).await;
    assert_eq!(row_ids(&nobodys), ids(&[two]));
    let (_, hers) = get("/?f=owner:jane".to_owned()).await;
    assert_eq!(row_ids(&hers), ids(&[four, one]));
    // nobody's first, then jane's by her display name, which starts with a quote, then alice's
    let (status, sorted) = get("/?sort=owner&dir=asc".to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{sorted}");
    let by_id = |mut pair: [uuid::Uuid; 2]| {
        pair.sort();
        pair
    };
    let (janes, alices) = (by_id([one, four]), by_id([three, five]));
    assert_eq!(
        row_ids(&sorted),
        ids(&[two, janes[0], janes[1], alices[0], alices[1]])
    );
    assert!(sorted.contains("Owner↑"), "{sorted}");
    // paged one at a time, the cursor carries the owner's name, hostile text and all
    let mut seen = Vec::new();
    let mut path = "/?sort=owner&dir=asc&size=1".to_owned();
    loop {
        let (status, page) = get(path.clone()).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        seen.extend(row_ids(&page));
        let Some(next) = page
            .split(r#"rel="next""#)
            .next()
            .and_then(|before| before.rsplit("href=\"").next())
            .filter(|_| page.contains(r#"rel="next""#))
        else {
            break;
        };
        path = next
            .split('"')
            .next()
            .expect("a link")
            .replace("&#38;", "&");
        assert!(seen.len() <= 5, "paging ends");
    }
    assert_eq!(seen, ids(&[two, janes[0], janes[1], alices[0], alices[1]]));
    // Reset is ace3's default: open alerts that are nobody's or the viewer's, in the viewer's queue
    assert!(
        sorted.contains(r#"<a href="/?f=disposition%3AOPEN&#38;f=owner%3ANone%2C%2524USER&#38;f=queue%3A%2524USER_QUEUE&#38;sort=owner&#38;dir=asc">Reset</a>"#),
        "{sorted}"
    );
    let reset_link = "/?f=disposition%3AOPEN&f=owner%3ANone%2C%2524USER&f=queue%3A%2524USER_QUEUE";
    let (status, reset) = get(reset_link.to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{reset}");
    assert_eq!(row_ids(&reset), ids(&[two]));
    // its queue half: an open alert nobody owns in another queue isn't in it, and when the viewer works
    // that queue the same link shows it and not the one left behind
    let elsewhere = list_alert(
        &stack,
        "six, in another queue",
        "2026-01-06T10:00:00Z",
        None,
    )
    .await;
    sqlx::query("UPDATE analysis.roots SET queue = 'intel' WHERE id = $1")
        .bind(elsewhere)
        .execute(db.pool())
        .await
        .expect("sets its queue");
    let (_, reset) = get(reset_link.to_owned()).await;
    assert_eq!(
        row_ids(&reset),
        ids(&[two]),
        "another queue's alert is left out"
    );
    let (_, without_queue) =
        get("/?f=disposition%3AOPEN&f=owner%3ANone%2C%2524USER".to_owned()).await;
    assert_eq!(row_ids(&without_queue), ids(&[elsewhere, two]));
    sqlx::query("UPDATE service.users SET queue = 'intel' WHERE id = $1")
        .bind(alice_id)
        .execute(db.pool())
        .await
        .expect("alice works intel");
    let (_, reset) = get(reset_link.to_owned()).await;
    assert_eq!(row_ids(&reset), ids(&[elsewhere]), "the viewer's queue now");
    sqlx::query("UPDATE service.users SET queue = 'default' WHERE id = $1")
        .bind(alice_id)
        .execute(db.pool())
        .await
        .expect("alice works default again");

    // the alert's page: its owner, and the forms; taking from the page comes back to it
    let (_, page) = get(format!("/alerts/{four}")).await;
    assert!(
        page.contains(&format!("<th>Owner</th><td>{escaped}, since "))
            && page.contains(
                r#"<form method="post" action="/alerts/owner" class="inline ownership">"#
            )
            && page.contains(r#"<button type="submit" name="owner" value="me""#),
        "{page}"
    );
    let from_page = |take_owned: Option<String>| {
        let mut form = vec![
            ("owner", "me".to_owned()),
            ("alert", four.to_string()),
            ("next", format!("/alerts/{four}")),
        ];
        form.extend(take_owned.map(|pairs| ("take_owned", pairs)));
        post("/alerts/owner", form)
    };
    let asked = from_page(None).await;
    assert_eq!(asked.status(), StatusCode::OK);
    let asking = asked.text().await.expect("a page");
    assert!(
        asking.contains(&format!(
            "took ownership of 0 alerts; left 1 alert owned by {escaped} alone"
        )) && asking.contains(&format!(
            r#"<input type="hidden" name="next" value="/alerts/{four}">"#
        )),
        "{asking}"
    );
    let taken = from_page(Some(format!("{four}:{jane_id}"))).await;
    assert_eq!(taken.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&taken), format!("/alerts/{four}"));
    let (_, page) = get(format!("/alerts/{four}")).await;
    assert!(
        page.contains("<th>Owner</th><td>alice, since ")
            && !page.contains(r#"name="owner" value="me""#)
            && page.contains(r#"name="owner" value="assign""#),
        "{page}"
    );
    // a next that isn't this site's is the list
    let elsewhere = post(
        "/alerts/owner",
        vec![
            ("owner", "me".to_owned()),
            ("alert", four.to_string()),
            ("next", "//evil.example/".to_owned()),
        ],
    )
    .await;
    assert_eq!(location(&elsewhere), "/");

    // each change left its audit row, by alice
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM service.audit
         WHERE action = 'change_alert_owner' AND actor ->> 'name' = 'alice'",
    )
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(
        owners, 6,
        "one, two, four and one to jane, two to nobody, four back"
    );

    // the saved filters page's tip has its $USER half
    let (_, manage) = get("/filters/saved".to_owned()).await;
    assert!(
        manage.contains(
            "Tip: use <code>$USER_QUEUE</code> as a Queue value or <code>$USER</code> as an Owner value"
        ),
        "{manage}"
    );
}

/// Each screen ace3 seeds shows its quick filters, ace3's defaults the first time a person opens it (the
/// owner's decision of 2026-11-15), each a link to the screen with its filters, once: a deleted default
/// stays deleted, and a person's own pinned filter joins them, its name as text.
#[tokio::test]
async fn each_seeded_screen_shows_ace3_s_quick_filters_once() {
    let stack = stack().await;
    let db = stack.test_db.db();
    let alice = user(&stack, "alice").await;
    for (major, minor) in [
        ("svs", "run_read"),
        ("signature", "read"),
        ("remediation", "read"),
        ("file_collection", "read"),
    ] {
        grant_to(&stack, &alice, major, minor).await;
    }
    let session = session_of(&stack, "alice").await;
    let get = |path: &str, session: &str| {
        let request = stack.get(path).header("cookie", cookie(session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };
    let seeds = || {
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.saved_filter_seeds",
        )
    };
    let badge = |href: &str, title: &str, name: &str| {
        format!(r#"<a class="badge" href="{href}" title="{title}">{name}</a>"#)
    };
    let screens: [(&str, FilterScreen, Vec<String>); 8] = [
        (
            "/svs/runs",
            FilterScreen::SvsRuns,
            vec![
                badge(
                    "/svs/runs?f=needs_attention%3Atrue",
                    "Runs that ended and wait for review, failed, or changed since they were reviewed",
                    "Needs attention",
                ),
                badge(
                    "/svs/runs?f=state%3Astarted",
                    "Runs in flight: their observation window is open",
                    "Started",
                ),
            ],
        ),
        (
            "/svs/tests",
            FilterScreen::SvsTests,
            vec![badge(
                "/svs/tests?f=removed%3Afalse&#38;f=excluded%3Afalse",
                "Tests still in their repository and not excluded",
                "In the catalog",
            )],
        ),
        (
            "/svs/coverage",
            FilterScreen::SvsCoverage,
            vec![
                badge(
                    "/svs/coverage?f=platform%3Awindows%2Clinux%2Cmacos&#38;f=retired%3Afalse",
                    "Techniques on windows, linux and macos",
                    "Endpoint platforms",
                ),
                badge(
                    "/svs/coverage?f=platform%3Awindows%2Clinux%2Cmacos&#38;f=state%3Afailing%2Cstale%2Cuntested%2Cnone&#38;f=retired%3Afalse",
                    "Techniques on the endpoint platforms that are failing, stale, untested or not covered at all",
                    "Gaps and failures",
                ),
                badge(
                    "/svs/coverage?f=retired%3Afalse",
                    "Techniques on every platform",
                    "All",
                ),
            ],
        ),
        (
            "/svs/worklist",
            FilterScreen::SvsWorklist,
            vec![
                badge(
                    "/svs/worklist?f=status%3Aopen",
                    "Tags no test confirms that nobody has resolved",
                    "Needs decision",
                ),
                badge(
                    "/svs/worklist?f=status%3Aremove_pending",
                    "Tags resolved remove that the signature still has",
                    "Remove pending",
                ),
                badge(
                    "/svs/worklist?f=status%3Aundeclared",
                    "Techniques signatures are measured on that none of their tags names",
                    "Undeclared",
                ),
            ],
        ),
        (
            "/signatures/samples",
            FilterScreen::SvsSamples,
            vec![
                badge(
                    "/signatures/samples?f=label%3Aconflicted",
                    "Samples whose votes disagree; excluded from validation until relabeled",
                    "Conflicted",
                ),
                badge(
                    "/signatures/samples?f=missing_data%3Atrue",
                    "Samples with a capture that lacks its file or its match record",
                    "Missing data",
                ),
            ],
        ),
        (
            "/signatures/validations",
            FilterScreen::SvsValidations,
            vec![
                badge(
                    "/signatures/validations?f=has_regressions%3Atrue",
                    "Validations whose head no longer matches samples labeled TP",
                    "Has regressions",
                ),
                badge(
                    "/signatures/validations?f=state%3Afailed",
                    "Validations that could not run",
                    "Failed",
                ),
            ],
        ),
        (
            "/remediations",
            FilterScreen::Remediations,
            vec![
                badge(
                    "/remediations?f=status%3ANEW%2CIN_PROGRESS",
                    "Remediations queued or waiting to be tried again",
                    "Not completed",
                ),
                badge(
                    "/remediations?f=result%3AERROR%2CFAILED",
                    "Remediations whose latest attempt failed",
                    "Failed",
                ),
            ],
        ),
        (
            "/file-collections",
            FilterScreen::FileCollections,
            vec![
                badge(
                    "/file-collections?f=status%3ANEW%2CIN_PROGRESS",
                    "Requests queued or waiting to be tried again",
                    "Not completed",
                ),
                badge(
                    "/file-collections?f=result%3AERROR%2CFAILED",
                    "Requests whose latest attempt failed",
                    "Failed",
                ),
            ],
        ),
    ];
    assert_eq!(seeds().await, 0);
    for (at, (path, _, badges)) in screens.iter().enumerate() {
        let (status, page) = get(path, &session).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        let line = page
            .split(r#"<p class="quick-filters">"#)
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .unwrap_or_else(|| panic!("{path} has no quick filters: {page}"));
        assert_eq!(
            line.trim(),
            format!(
                r#"<span class="label">Quick filters</span> {}"#,
                badges.join(" ")
            ),
            "{path}"
        );
        assert_eq!(
            seeds().await,
            i64::try_from(at).expect("small") + 1,
            "{path}"
        );
        assert!(inline_free(&page), "{path}");
        // each link opens the screen: the screen's own list takes its filters
        for badge in badges {
            let href = badge
                .split("href=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("a link")
                .replace("&#38;", "&");
            let (status, opened) = get(&href, &session).await;
            assert_eq!(status, StatusCode::OK, "{href}: {opened}");
        }
    }
    // once: drawing each again seeds nothing more and shows the same
    let audit = stack.audit_count().await;
    for (path, _, badges) in &screens {
        let (_, page) = get(path, &session).await;
        assert!(page.contains(&badges[0]), "{path}");
    }
    assert_eq!(seeds().await, 8);
    assert_eq!(
        stack.audit_count().await,
        audit,
        "a page drawn again writes nothing"
    );

    // a deleted default stays deleted, and the person's own pinned filter is there, as text
    let runs = stack
        .service
        .saved_filters(&alice, FilterScreen::SvsRuns)
        .await
        .expect("lists");
    stack
        .service
        .delete_saved_filter(&alice, runs[0].id)
        .await
        .expect("deletes");
    stack
        .service
        .create_saved_filter(
            &alice,
            FilterScreen::SvsRuns,
            &NewSavedFilter {
                name: HOSTILE.to_owned(),
                description: Some(HOSTILE.to_owned()),
                filters: vec![FilterEntry::text("Launcher", false, &[HOSTILE])],
                quick_filter: true,
                quick_filter_indicator: false,
            },
        )
        .await
        .expect("saves");
    let (_, page) = get("/svs/runs", &session).await;
    let line = page
        .split(r#"<p class="quick-filters">"#)
        .nth(1)
        .and_then(|rest| rest.split("</p>").next())
        .expect("quick filters");
    assert!(
        !line.contains(">Needs attention</a>")
            && line.contains(">Started</a>")
            && line.contains(&format!(
                r#"title="{HOSTILE_ESCAPED}">{HOSTILE_ESCAPED}</a>"#
            )),
        "{line}"
    );
    assert!(
        !page.contains("<script>alert") && inline_free(&page.replace(HOSTILE_ESCAPED, "")),
        "{page}"
    );

    // someone who can't open a screen is refused it and given nothing
    user(&stack, "bob").await;
    let bobs = session_of(&stack, "bob").await;
    for (path, _, _) in &screens {
        let (status, _) = get(path, &bobs).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(seeds().await, 8, "alice's eight");
    let _ = db;
}

/// The saved filters pages of a screen that isn't the alert list (the owner's decision of 2026-11-15),
/// called directly: the manage page with the screen's name, its rows opening the screen with their
/// filters, and no alert list's tip; the form a screen's page saves its filter with; and the rename
/// form without the alert list's count. Every name, description and filter value is text.
#[test]
fn another_screen_s_saved_filter_views_draw_as_text() {
    use ace_gui::saved_filters::{
        QuickBar, QuickLink, SaveForm, manage_url_of, manage_view_of, screen_place,
    };

    let mut pinned = fixture_filter(1, HOSTILE, Some(HOSTILE), Some(0));
    pinned.screen = FilterScreen::SvsRuns;
    pinned.quick_filter_indicator = false;
    pinned.filters = vec![FilterEntry::text("Launcher", false, &[HOSTILE])];
    let mut loose = fixture_filter(2, "Started", None, None);
    loose.screen = FilterScreen::SvsRuns;
    loose.filters = vec![FilterEntry::text("State", false, &["started"])];
    let back = "/svs/runs?f=state%3Astarted";
    let view = manage_view_of(FilterScreen::SvsRuns, &[pinned, loose], back);
    assert_eq!(
        view.here,
        "/filters/saved?screen=svs_runs&next=%2Fsvs%2Fruns%3Ff%3Dstate%253Astarted"
    );
    assert_eq!(view.here, manage_url_of(FilterScreen::SvsRuns, back));
    assert_eq!(
        manage_url_of(FilterScreen::SvsRuns, "/svs/runs"),
        "/filters/saved?screen=svs_runs",
        "the screen's own page is where it goes back to anyway"
    );
    assert_eq!(
        (view.screen_label, view.alerts, view.back.as_str()),
        ("SVS Runs", false, back)
    );
    assert_eq!(view.rows[1].href, "/svs/runs?f=state%3Astarted");
    assert_eq!(
        view.rows[1].rename,
        format!(
            "/filters/saved/{}?next=%2Fsvs%2Fruns%3Ff%3Dstate%253Astarted",
            uuid::Uuid::from_u128(2)
        )
    );
    // the hostile launcher is one value of the link, and nothing of the page
    let decoded = ace_service::filters::decode(
        FilterScreen::SvsRuns,
        &serde_urlencoded::from_str::<Vec<(String, String)>>(
            view.rows[0]
                .href
                .strip_prefix("/svs/runs?")
                .expect("the screen's path"),
        )
        .expect("a query")
        .into_iter()
        .map(|(_, f)| f)
        .collect::<Vec<_>>(),
        true,
    )
    .expect("the screen's filters")
    .0;
    assert_eq!(decoded, [FilterEntry::text("Launcher", false, &[HOSTILE])]);
    let page = ManagePage {
        layout: Layout::signed_out("n"),
        view,
    }
    .render()
    .expect("renders");
    assert!(
        page.contains(r#"<a href="/svs/runs?f=state%3Astarted">Back to SVS Runs</a>"#)
            && page.contains(
                "Pinned filters appear as quick filters above the filter form of SVS Runs, in the \
                 order shown here."
            )
            && !page.contains("USER_QUEUE")
            && !page.contains("with its count"),
        "{page}"
    );
    assert_eq!(page.matches(HOSTILE_ESCAPED).count(), 2, "{page}");
    assert!(
        !page.contains("<script>alert") && inline_free(&page.replace(HOSTILE_ESCAPED, "")),
        "{page}"
    );
    let empty = ManagePage {
        layout: Layout::signed_out("n"),
        view: manage_view_of(FilterScreen::SvsWorklist, &[], "/svs/worklist"),
    }
    .render()
    .expect("renders");
    assert!(
        empty.contains(
            "You have no saved filters on the SVS Worklist yet. Set a filter there, then save it \
             under Saved filters."
        ) && empty.contains(r#"<a href="/svs/worklist">Back to the SVS Worklist</a>"#),
        "{empty}"
    );

    // every screen with these pages, and the two without
    let with: Vec<&str> = FilterScreen::ALL
        .iter()
        .filter_map(|screen| screen_place(*screen).map(|(path, _)| path))
        .collect();
    assert_eq!(
        with,
        [
            "/",
            "/remediations",
            "/file-collections",
            "/signatures/samples",
            "/signatures/validations",
            "/svs/tests",
            "/svs/runs",
            "/svs/coverage",
            "/svs/worklist",
            "/signatures/tuning"
        ]
    );
    assert!(screen_place(FilterScreen::DetectionPoints).is_none());
    assert!(screen_place(FilterScreen::SvsCoverageHistory).is_none());

    // the form on a screen's page, in the runs page
    let f = ace_service::filters::encode(
        FilterScreen::SvsRuns,
        &[FilterEntry::text("Launcher", false, &[HOSTILE])],
    )
    .expect("encodes");
    let save = SaveForm::new(FilterScreen::SvsRuns, "/svs/runs", &f);
    assert_eq!(save.screen, "svs_runs");
    assert!(save.next.starts_with("/svs/runs?f=launcher%3A"), "{save:?}");
    assert!(
        save.manage
            .starts_with("/filters/saved?screen=svs_runs&next=%2Fsvs%2Fruns%3Ff%3Dlauncher"),
        "{save:?}"
    );
    assert_eq!(
        SaveForm::new(FilterScreen::SvsRuns, "/svs/runs", &[]).manage,
        "/filters/saved?screen=svs_runs"
    );
    let runs = RunsPage {
        layout: Layout::signed_out("n"),
        quick: QuickBar {
            links: vec![QuickLink {
                label: HOSTILE.to_owned(),
                description: HOSTILE.to_owned(),
                href: "/svs/runs?f=state%3Astarted".to_owned(),
            }],
            save: Some(save),
        },
        view: runs_view(
            Tabs {
                open: "runs",
                admin: false,
            },
            &RunQuery::default(),
            &f,
            0,
            &SuppressionShare {
                missing: 0,
                possibly_suppressed: 0,
                reviewed_runs: 0,
                first_reviewed_at: None,
                trigger_reached: false,
            },
            &[],
            None,
            None,
            false,
            None,
        ),
    }
    .render()
    .expect("renders");
    assert!(
        runs.contains(r#"<summary>Saved filters</summary>"#)
            && runs.contains(r#"<form method="post" action="/filters/saved" class="save-filter">"#)
            && runs.contains(r#"<input type="hidden" name="screen" value="svs_runs">"#)
            && runs.contains(r#"<button type="submit">Save this filter</button>"#)
            && runs.contains(">Manage…</a>"),
        "{runs}"
    );
    // the filter's value is in the form's f and next and the manage link, each time escaped
    assert!(
        runs.contains(&format!(
            r#"title="{HOSTILE_ESCAPED}">{HOSTILE_ESCAPED}</a>"#
        )) && !runs.contains("<script>alert")
            && !runs.contains("<img"),
        "{runs}"
    );
    assert!(
        !runs.contains(r#"name="indicator""#),
        "only the alert list's count"
    );

    // the rename form of another screen's filter has no count
    let edit = EditPage {
        layout: Layout::signed_out("n"),
        id: uuid::Uuid::from_u128(2),
        draft: FilterDraft {
            name: HOSTILE.to_owned(),
            description: HOSTILE.to_owned(),
            indicator: false,
        },
        quick: false,
        next: "/svs/runs".to_owned(),
        manage: "/filters/saved?screen=svs_runs".to_owned(),
        problem: None,
        max_name: 255,
        max_description: 1024,
        alerts: false,
    }
    .render()
    .expect("renders");
    assert!(
        !edit.contains(r#"name="indicator""#)
            && edit.contains("Pin it on Saved filters to show it above its screen's filters.")
            && edit
                .contains(r#"<a href="/filters/saved?screen=svs_runs">Back to Saved filters</a>"#),
        "{edit}"
    );
    assert_eq!(edit.matches(HOSTILE_ESCAPED).count(), 2, "{edit}");
    assert!(inline_free(&edit.replace(HOSTILE_ESCAPED, "")), "{edit}");
}

/// Saved filters of the eight other screens, through the server: each screen's page has the form that
/// saves its filter and the link to its manage page; a filter is saved, pinned, moved, renamed and
/// deleted with the alert list's forms, each under its own screen's permission and with the alert
/// list's audit rows; another person's filter is no filter; a screen's name that isn't one is 404; and
/// a filter's name is text wherever it's drawn.
#[tokio::test]
async fn the_other_screens_manage_their_saved_filters() {
    let stack = stack().await;
    let db = stack.test_db.db();
    // alice opens every screen but the alert list; bob only the alert list; carol nothing
    let alice = user(&stack, "alice").await;
    for (major, minor) in [
        ("svs", "run_read"),
        ("signature", "read"),
        ("remediation", "read"),
        ("file_collection", "read"),
    ] {
        grant_to(&stack, &alice, major, minor).await;
    }
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    user(&stack, "carol").await;
    let session = session_of(&stack, "alice").await;
    let bobs = session_of(&stack, "bob").await;
    let carols = session_of(&stack, "carol").await;
    let get = |path: String, session: &str| {
        let request = stack.get(&path).header("cookie", cookie(session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };
    let post = |path: String, form: Vec<(&'static str, String)>, session: &str| {
        let request = stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };
    let saved = |actor: &Actor, screen: FilterScreen| {
        let (service, actor) = (stack.service.clone(), actor.clone());
        async move { service.saved_filters(&actor, screen).await.expect("lists") }
    };
    let audits_of = |action: &'static str| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM service.audit WHERE action = $1 AND actor ->> 'name' = 'alice'",
        )
        .bind(action)
        .fetch_one(db.pool())
        .await
        .expect("counts")
    };

    // each screen: its page has the form and the link, and a save through it lands on that screen
    let screens: [(&str, FilterScreen, &str, &str); 8] = [
        (
            "/svs/runs",
            FilterScreen::SvsRuns,
            "state:started",
            "SVS Runs",
        ),
        (
            "/svs/tests",
            FilterScreen::SvsTests,
            "removed:false",
            "SVS Tests",
        ),
        (
            "/svs/coverage",
            FilterScreen::SvsCoverage,
            "retired:false",
            "SVS Coverage",
        ),
        (
            "/svs/worklist",
            FilterScreen::SvsWorklist,
            "status:open",
            "the SVS Worklist",
        ),
        (
            "/signatures/samples",
            FilterScreen::SvsSamples,
            "label:conflicted",
            "Samples",
        ),
        (
            "/signatures/validations",
            FilterScreen::SvsValidations,
            "state:failed",
            "Validations",
        ),
        (
            "/remediations",
            FilterScreen::Remediations,
            "status:NEW,IN_PROGRESS",
            "Remediations",
        ),
        (
            "/file-collections",
            FilterScreen::FileCollections,
            "result:ERROR,FAILED",
            "File Collections",
        ),
    ];
    for (path, screen, f, label) in screens {
        let name = screen.name();
        let query = serde_urlencoded::to_string([("f", f)]).expect("encodes");
        let here = format!("{path}?{query}");
        let (status, page) = get(here.clone(), &session).await;
        assert_eq!(status, StatusCode::OK, "{here}: {page}");
        let manage = format!(
            "/filters/saved?{}",
            serde_urlencoded::to_string([("screen", name), ("next", here.as_str())])
                .expect("encodes")
        );
        for part in [
            r#"<form method="post" action="/filters/saved" class="save-filter">"#.to_owned(),
            format!(r#"<input type="hidden" name="screen" value="{name}">"#),
            format!(
                r#"<input type="hidden" name="next" value="{}">"#,
                here.replace('&', "&#38;")
            ),
            format!(r#"<input type="hidden" name="f" value="{f}">"#),
            format!(r#"<a href="{}">Manage…</a>"#, manage.replace('&', "&#38;")),
        ] {
            assert!(page.contains(&part), "{path} lacks {part}: {page}");
        }
        assert!(inline_free(&page), "{path}");
        let before = saved(&alice, screen).await.len();
        let created = audits_of("create_saved_filter").await;
        let made = post(
            "/filters/saved".to_owned(),
            vec![
                ("screen", name.to_owned()),
                ("next", here.clone()),
                ("f", f.to_owned()),
                ("name", HOSTILE.to_owned()),
                ("description", HOSTILE.to_owned()),
                ("quick", "on".to_owned()),
                // only the alert list's quick filters count
                ("indicator", "on".to_owned()),
            ],
            &session,
        )
        .await;
        assert_eq!(made.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(location(&made), here, "{path}");
        assert_eq!(
            audits_of("create_saved_filter").await,
            created + 1,
            "{path}"
        );
        let now = saved(&alice, screen).await;
        assert_eq!(now.len(), before + 1, "{path}");
        let mine = now
            .iter()
            .find(|filter| filter.name == HOSTILE)
            .unwrap_or_else(|| panic!("{path}: {now:?}"));
        assert_eq!(mine.screen, screen);
        assert!(mine.quick_filter_order.is_some() && !mine.quick_filter_indicator);
        assert_eq!(
            ace_service::filters::encode(screen, &mine.filters).expect("encodes"),
            [f.to_owned()],
            "{path}"
        );
        // it's a quick filter on the screen's page, its name as text, and a row of the manage page
        let (_, page) = get(path.to_owned(), &session).await;
        assert!(
            page.contains(&format!(
                r#"title="{HOSTILE_ESCAPED}">{HOSTILE_ESCAPED}</a>"#
            )) && !page.contains("<script>alert")
                && inline_free(&page.replace(HOSTILE_ESCAPED, "")),
            "{path}: {page}"
        );
        let (status, managed) = get(manage.clone(), &session).await;
        assert_eq!(status, StatusCode::OK, "{manage}: {managed}");
        assert!(
            managed.contains(&format!(
                r#"<a href="{}">Back to {label}</a>"#,
                here.replace('&', "&#38;")
            )) && managed.contains(&format!(
                r#"<a href="{here}" title="Open the list with this filter; the link carries the filter, to copy and share">{HOSTILE_ESCAPED}</a>"#
            )) && managed.contains(&format!(r#"<td class="muted">{HOSTILE_ESCAPED}</td>"#))
                && managed.contains(&format!(
                    r#"<form method="post" action="/filters/saved/{}/delete" class="inline">"#,
                    mine.id
                )),
            "{manage}: {managed}"
        );
        assert!(
            !managed.contains("<script>alert")
                && inline_free(&managed.replace(HOSTILE_ESCAPED, "")),
            "{managed}"
        );
        // a second with the same name is refused, as the alert list's is
        let again = post(
            "/filters/saved".to_owned(),
            vec![
                ("screen", name.to_owned()),
                ("f", f.to_owned()),
                ("name", HOSTILE.to_owned()),
            ],
            &session,
        )
        .await;
        assert_eq!(again.status(), StatusCode::CONFLICT, "{path}");
        // the same name on another screen is another filter, so the next screen's save isn't refused

        // bob, who can't open the screen, is refused its manage page and a save on it; carol too
        for other in [&bobs, &carols] {
            let (status, refused) = get(manage.clone(), other).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{manage}");
            assert!(!refused.contains(HOSTILE_ESCAPED), "{refused}");
            let audit = stack.audit_count().await;
            let refused = post(
                "/filters/saved".to_owned(),
                vec![
                    ("screen", name.to_owned()),
                    ("f", f.to_owned()),
                    ("name", "Mine".to_owned()),
                ],
                other,
            )
            .await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
            assert_eq!(stack.audit_count().await, audit);
            // and each form on alice's filter finds no filter of theirs
            for (form, fields) in [
                ("", vec![("name", "Theirs".to_owned())]),
                ("/delete", vec![]),
                ("/quick", vec![("pin", "true".to_owned())]),
                ("/move", vec![("to", "up".to_owned())]),
            ] {
                let response =
                    post(format!("/filters/saved/{}{form}", mine.id), fields, other).await;
                assert!(
                    matches!(
                        response.status(),
                        StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST
                    ),
                    "{path}{form}: {}",
                    response.status()
                );
            }
            assert_eq!(
                stack.audit_count().await,
                audit,
                "{path}: nothing was written"
            );
        }
        assert_eq!(
            saved(&alice, screen).await,
            now,
            "{path}: hers are as they were"
        );
    }
    // alice can't open the alert list, so its saved filters aren't hers to manage, as before
    let (status, _) = get("/filters/saved".to_owned(), &session).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refused = post(
        "/filters/saved".to_owned(),
        vec![
            ("f", "disposition:OPEN".to_owned()),
            ("name", "Open".to_owned()),
        ],
        &session,
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    // a screen that isn't one, or has no page of quick filters
    for name in ["nope", "detection_points", "svs_coverage_history", ""] {
        let (status, page) = get(format!("/filters/saved?screen={name}"), &session).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {page}");
        let refused = post(
            "/filters/saved".to_owned(),
            vec![("screen", name.to_owned()), ("name", "x".to_owned())],
            &session,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{name}");
    }
    // a filter of another screen isn't this screen's: the runs screen has no `status`
    let wrong = post(
        "/filters/saved".to_owned(),
        vec![
            ("screen", "svs_runs".to_owned()),
            ("f", "status:open".to_owned()),
            ("name", "Wrong".to_owned()),
        ],
        &session,
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    // signed out
    let signed_out = stack
        .get("/filters/saved?screen=svs_runs")
        .send()
        .await
        .expect("answered");
    assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);
    assert!(location(&signed_out).starts_with("/login"));
    // from another site
    let audit = stack.audit_count().await;
    let cross = stack
        .http
        .post(format!("{}/filters/saved", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[
            ("screen", "svs_runs"),
            ("f", "state:started"),
            ("name", "Cross"),
        ])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit);

    // the runs screen: unpin, pin, move, rename and delete, each on its own screen with its audit row
    let runs = || saved(&alice, FilterScreen::SvsRuns);
    let order = || async {
        runs()
            .await
            .into_iter()
            .map(|filter| (filter.name, filter.quick_filter_order))
            .collect::<Vec<_>>()
    };
    // ace3's two defaults, then hers
    assert_eq!(
        order().await,
        [
            ("Needs attention".to_owned(), Some(0)),
            ("Started".to_owned(), Some(1)),
            (HOSTILE.to_owned(), Some(2))
        ]
    );
    let id_of = |name: &'static str| async move {
        runs()
            .await
            .into_iter()
            .find(|filter| filter.name == name)
            .expect("the filter")
            .id
    };
    let (attention, started, mine) = (
        id_of("Needs attention").await,
        id_of("Started").await,
        id_of(HOSTILE).await,
    );
    let manage = "/filters/saved?screen=svs_runs".to_owned();
    let quick = audits_of("set_quick_filters").await;
    let unpinned = post(
        format!("/filters/saved/{started}/quick"),
        vec![("pin", "false".to_owned()), ("next", manage.clone())],
        &session,
    )
    .await;
    assert_eq!(unpinned.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&unpinned), manage);
    assert_eq!(
        order().await,
        [
            ("Needs attention".to_owned(), Some(0)),
            (HOSTILE.to_owned(), Some(1)),
            ("Started".to_owned(), None)
        ]
    );
    let up = post(
        format!("/filters/saved/{mine}/move"),
        vec![("to", "up".to_owned())],
        &session,
    )
    .await;
    assert_eq!(up.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&up),
        "/svs/runs",
        "back to the filter's own screen"
    );
    let pinned = post(
        format!("/filters/saved/{started}/quick"),
        vec![("pin", "true".to_owned())],
        &session,
    )
    .await;
    assert_eq!(location(&pinned), "/svs/runs");
    assert_eq!(
        order().await,
        [
            (HOSTILE.to_owned(), Some(0)),
            ("Needs attention".to_owned(), Some(1)),
            ("Started".to_owned(), Some(2))
        ]
    );
    assert_eq!(audits_of("set_quick_filters").await, quick + 3);
    // a move that isn't one
    for (form, why) in [
        (
            vec![("to", "sideways".to_owned())],
            "a direction that isn't one",
        ),
        (vec![], "no direction"),
    ] {
        let refused = post(format!("/filters/saved/{mine}/move"), form, &session).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{why}");
    }
    // the other screens' quick filters are as they were: a pin sets only its own screen's
    assert_eq!(
        saved(&alice, FilterScreen::SvsTests)
            .await
            .iter()
            .map(|filter| filter.quick_filter_order)
            .collect::<Vec<_>>(),
        [Some(0), Some(1)]
    );
    // the manage page: her filter first, with its forms, and no alert list's tip
    let (_, managed) = get(manage.clone(), &session).await;
    assert!(
        managed.contains(r#"<a href="/svs/runs">Back to SVS Runs</a>"#)
            && managed.contains(&format!(r#"<a href="/filters/saved/{mine}">Rename</a>"#))
            && managed.contains(
                r#"<input type="hidden" name="next" value="/filters/saved?screen=svs_runs">"#
            )
            && !managed.contains("USER_QUEUE"),
        "{managed}"
    );
    // rename: the page, without the alert list's count, and the write
    let (status, edit) = get(format!("/filters/saved/{mine}"), &session).await;
    assert_eq!(status, StatusCode::OK, "{edit}");
    assert!(
        edit.contains(&format!(r#"name="name" value="{HOSTILE_ESCAPED}""#))
            && edit
                .contains(r#"<a href="/filters/saved?screen=svs_runs">Back to Saved filters</a>"#)
            && edit.contains(r#"<input type="hidden" name="next" value="/svs/runs">"#)
            && !edit.contains(r#"name="indicator""#),
        "{edit}"
    );
    assert!(inline_free(&edit.replace(HOSTILE_ESCAPED, "")), "{edit}");
    let updated = audits_of("update_saved_filter").await;
    let taken = post(
        format!("/filters/saved/{mine}"),
        vec![("name", "Started".to_owned())],
        &session,
    )
    .await;
    assert_eq!(taken.status(), StatusCode::CONFLICT);
    let renamed = post(
        format!("/filters/saved/{mine}"),
        vec![
            ("name", "In flight <b>".to_owned()),
            ("description", "Mine".to_owned()),
            ("indicator", "on".to_owned()),
            ("next", "/svs/runs".to_owned()),
        ],
        &session,
    )
    .await;
    assert_eq!(renamed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&renamed), manage);
    assert_eq!(audits_of("update_saved_filter").await, updated + 1);
    let now = stack
        .service
        .saved_filter(&alice, mine)
        .await
        .expect("reads");
    assert_eq!(
        (now.name.as_str(), now.description.as_deref(), now.screen),
        ("In flight <b>", Some("Mine"), FilterScreen::SvsRuns)
    );
    assert!(!now.quick_filter_indicator, "no count off the alert list");
    assert_eq!(now.quick_filter_order, Some(0), "its place is kept");
    let (_, page) = get("/svs/runs".to_owned(), &session).await;
    assert!(
        page.contains(r#"title="Mine">In flight &#60;b&#62;</a>"#)
            && !page.contains("In flight <b>"),
        "{page}"
    );
    // delete
    let deleted_before = audits_of("delete_saved_filter").await;
    let deleted = post(
        format!("/filters/saved/{attention}/delete"),
        vec![("next", manage.clone())],
        &session,
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&deleted), manage);
    assert_eq!(audits_of("delete_saved_filter").await, deleted_before + 1);
    assert_eq!(
        order().await,
        [
            ("In flight <b>".to_owned(), Some(0)),
            ("Started".to_owned(), Some(2))
        ]
    );
    let gone = post(
        format!("/filters/saved/{attention}/delete"),
        vec![],
        &session,
    )
    .await;
    assert!(
        matches!(gone.status(), StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
        "{}",
        gone.status()
    );
    // the audit row of a write names the filter and its screen, as the alert list's does
    let (target, screen_recorded): (String, Option<String>) = sqlx::query_as(
        "SELECT target_id, COALESCE(before ->> 'screen', after ->> 'screen') FROM service.audit
         WHERE action = 'delete_saved_filter' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(db.pool())
    .await
    .expect("the row");
    assert!(target.contains(&attention.to_string()), "{target}");
    assert_eq!(screen_recorded.as_deref(), Some("svs_runs"));

    // alice loses svs:run_read: the runs screen's filters are no longer hers to manage by id either
    let Actor::User { id: alice_id, .. } = &alice else {
        panic!("a user");
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*alice_id),
            &PermissionPattern::new("svs", "run_read").expect("a pattern"),
            Effect::Deny,
        )
        .await
        .expect("denies");
    let audit = stack.audit_count().await;
    let (status, _) = get(manage.clone(), &session).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(format!("/filters/saved/{mine}"), &session).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for (form, fields) in [
        ("", vec![("name", "Still mine".to_owned())]),
        ("/delete", vec![]),
        ("/quick", vec![("pin", "false".to_owned())]),
        ("/move", vec![("to", "down".to_owned())]),
    ] {
        let response = post(format!("/filters/saved/{mine}{form}"), fields, &session).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{form}");
    }
    assert_eq!(stack.audit_count().await, audit);
    // and a screen she still opens is still hers
    let (status, _) = get("/filters/saved?screen=svs_samples".to_owned(), &session).await;
    assert_eq!(status, StatusCode::OK);
}

/// A result's pivot links are drawn beside it, as ace3 draws an analysis's: each a link out, opened
/// apart, with the registered icon as an image of ACE's own and the label as its alternative text,
/// or the label alone when the binary has no icon of that name; a root's links are the summary's
/// External links. Every label is escaped.
#[test]
fn pivot_links_are_drawn_beside_their_result_and_in_the_summary() {
    let (mut tree, comments) = fixture_tree();
    tree.observables[2].results[0].pivot_links = vec![
        ace_results::PivotLink::new("https://portal.example.com/m/1?a=b&c=d", "Portal <b>")
            .with_icon("example_portal"),
        ace_results::PivotLink::new("https://portal.example.com/m/2", "No icon here")
            .with_icon("unregistered"),
    ];
    tree.alert.pivot_links = vec![ace_results::PivotLink::new(
        "https://hunt.example.com/search?q=1",
        "Hunt search",
    )];
    let icons = icons();
    let icon = icons.get("example_portal").expect("registered").url();
    let view = ace_gui::alert::tree_view_drawn(
        &tree,
        &comments,
        &ObservableActions::empty(),
        &icons,
        ace_gui::alert::TreeMode::Full,
    );
    let html = AlertTreeFragment { tree: view }.render().expect("renders");
    let compact: String = html.lines().map(str::trim).collect();
    let with_icon = format!(
        r#"<a class="pivot" href="https://portal.example.com/m/1?a=b&#38;c=d" rel="noreferrer noopener" target="_blank" title="Portal &#60;b&#62;"><img src="{icon}" alt="Portal &#60;b&#62;" width="12" height="12"></a>"#
    );
    assert!(compact.contains(&with_icon), "{compact}");
    assert!(
        compact.contains(r#"title="No icon here">No icon here</a>"#),
        "an icon the binary hasn't is the label: {compact}"
    );
    // without the binary's icons, the label alone
    let plain = AlertTreeFragment {
        tree: tree_view(&tree, &comments, &ObservableActions::empty()),
    }
    .render()
    .expect("renders");
    assert!(!plain.contains("<img"), "{plain}");
    let layout = || Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x");
    let page = AlertPage::with(
        layout(),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
        PageOptions {
            icons: Some(&icons),
            ..PageOptions::default()
        },
    )
    .expect("a page")
    .render()
    .expect("renders");
    let compact: String = page.lines().map(str::trim).collect();
    assert!(
        compact.contains(r#"<h2 id="external-links-title">External links</h2><ul class="plain"><li><a class="pivot" href="https://hunt.example.com/search?q=1" rel="noreferrer noopener" target="_blank">Hunt search</a></li></ul>"#),
        "{compact}"
    );
    // an alert without links draws no such section
    let (bare, comments) = fixture_tree();
    let page = AlertPage::new(
        layout(),
        &bare,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert!(!page.contains("External links"), "{page}");
}

/// The GUI serves each registered icon itself, under a hash of its bytes, as a PNG cached for a year,
/// and nothing else under `/icons/`; the pages' policy still loads images from this origin alone.
#[tokio::test]
async fn the_gui_serves_the_registered_icons_and_nothing_else() {
    let stack = stack_from(|service| Gui::new(service, Transport::Plain).with_icons(icons())).await;
    let url = icons().get("example_portal").expect("registered").url();
    let response = stack.get(&url).send().await.expect("answered");
    assert_eq!(response.status(), StatusCode::OK, "{url}");
    assert_eq!(response.headers()["content-type"], "image/png");
    assert_eq!(
        response.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("text")
        .to_owned();
    assert!(policy.contains("img-src 'self';"), "{policy}");
    assert_eq!(response.bytes().await.expect("bytes"), ICON_PNG);
    for missing in [
        "/icons/example_portal.png",
        "/icons/example_portal.0000000000000000.png",
        "/icons/unregistered.png",
    ] {
        let response = stack.get(missing).send().await.expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
}

/// An icon is a PNG of at most 64 KiB with an icon's name, served under a hash of its bytes; a link
/// shows its icon only when the binary has one by that name, and isn't drawn at all when the core
/// wouldn't have taken it. ace-rs registers none.
#[test]
fn an_icon_is_a_named_png_and_a_link_shows_it_only_when_registered() {
    use ace_gui::icons::{DrawnLink, MAX_ICON_BYTES};
    let icon = ace_gui::PivotIcon::new("example", ICON_PNG).expect("an icon");
    let hash = hex::encode(Sha256::digest(ICON_PNG));
    assert_eq!(icon.url(), format!("/icons/example.{}.png", &hash[..16]));
    assert!(ace_gui::PivotIcon::new("Example", ICON_PNG).is_err());
    assert!(ace_gui::PivotIcon::new("example", b"<svg/>").is_err());
    let big: &'static [u8] = Box::leak(
        [ICON_PNG, &vec![0u8; MAX_ICON_BYTES]]
            .concat()
            .into_boxed_slice(),
    );
    assert!(ace_gui::PivotIcon::new("big", big).is_err());
    let icons = ace_gui::PivotIcons::builtin().with(icon);
    let links = [
        ace_results::PivotLink::new("https://example.com/a", "A").with_icon("example"),
        ace_results::PivotLink::new("https://example.com/b", "B").with_icon("unknown"),
        ace_results::PivotLink::new("http://example.com/c", "C"),
    ];
    let drawn = DrawnLink::of(&links, &icons);
    assert_eq!(drawn.len(), 2, "a link the core wouldn't take isn't drawn");
    assert_eq!(
        drawn[0].icon,
        icons.get("example").map(ace_gui::PivotIcon::url)
    );
    assert_eq!(drawn[1].icon, None);
    assert!(
        ace_gui::PivotIcons::builtin().names().is_empty(),
        "ace-rs ships none"
    );
}

/// The alert list's Observable Pattern filter (PLAN.md decision 39) through the server: a share link and
/// the editor take one, a pattern no index serves is refused as the link is read and saving it writes
/// nothing, and one past its bounds lists nothing and says why, in the page, its refresh and a quick
/// filter's badge, every value escaped.
#[tokio::test]
async fn the_observable_pattern_filter_through_the_list() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let hit = list_alert(&stack, "hit", "2026-01-01T10:00:00Z", None).await;
    let miss = list_alert(&stack, "miss", "2026-01-02T10:00:00Z", None).await;
    let many = list_alert(&stack, "many", "2026-01-03T10:00:00Z", None).await;
    let db = stack.test_db.db();
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'mail.evil.com'), ($2, 'fqdn', 'evil.com.attacker.net')",
    )
    .bind(hit)
    .bind(miss)
    .execute(db.pool())
    .await
    .expect("adds them");
    // 501 observables whose values hold markup
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'h' || n || '.p<b>st.example' FROM generate_series(1, 501) n",
    )
    .bind(many)
    .execute(db.pool())
    .await
    .expect("adds them");
    let get = |path: &str| {
        let request = stack.get(path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            let status = response.status();
            (status, response.text().await.expect("a page"))
        }
    };

    // a share link's pattern, its chip naming it
    let (status, page) = get("/?f=observable_pattern:fqdn:%2A.evil.com").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(row_ids(&page), [hit.to_string()]);
    assert!(page.contains("Observable Pattern</a>:"), "{page}");
    assert!(
        page.contains(r#"title="Remove this value">fqdn:*.evil.com</a>"#),
        "{page}"
    );
    // the editor offers it, with its hint, and folds one in
    assert!(
        page.contains(r#"<option value="observable_pattern">Observable Pattern</option>"#),
        "{page}"
    );
    assert!(
        page.contains("<dt>Observable Pattern</dt><dd>a type, or Any, and a value with * at its start or end, such as *.evil.com</dd>"),
        "{page}"
    );
    let response = stack
        .get("/?add=observable_pattern&type=fqdn&value=evil.com%2A")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let to = location(&response).to_owned();
    assert_eq!(to, "/?f=observable_pattern%3Afqdn%3Aevil.com%252A");
    let (_, page) = get(&to).await;
    assert_eq!(row_ids(&page), [miss.to_string()]);

    // a pattern no index serves: the editor and a link say why, escaped, and list without it
    let (status, page) =
        get("/?add=observable_pattern&type=fqdn&value=%2A%3Ci%3Eevil%3C%2Fi%3E%2A").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains(
            "That filter couldn't be used: observable pattern &#34;*&#60;i&#62;evil&#60;/i&#62;*&#34; \
             has a wildcard at both ends"
        ),
        "{page}"
    );
    assert!(!page.contains("<i>evil"), "{page}");
    let (status, page) = get("/?f=observable_pattern:fqdn:%2Aevil%2A").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("has a wildcard at both ends"), "{page}");
    assert_eq!(
        row_ids(&page).len(),
        3,
        "the list without the link's filters"
    );

    // past its bound: nothing listed, and why, in the page and in its refresh
    let past = "f=observable_pattern:fqdn:%2A.p%3Cb%3Est.example";
    let why = "observable pattern fqdn:*.p&#60;b&#62;st.example matches more than 500 observables; make it \
               more specific";
    for path in [format!("/?{past}"), format!("/alerts/list?{past}")] {
        let (status, page) = get(&path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        assert!(row_ids(&page).is_empty(), "{path}");
        assert!(
            page.contains(&format!(
                r#"<p class="error filter-refused">These filters can't be run, so no alerts are listed: {why}</p>"#
            )),
            "{path}: {page}"
        );
        assert!(!page.contains("No alerts match"), "{path}");
        assert!(!page.contains("p<b>st"), "{path}: {page}");
    }

    // and in search, where a refused pattern is a term that can't be honored
    let (status, page) = get("/search?q=observable_pattern%3Afqdn%3A%2A.p%3Cb%3Est.example").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page.contains(why), "{page}");
    assert!(!page.contains("p<b>st"), "{page}");

    // a quick filter that can't be counted is marked with why, not drawn as one with no alerts
    let post = |form: Vec<(&str, &str)>| {
        let request = stack
            .post("/filters/saved", &form)
            .header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let saved = post(vec![
        ("name", "Past"),
        ("f", "observable_pattern:fqdn:*.p<b>st.example"),
        ("quick", "on"),
        ("indicator", "on"),
        ("next", "/"),
    ])
    .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let (_, page) = get("/").await;
    assert!(
        page.contains(&format!(
            r#"title="{why}">Past <span class="refused" aria-label="can't be counted">!</span></a>"#
        )),
        "{page}"
    );
    assert!(!page.contains(r#"Past <span class="count">"#), "{page}");

    // saving a link with a pattern no index serves writes nothing
    let audit = stack.audit_count().await;
    let refused = post(vec![
        ("name", "Both ends"),
        ("f", "observable_pattern:fqdn:*evil*"),
        ("next", "/"),
    ])
    .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let body = refused.text().await.expect("a page");
    assert!(body.contains("has a wildcard at both ends"), "{body}");
    assert_eq!(stack.audit_count().await, audit);
    assert_eq!(
        stack
            .service
            .saved_filters(&alice, FilterScreen::Alerts)
            .await
            .expect("lists")
            .iter()
            .filter(|filter| filter.name == "Both ends")
            .count(),
        0
    );
}

/// A summary that reads its emails' bodies (PLAN.md decision 55): each body part as text, with how much
/// more it has.
#[derive(Template)]
#[template(
    source = r#"<section class="type-summary bodies">{% for body in bodies %}<pre data-result="{{ body.result }}" data-html="{{ body.html }}" data-more="{{ body.more }}">{{ body.text }}</pre>{% endfor %}</section>"#,
    ext = "html"
)]
struct BodiesView {
    bodies: Vec<ace_gui::EmailBody>,
}

struct BodiesSummary;

impl ace_gui::AlertSummary for BodiesSummary {
    const ALERT_TYPE: &'static str = "bodies";
    const READS_EMAIL_BODIES: bool = true;
    type View<'a> = BodiesView;
    fn view<'a>(alert: &ace_gui::SummaryInput<'a>) -> Option<BodiesView> {
        Some(BodiesView {
            bodies: alert.bodies.to_vec(),
        })
    }
}

/// The same alert type's summary, which doesn't read bodies: it is given none.
#[derive(Template)]
#[template(
    source = r#"<section class="type-summary bodies">given {{ count }} bodies</section>"#,
    ext = "html"
)]
struct NoBodiesView {
    count: usize,
}

struct NoBodiesSummary;

impl ace_gui::AlertSummary for NoBodiesSummary {
    const ALERT_TYPE: &'static str = "bodies";
    type View<'a> = NoBodiesView;
    fn view<'a>(alert: &ace_gui::SummaryInput<'a>) -> Option<NoBodiesView> {
        Some(NoBodiesView {
            count: alert.bodies.len(),
        })
    }
}

/// An alert of type `bodies` with `emails` email results, each adding a plain text and an HTML body
/// part, and an attachment that is no body, stored in the bucket held by the root. The first email's
/// text is `first_text`; the rest are their number.
async fn bodies_alert(
    stack: &Stack,
    bucket: &ace_core::bucket::Bucket,
    emails: usize,
    first_text: &[u8],
) -> uuid::Uuid {
    use ace_core::tree;
    let db = stack.test_db.db();
    let root = tree::NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now(), origin = '{\"alert_type\": \"bodies\"}'
         WHERE id = $1",
    )
    .bind(root.id)
    .execute(tx.conn())
    .await
    .expect("an alert");
    let hold = ace_core::bucket::Hold::root(root.id);
    for n in 0..emails {
        let email = tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(
                ace_results::ObservableKind::File,
                hex::encode(Sha256::digest(format!("email {n}"))),
            ),
        )
        .await
        .expect("the email")
        .id;
        let paths = [
            format!("e{n}.unknown_text_plain_000.txt"),
            format!("e{n}.unknown_text_html_001.html"),
            format!("notes{n}.txt"),
        ];
        let result: ace_results::ResultEnvelope<serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "analysis_type": "email_analysis", "schema_version": 1,
                "details": {"parts": [
                    {"path": paths[0], "content_type": "text/plain", "role": "body"},
                    {"path": paths[1], "content_type": "text/html", "role": "body"},
                    {"path": paths[2], "content_type": "text/plain", "role": "attachment"},
                ]},
            }))
            .expect("a result");
        let result = tree::insert_result(&mut tx, root.id, email, "email_analysis", &result)
            .await
            .expect("stores");
        let bytes: [Vec<u8>; 3] = [
            if n == 0 {
                first_text.to_vec()
            } else {
                format!("plain {n}").into_bytes()
            },
            format!("<p onclick=x>html {n}</p><script>alert(1)</script>").into_bytes(),
            format!("attachment {n}").into_bytes(),
        ];
        for (path, bytes) in paths.iter().zip(bytes) {
            let spooled = bucket.store().spool_bytes(&bytes).await.expect("spools");
            bucket
                .put_in(
                    &mut tx,
                    ace_core::bucket::ALERT_FILES,
                    &spooled,
                    Some(&hold),
                )
                .await
                .expect("stores the bytes");
            let file = tree::upsert_observable(
                &mut tx,
                root.id,
                &ace_results::NewObservable::new(
                    ace_results::ObservableKind::File,
                    spooled.sha256.to_hex(),
                ),
            )
            .await
            .expect("the part")
            .id;
            tree::add_file(&mut tx, root.id, file, path, &[])
                .await
                .expect("the file");
            tree::add_result_addition(&mut tx, root.id, result, file, Some(path))
                .await
                .expect("the addition");
        }
    }
    tx.commit().await.expect("commits");
    root.id
}

/// PLAN.md decision 55, through the server. A summary that reads its emails' bodies is given each
/// email's first plain text and HTML body part, never an attachment, as text: escaped, invalid UTF-8
/// replaced, at most 64 KiB of each with the rest counted, of at most 8 emails, and reading them writes
/// no audit row. A summary that doesn't read them is given none. The site's alert actions are drawn
/// beside Graph and Similar alerts, each only for a viewer with its permission, in a new tab with no
/// opener or referrer, their text escaped, and a link that isn't one to draw for an alert is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alert_page_shows_a_summary_its_email_bodies_and_the_site_s_actions() {
    let cache = std::env::temp_dir().join(format!("ace-rs-gui-cache-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&cache).expect("a cache directory");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        ace_store::NodeCache::new(&cache, 1 << 30).expect("a cache"),
    )
    .await;
    let read = ace_service::PermissionName::new("alert", "read").expect("a name");
    let write = ace_service::PermissionName::new("alert", "write").expect("a name");
    let actions = ace_gui::AlertActions::empty()
        .with(
            ace_gui::AlertAction::new("triage_open", "Open <in> Triage tool", read.clone(), |t| {
                Some(format!("http://127.0.0.1:28563/#triage={}", t.alert))
            })
            .with_title("The UI \"must\" run on this machine"),
        )
        .with(ace_gui::AlertAction::new(
            "writers_only",
            "Writers",
            write,
            |_| Some("/writers".to_owned()),
        ))
        .with(ace_gui::AlertAction::new(
            "elsewhere",
            "Elsewhere",
            read,
            |_| Some("http://203.0.113.9/".to_owned()),
        ));
    let bucket_slot: Arc<Mutex<Option<ace_core::bucket::Bucket>>> = Arc::new(Mutex::new(None));
    let slot = bucket_slot.clone();
    let stack = stack_of_db(Catalog::new(vec![]), move |service, db| {
        let bucket = ace_core::bucket::Bucket::new(
            db.clone(),
            store,
            ace_core::bucket::BucketSettings::default(),
        );
        *slot.lock().expect("the slot") = Some(bucket.clone());
        Gui::new(service.with_bucket(bucket), Transport::Plain)
            .with_summaries(
                ace_gui::AlertSummaries::builtin()
                    .with(ace_gui::SummaryEntry::of::<BodiesSummary>()),
            )
            .with_alert_actions(actions)
    })
    .await;
    let bucket = bucket_slot
        .lock()
        .expect("the slot")
        .clone()
        .expect("a bucket");
    let alice = user(&stack, "alice").await;
    grant_to(&stack, &alice, "alert", "read").await;
    let session = session_of(&stack, "alice").await;
    let page = |id: uuid::Uuid| {
        let request = stack
            .get(&format!("/alerts/{id}"))
            .header("cookie", cookie(&session));
        async move {
            let page = request.send().await.expect("answered");
            assert_eq!(page.status(), StatusCode::OK);
            page.text().await.expect("text")
        }
    };

    // a body past the bound, cut inside a character, with a byte that isn't UTF-8
    let mut long = b"<b>bold</b> \xff ".to_vec();
    long.resize(ace_gui::MAX_BODY_BYTES - 1, b'a');
    long.extend_from_slice("é".as_bytes());
    long.extend_from_slice(&[b'z'; 99]);
    let id = bodies_alert(&stack, &bucket, 9, &long).await;
    let audit = stack.audit_count().await;
    let html = page(id).await;
    assert_eq!(
        stack.audit_count().await,
        audit,
        "showing a body is no audited read"
    );
    let bodies: Vec<&str> = html.split("<pre data-result=").skip(1).collect();
    assert_eq!(
        bodies.len(),
        2 * ace_gui::MAX_BODY_EMAILS,
        "eight emails, a plain and an HTML part each: {html}"
    );
    let shown = ace_gui::MAX_BODY_BYTES - 1 - b"<b>bold</b> \xff ".len();
    assert!(
        bodies[0].contains(&format!(
            r#"data-html="false" data-more="101">&#60;b&#62;bold&#60;/b&#62; {} {}</pre>"#,
            '\u{fffd}',
            "a".repeat(shown)
        )),
        "{}",
        &bodies[0][..200]
    );
    assert!(
        bodies[1].contains(
            r#"data-html="true" data-more="0">&#60;p onclick=x&#62;html 0&#60;/p&#62;&#60;script&#62;alert(1)&#60;/script&#62;</pre>"#
        ),
        "{}",
        bodies[1]
    );
    assert!(bodies[2].contains(">plain 1</pre>"), "{}", bodies[2]);
    assert!(!html.contains("attachment 1"), "an attachment is no body");
    assert!(
        !html.contains("plain 8"),
        "the ninth email is past the bound"
    );
    assert!(!html.contains("<script>alert(1)"), "{html}");

    // the actions: the reader's, not the writers', and not one that leads off this machine
    assert!(
        html.contains(&format!(
            r#"<a class="alert-action" href="http://127.0.0.1:28563/#triage={id}" target="_blank" rel="noopener noreferrer" title="The UI &#34;must&#34; run on this machine">Open &#60;in&#62; Triage tool</a></p>"#
        )),
        "{html}"
    );
    assert!(!html.contains(">Writers</a>"), "{html}");
    assert!(!html.contains("Elsewhere"), "{html}");
    grant_to(&stack, &alice, "alert", "write").await;
    let html = page(id).await;
    assert!(
        html.contains(r#"<a class="alert-action" href="/writers" target="_blank" rel="noopener noreferrer">Writers</a>"#),
        "{html}"
    );

    // a summary that doesn't read bodies is given none, and nothing is read
    let plain = stack_of_db(Catalog::new(vec![]), |service, _| {
        Gui::new(service, Transport::Plain).with_summaries(
            ace_gui::AlertSummaries::builtin().with(ace_gui::SummaryEntry::of::<NoBodiesSummary>()),
        )
    })
    .await;
    let id = bodies_alert(&plain, &bucket, 1, b"text").await;
    let bob = user(&plain, "bob").await;
    grant_to(&plain, &bob, "alert", "read").await;
    let session = session_of(&plain, "bob").await;
    let html = plain
        .get(&format!("/alerts/{id}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("text");
    assert!(html.contains("given 0 bodies"), "{html}");
    assert!(!html.contains("class=\"alert-action\""), "{html}");
}

#[test]
fn alert_action_a_link_is_a_site_path_https_or_http_to_this_machine() {
    for good in [
        "/alerts/x",
        "https://example.com/a?b=c#d",
        "https://example.com:8443/",
        "http://127.0.0.1:28563/#triage=3f2c91ab",
        "http://127.9.9.9/",
        "http://localhost:9999/",
        "http://LOCALHOST/",
        "http://[::1]:28563/",
        "http://[::1]/",
    ] {
        assert!(ace_gui::alert_actions::drawable(good), "{good}");
    }
    for bad in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://203.0.113.9:28563/",
        "http://triage.example.com/",
        "http://127.0.0.1.example.com/",
        "http://localhost.example.com/",
        "http://user:pass@127.0.0.1/",
        "http://ace.example.com@127.0.0.1/",
        "https://ace.example.com@203.0.113.9/",
        "https:///nohost",
        "http://127.0.0.1:99999/",
        "http://127.0.0.1:port/",
        "http://[::2]/",
        "http://[::1/",
        "//evil.example.com/",
        "/\\evil.example.com",
        "http://127.0.0.1/\"onmouseover=x",
        "http://127.0.0.1/a b",
        "http://127.0.0.1/\u{e9}",
        "",
    ] {
        assert!(!ace_gui::alert_actions::drawable(bad), "{bad}");
    }
    assert!(!ace_gui::alert_actions::drawable(&format!(
        "/{}",
        "a".repeat(4096)
    )));
}

#[test]
fn alert_action_an_action_is_refused_for_its_name_label_or_sample_link() {
    let action = |name: &'static str, label: &str, link: &'static str| {
        ace_gui::AlertAction::new(
            name,
            label,
            ace_service::PermissionName::new("alert", "read").expect("a name"),
            move |target| Some(format!("{link}#triage={}", target.alert)),
        )
    };
    assert_eq!(
        action(
            "triage_open",
            "Open in Triage tool",
            "http://127.0.0.1:28563/"
        )
        .refusal(),
        None
    );
    for (name, label, link, says) in [
        ("Triage", "x", "/a", "name"),
        ("", "x", "/a", "name"),
        ("triage_open", " ", "/a", "no label"),
        ("triage_open", "x", "http://203.0.113.9/", "isn't a path"),
        ("triage_open", "x", "javascript:alert(1)", "isn't a path"),
    ] {
        let refused = action(name, label, link).refusal().expect("refused");
        assert!(refused.contains(says), "{refused}");
    }
    // a link the action doesn't give the sample alert is no refusal: it isn't drawn there
    let none = ace_gui::AlertAction::new(
        "sometimes",
        "Sometimes",
        ace_service::PermissionName::new("alert", "read").expect("a name"),
        |_| None,
    );
    assert_eq!(none.refusal(), None);
}

#[test]
fn alert_action_links_follow_the_order_the_permission_and_each_alert() {
    let read = ace_service::PermissionName::new("alert", "read").expect("a name");
    let write = ace_service::PermissionName::new("alert", "write").expect("a name");
    let actions = ace_gui::AlertActions::empty()
        .with(
            ace_gui::AlertAction::new("first", "First", read.clone(), |t| {
                Some(format!("/x/{}", t.alert))
            })
            .with_title("the first"),
        )
        .with(ace_gui::AlertAction::new(
            "writers",
            "Writers",
            write.clone(),
            |_| Some("/w".to_owned()),
        ))
        .with(ace_gui::AlertAction::new(
            "typed",
            "Typed",
            read.clone(),
            |t| (t.alert_type == Some("mailbox")).then(|| "http://evil.example.com/".to_owned()),
        ))
        .with(ace_gui::AlertAction::new(
            "first",
            "First again",
            read.clone(),
            |_| Some("/again".to_owned()),
        ));
    assert_eq!(
        actions.names().collect::<Vec<_>>(),
        ["first", "writers", "typed"]
    );
    let origin = serde_json::Value::Null;
    let target = ace_gui::AlertActionTarget {
        alert: uuid::Uuid::nil(),
        alert_type: Some("mailbox"),
        origin: &origin,
    };
    let links = actions.links(&target, |p| *p == read);
    assert_eq!(
        links,
        [ace_gui::alert_actions::AlertActionLink {
            name: "first",
            label: "First again".to_owned(),
            title: None,
            href: "/again".to_owned(),
        }],
        "the writers' action is left out, and a link that isn't drawable is too"
    );
    assert_eq!(actions.links(&target, |_| true).len(), 2);
}

#[test]
fn a_body_s_text_leaves_out_a_character_the_cut_split() {
    use ace_gui::analysis::summary::body_text;
    assert_eq!(body_text(b"plain"), ("plain".to_owned(), 5));
    assert_eq!(
        body_text("caf\u{e9}".as_bytes()),
        ("caf\u{e9}".to_owned(), 5)
    );
    assert_eq!(body_text(b"caf\xc3"), ("caf".to_owned(), 3));
    assert_eq!(body_text(b"x\xf0\x9f\x98"), ("x".to_owned(), 1));
    // a byte that isn't UTF-8 is replaced, not left out
    assert_eq!(body_text(b"a\xffb"), ("a\u{fffd}b".to_owned(), 3));
    assert_eq!(body_text(b"a\xff"), ("a\u{fffd}".to_owned(), 2));
    assert_eq!(body_text(b""), (String::new(), 0));
}

#[test]
fn bodies_are_read_for_a_summary_that_reads_them_by_name_or_by_type() {
    let summaries = ace_gui::AlertSummaries::builtin()
        .with(ace_gui::SummaryEntry::of::<BodiesSummary>())
        .with_template(
            "site/reads.html",
            ace_gui::SummaryEntry::of::<BodiesSummary>(),
        );
    let none = serde_json::Value::Null;
    let named = serde_json::json!({"extensions": {"alert_template": " site/reads.html "}});
    assert!(summaries.reads_email_bodies("bodies - sub", &none));
    assert!(!summaries.reads_email_bodies("mailbox", &none));
    assert!(!summaries.reads_email_bodies("", &none));
    assert!(summaries.reads_email_bodies("mailbox", &named));
    assert!(
        !ace_gui::AlertSummaries::builtin().reads_email_bodies("mailbox", &named),
        "a name with no summary falls to the type"
    );
}

fn observable_of(
    kinds: &[&str],
    value: &str,
    alerts: &[uuid::Uuid],
    groups: &[usize],
) -> CommonalityObservable {
    CommonalityObservable {
        kind: kinds[0].to_owned(),
        kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        value: value.to_owned(),
        alerts: alerts.to_vec(),
        group: groups[0],
        groups: groups.to_vec(),
    }
}

/// The panel's view from a grouping: two groups, the first with more values than it shows and one
/// linking it to the second, which is near-identical; every value escaped, and nothing inline.
#[test]
fn the_commonalities_panel_draws_a_page_s_groups() {
    let ids: Vec<uuid::Uuid> = (1..=5).map(uuid::Uuid::from_u128).collect();
    let page = ace_service::AlertPage {
        alerts: ids
            .iter()
            .map(|id| summary(*id, &format!("{HOSTILE} {id}")))
            .collect(),
        next: None,
        total: 5,
    };
    let (first, second) = (&ids[..2], &ids[2..4]);
    let mut observables = vec![observable_of(
        &["email_address", "email_from"],
        HOSTILE,
        &[ids[0], ids[1], ids[2]],
        &[0, 1],
    )];
    for n in 0..11 {
        observables.push(observable_of(
            &["hostname"],
            &format!("wks-{n}"),
            first,
            &[0],
        ));
    }
    observables.push(observable_of(&["user"], "jdoe", second, &[1]));
    let found = Commonalities {
        groups: vec![
            CommonalityGroup {
                alerts: first.to_vec(),
                intensity: 1.0,
                shared: 12,
                total: 12,
                near_identical: false,
            },
            CommonalityGroup {
                alerts: second.to_vec(),
                intensity: 0.2,
                shared: 1,
                total: 1,
                near_identical: true,
            },
        ],
        observables,
        related: [(ids[0], 2), (ids[1], 2), (ids[2], 3), (ids[3], 1)]
            .into_iter()
            .collect(),
        unrelated: 1,
        type_ancestors: [
            ("email_address".to_owned(), vec![]),
            ("email_from".to_owned(), vec!["email_address".to_owned()]),
            ("hostname".to_owned(), vec![]),
            ("user".to_owned(), vec![]),
        ]
        .into_iter()
        .collect(),
    };
    let query = ListQuery {
        commonalities: true,
        ..ListQuery::default()
    };
    let columns = ace_service::ManageColumnsPreference::default();
    let draw = |query: &ListQuery| {
        let mut list = alert_list(
            &page,
            query,
            &columns,
            chrono_tz::Tz::UTC,
            &ace_service::Dispositions::ace3(),
        );
        ace_gui::commonalities::mark_related(&mut list, &found);
        list.panel = Some(ace_gui::commonalities::panel(&page, query, Ok(&found)));
        AlertListFragment { list }.render().expect("renders")
    };
    let html = draw(&query);
    // the hostile text's handler is text (inline_free reads it as one), so: no style, no element of its
    assert!(!html.contains("style="), "{html}");
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img"), "{html}");
    contains_all(
        &html,
        &[
            r#"<section id="commonality-panel""#,
            "2 groups",
            "<b>2 potentially related alerts</b>",
            "<b>2 near-identical alerts</b>: they share all 1 observables",
            // the linking value and nine hostnames make its ten; the other two fold
            "+2 more",
            // the near-identical group folds its one
            "1 shared",
            "show all 12",
            "show the observables",
            // a type shown with how many more it has
            "email_address +1",
            "links 2 groups",
            "also linked to 1 alert via <b>&#34;&#62;&#60;script&#62;",
            // the group's box, and Select, fold fixed expressions over the ids in data-ids
            r#"data-on:change="$_sel = $_sel.filter(id => !JSON.parse(el.dataset.ids).includes(id)).concat(el.checked ? JSON.parse(el.dataset.ids) : [])""#,
            r#"data-on:click="$_sel = $_sel.filter(id => !JSON.parse(el.dataset.ids).includes(id)).concat(JSON.parse(el.dataset.ids))""#,
            "Select the 3 alerts that have it",
            "<span class=\"commonality-alone-n\">1</span>unrelated alert:",
            // the listed alerts' marks, linking to their groups
            r##"<a href="#commonality-group-0" class="badge commonality heat-4""##,
            "potentially related to 3 alerts",
            "heat-1",
        ],
    );
    assert!(html.contains(&format!(
        r#"data-ids="[&#34;{}&#34;,&#34;{}&#34;]""#,
        ids[0], ids[1]
    )));
    // the alert sharing nothing has no row in the grid
    let grid = html
        .split("<section id=\"commonality-panel\"")
        .nth(1)
        .and_then(|rest| rest.split("</section>").next())
        .expect("the panel");
    assert!(!grid.contains(&ids[4].to_string()), "{grid}");
    // the links, and the links the panel's forms post: ignore it, filter it out under both its types,
    // show every column
    let links: Vec<String> = html
        .replace(r#"name="next" value=""#, "href=\"")
        .split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(|href| href.replace("&#38;", "&"))
        .collect();
    let parse = |href: &str| {
        ListQuery::parse(
            &serde_urlencoded::from_str::<Vec<(String, String)>>(href.trim_start_matches("/?"))
                .expect("pairs"),
        )
        .expect("a list")
        .query
    };
    let ignoring: Vec<ListQuery> = links
        .iter()
        .filter(|href| href.contains("ignore="))
        .map(|href| parse(href))
        .collect();
    assert!(
        ignoring.iter().any(|q| q.ignore
            == [
                format!("email_address:{HOSTILE}"),
                format!("email_from:{HOSTILE}")
            ]
            && q.commonalities),
        "{links:?}"
    );
    let filtered = links
        .iter()
        .map(|href| parse(href))
        .find(|q| !q.filters.is_empty())
        .expect("a filter-out link");
    assert_eq!(
        filtered.filters,
        [FilterEntry::new(
            "Observable",
            true,
            vec![
                ace_service::FilterValue::Pair("email_address".to_owned(), HOSTILE.to_owned()),
                ace_service::FilterValue::Pair("email_from".to_owned(), HOSTILE.to_owned()),
            ]
        )]
    );
    let expand = links
        .iter()
        .map(|href| parse(href))
        .find(|q| q.expand == [ids[0]])
        .expect("an expand link");
    // expanded, the first group shows every column and says so
    let expanded = draw(&expand);
    assert!(!expanded.contains("+2 more"), "{expanded}");
    assert!(expanded.contains("show fewer"), "{expanded}");
    let hide = links
        .iter()
        .map(|href| parse(href))
        .find(|q| !q.commonalities)
        .expect("a hide link");
    assert!(hide.expand.is_empty());

    // what the service refused is the panel's to say; the list is still drawn
    let mut list = alert_list(
        &page,
        &query,
        &columns,
        chrono_tz::Tz::UTC,
        &ace_service::Dispositions::ace3(),
    );
    list.panel = Some(ace_gui::commonalities::panel(
        &page,
        &query,
        Err(format!("Could not compare the alerts: {HOSTILE}")),
    ));
    let refused = AlertListFragment { list }.render().expect("renders");
    assert!(
        refused.contains("Could not compare the alerts: &#34;"),
        "{refused}"
    );
    assert_eq!(row_ids(&refused).len(), 5);
}

async fn related_alert(stack: &Stack, title: &str, specs: &[&str]) -> uuid::Uuid {
    let id = list_alert(stack, title, "2026-01-01T10:00:00Z", None).await;
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    for spec in specs {
        let (kind, value) = spec.split_once(':').expect("type:value");
        ace_core::tree::upsert_observable(
            &mut tx,
            id,
            &ace_results::NewObservable::new(kind.parse().expect("a type"), value),
        )
        .await
        .expect("adds");
    }
    tx.commit().await.expect("commits");
    id
}

/// ace3's `test_manage_page_renders_the_commonalities_panel`, through the server from Postgres: the
/// toggle is outside the refreshed fragment and the panel inside it, both only while the URL shows it;
/// the editor's form keeps it; an ignored value stops grouping; the site's ranking orders the columns;
/// and nothing is inline.
#[tokio::test]
async fn the_list_shows_which_alerts_potentially_relate() {
    let stack = stack_from(|service| {
        Gui::with_limits(
            service.with_commonality_ranking(Ranking::new(Some(vec!["user".to_owned()]))),
            Transport::Plain,
            LiveLimits::default(),
        )
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let a = related_alert(
        &stack,
        "payload <b>\"one\"</b> & more",
        &["hostname:wks-7", "user:jdoe", "fqdn:only-one.example"],
    )
    .await;
    let b = related_alert(&stack, "two", &["hostname:wks-7", "user:jdoe"]).await;
    let alone = related_alert(&stack, "alone", &["user:nobody-else"]).await;
    let get = |path: &str| {
        let request = stack.get(path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            assert_eq!(response.status(), StatusCode::OK);
            response.text().await.expect("a page")
        }
    };

    let plain = get("/").await;
    assert!(plain.contains("commonalities-toggle"), "{plain}");
    assert!(!plain.contains("commonality-panel"), "{plain}");
    assert!(
        plain.contains(r#"<input type="hidden" name="next" value="/?common=1">"#),
        "{plain}"
    );

    let shown = get("/?common=1").await;
    assert!(inline_free(&shown), "{shown}");
    let sources = |html: &str| {
        script_tags(html)
            .into_iter()
            .map(|tag| attribute(tag, "src"))
            .collect::<Vec<_>>()
    };
    assert_eq!(sources(&shown), sources(&plain), "no script of its own");
    contains_all(
        &shown,
        &[
            r#"<section id="commonality-panel""#,
            "<b>2 potentially related alerts</b>",
            "potentially related to 1 alert",
            // the row's label is its description, escaped
            "payload &#60;b&#62;&#34;one&#34;&#60;/b&#62; &#38; more",
            // the editor's form keeps the panel
            r#"<input type="hidden" name="common" value="1">"#,
            // the refresh asks for it too
            r#"data-refresh="/alerts/list?common=1&#38;workspace=classic""#,
            "Hide commonalities",
        ],
    );
    // the site's ranking: its user before the hostname ace3's list puts first
    let user_at = shown.find(">jdoe</span>").expect("the user's column");
    let host_at = shown.find(">wks-7</span>").expect("the hostname's column");
    assert!(user_at < host_at, "{shown}");
    let panel = shown
        .split("<section id=\"commonality-panel\"")
        .nth(1)
        .and_then(|rest| rest.split("</section>").next())
        .expect("the panel");
    assert!(panel.contains(&format!("/alerts/{a}")) && panel.contains(&format!("/alerts/{b}")));
    assert!(
        !panel.contains(&alone.to_string()),
        "the alert sharing nothing isn't in the grid"
    );

    let refreshed = get("/alerts/list?common=1").await;
    assert!(refreshed.contains("commonality-panel"), "{refreshed}");
    assert!(!refreshed.contains("commonalities-toggle"), "{refreshed}");
    assert!(refreshed.contains("potentially related to 1 alert"));
    // a GET with common=1 kept nothing (PLAN.md decision 72): a URL without it doesn't show it
    let kept = get("/alerts/list").await;
    assert!(!kept.contains("commonality-panel"), "{kept}");
    let unshown = get("/alerts/list?common=0").await;
    assert!(!unshown.contains("commonality-panel"), "{unshown}");
    assert!(!unshown.contains("potentially related"), "{unshown}");

    // ignoring the user leaves the hostname, so they're still a group of one value
    let ignored = get("/?common=1&ignore=user:jdoe").await;
    assert!(
        ignored.contains("Ignored when grouping (1 of 100)"),
        "{ignored}"
    );
    assert!(
        ignored.contains("<b>2 potentially related alerts</b>"),
        "{ignored}"
    );
    let both = get("/?common=1&ignore=user:jdoe&ignore=hostname:wks-7").await;
    assert!(
        both.contains("No two alerts on this page have an observable in common."),
        "{both}"
    );
    assert!(!both.contains("potentially related to"), "{both}");
    // a hand-made URL past the panel's bounds is refused, as any broken list URL is
    let response = stack
        .get(&format!("/?common=yes&expand={a}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// The comments of an alert, as its read gives them (PLAN.md 5.15).
async fn alert_comments_of(stack: &Stack, root: uuid::Uuid) -> Vec<ace_service::AlertComment> {
    stack
        .service
        .alert(&bootstrap_alert_reader(stack).await, root)
        .await
        .expect("reads")
        .summary
        .comments
        .expect("read")
}

/// A component that may read alerts, to look at what a page wrote.
async fn bootstrap_alert_reader(stack: &Stack) -> Actor {
    let reader = Actor::Internal {
        id: ace_service::Component::new("comment_reader").expect("a name"),
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::Component(ace_service::Component::new("comment_reader").expect("a name")),
            &PermissionPattern::new("alert", "read").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("granted");
    reader
}

/// PLAN.md 5.15 through the server, ace3's `test_comment.py` and `test_index.py`'s
/// `test_index_marks_edited_comments`: the alert page shows its comments, by whom and when, the edited
/// mark, and for a viewer with `alert:write` Add Comment and, on their own, Edit and Delete. Each post
/// goes back to the comments, and what the service refuses, another analyst's comment among it, is the
/// refusal's page and changes nothing.
#[tokio::test]
async fn alert_comments_are_added_edited_and_deleted_from_the_alert_page() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let bob = user(&stack, "bob").await;
    let carol = user(&stack, "carol").await;
    for actor in [&alice, &bob, &carol] {
        grant_alert_read(&stack, actor).await;
    }
    for actor in [&alice, &bob] {
        grant_to(&stack, actor, "alert", "write").await;
    }
    let (root, _) = splunk_alert(&stack).await;
    let (alices, bobs, carols) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "bob").await,
        session_of(&stack, "carol").await,
    );
    let page_of = |session: String| {
        let request = stack
            .get(&format!("/alerts/{root}"))
            .header("cookie", cookie(&session));
        async move {
            request
                .send()
                .await
                .expect("answered")
                .text()
                .await
                .expect("a page")
        }
    };
    let add = format!("/alerts/{root}/comments");

    // a reader sees the section and no form
    let page = page_of(carols.clone()).await;
    assert!(
        page.contains(r#"<h2 id="comments-title">Comments</h2>"#),
        "{page}"
    );
    assert!(
        page.contains(r#"<p class="muted">No comments.</p>"#),
        "{page}"
    );
    assert!(!page.contains(&format!(r#"action="{add}""#)), "{page}");
    let page = page_of(alices.clone()).await;
    assert!(
        page.contains(&format!(
            r#"<form method="post" action="{add}" class="add-comment">"#
        )),
        "{page}"
    );

    // alice adds one, stored with LF line breaks and shown as text
    let audits = stack.audit_count().await;
    let added = stack
        .post(&add, &[("comment", "seen <b>before</b>\r\nline 2\r\n")])
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&added), format!("/alerts/{root}#comments"));
    assert_eq!(stack.audit_count().await, audits + 1);
    let comments = alert_comments_of(&stack, root).await;
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].comment, "seen <b>before</b>\nline 2");
    let id = comments[0].id;
    let change = format!("/alerts/{root}/comments/{id}");
    let page = page_of(alices.clone()).await;
    assert!(inline_free(&page), "{page}");
    contains_all(
        &page,
        &[
            r#"<p class="comment-text">seen &#60;b&#62;before&#60;/b&#62;
line 2</p>"#,
            "<b>alice</b> at ",
            r#"<details class="comment-edit">"#,
            &format!(r#"<form method="post" action="{change}">"#),
            r#"<button type="submit" name="delete" value="1" class="quiet">Delete</button>"#,
        ],
    );
    assert!(!page.contains("(edited "), "{page}");
    // bob sees it and has nothing to change it with
    let page = page_of(bobs.clone()).await;
    assert!(page.contains("<b>alice</b> at "), "{page}");
    assert!(!page.contains(&format!(r#"action="{change}""#)), "{page}");

    // alice edits it, and the page says so
    let edited = stack
        .post(&change, &[("comment", "seen before")])
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(edited.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&edited), format!("/alerts/{root}#comments"));
    let page = page_of(bobs.clone()).await;
    assert!(
        page.contains(r#"<p class="comment-text">seen before</p>"#),
        "{page}"
    );
    assert!(page.contains(" (edited "), "{page}");

    // what's refused: bob's edit and delete of hers, carol's add, an empty comment, and ids that aren't
    let audits = stack.audit_count().await;
    for (session, path, form, status) in [
        (
            &bobs,
            change.clone(),
            vec![("comment", "mine")],
            StatusCode::FORBIDDEN,
        ),
        (
            &bobs,
            change.clone(),
            vec![("delete", "1")],
            StatusCode::FORBIDDEN,
        ),
        (
            &carols,
            add.clone(),
            vec![("comment", "x")],
            StatusCode::FORBIDDEN,
        ),
        (
            &alices,
            add.clone(),
            vec![("comment", "  \r\n")],
            StatusCode::BAD_REQUEST,
        ),
        (
            &alices,
            add.clone(),
            vec![("other", "x")],
            StatusCode::BAD_REQUEST,
        ),
        (
            &alices,
            "/alerts/x/comments".to_owned(),
            vec![("comment", "x")],
            StatusCode::NOT_FOUND,
        ),
        (
            &alices,
            format!("/alerts/{root}/comments/x"),
            vec![("comment", "x")],
            StatusCode::NOT_FOUND,
        ),
        (
            &alices,
            format!("/alerts/{root}/comments/999999"),
            vec![("comment", "x")],
            StatusCode::NOT_FOUND,
        ),
        (
            &alices,
            format!("/alerts/{}/comments/{id}", uuid::Uuid::new_v4()),
            vec![("delete", "1")],
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = stack
            .post(&path, &form)
            .header("cookie", cookie(session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), status, "{path} {form:?}");
    }
    // another site's page can't comment with alice's cookie
    let cross = stack
        .http
        .post(format!("{}{add}", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&alices))
        .form(&[("comment", "x")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audits);
    assert_eq!(alert_comments_of(&stack, root).await.len(), 1);

    // the page's Set Disposition takes a comment, which goes on the alert
    let set = stack
        .confirm_disposition(
            &alices,
            vec![
                ("alert", root.to_string()),
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("comment", "the vendor's mailer".to_owned()),
                ("next", format!("/alerts/{root}")),
            ],
        )
        .await;
    assert_eq!(set.status(), StatusCode::OK);
    let comments = alert_comments_of(&stack, root).await;
    assert_eq!(
        comments
            .iter()
            .map(|c| c.comment.as_str())
            .collect::<Vec<_>>(),
        ["seen before", "the vendor's mailer"]
    );

    // alice deletes hers
    let deleted = stack
        .post(&change, &[("delete", "1")])
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    let page = page_of(alices.clone()).await;
    assert!(!page.contains("seen before"), "{page}");
    assert!(page.contains("the vendor&#39;s mailer"), "{page}");
}

/// PLAN.md 5.15 on the alert list, ace3's `_manage_columns.html` and its Add Comment of the ticked alerts
/// (`test_add_comment_multiple_uuids`, `test_add_comment_manage_redirect`): a row shows its comments
/// under the title, the first few and the rest behind a fold, and the bulk form's Add Comment comments on
/// each ticked alert and goes back, saying which were no longer alerts; Set Disposition takes the same box.
#[tokio::test]
async fn the_lists_bulk_add_comment_comments_on_the_ticked_alerts() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let carol = user(&stack, "carol").await;
    grant_alert_read(&stack, &carol).await;
    let (alices, carols) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "carol").await,
    );
    let one = list_alert(&stack, "first <one>", "2026-05-01T10:00:00Z", None).await;
    let two = list_alert(&stack, "second one", "2026-05-01T11:00:00Z", None).await;
    let three = list_alert(&stack, "third one", "2026-05-01T12:00:00Z", None).await;
    let page = stack
        .get("/")
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    contains_all(
        &page,
        &[
            r#"<textarea id="bulk-comment" name="comment" rows="2" maxlength="16384"></textarea>"#,
            r#"<button type="submit" formaction="/alerts/comment">Add Comment</button>"#,
        ],
    );
    let post = |session: &str, form: Vec<(&'static str, String)>| {
        let request = stack
            .http
            .post(format!("{}/alerts/comment", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };
    let ticked = |ids: &[uuid::Uuid], comment: &str| {
        let mut form = vec![
            ("comment", comment.to_owned()),
            ("next", "/?f=disposition:OPEN".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form
    };
    let audits = stack.audit_count().await;
    let done = post(&alices, ticked(&[one, two], "both <phish>\r\n")).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&done), "/?f=disposition:OPEN");
    assert_eq!(stack.audit_count().await, audits + 1, "one write for both");
    for root in [one, two] {
        let comments = alert_comments_of(&stack, root).await;
        assert_eq!(
            comments
                .iter()
                .map(|c| c.comment.as_str())
                .collect::<Vec<_>>(),
            ["both <phish>"]
        );
    }
    assert!(alert_comments_of(&stack, three).await.is_empty());
    for n in 1..=4 {
        post(&alices, ticked(&[one], &format!("note {n}"))).await;
    }
    let fragment = stack
        .get("/alerts/list")
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a fragment");
    assert!(inline_free(&fragment), "{fragment}");
    contains_all(
        &fragment,
        &[
            r#"<ul class="row-comments"><li>(alice) both &#60;phish&#62;</li><li>(alice) note 1</li><li>(alice) note 2</li></ul>"#,
            r#"<details class="row-comments"><summary>2 more comments</summary><ul class="row-comments"><li>(alice) note 3</li><li>(alice) note 4</li></ul></details>"#,
        ],
    );

    // an alert gone since it was ticked is said, and the others get the comment
    let gone = uuid::Uuid::new_v4();
    let partly = post(&alices, ticked(&[three, gone], "one of two")).await;
    assert_eq!(partly.status(), StatusCode::OK);
    let page = partly.text().await.expect("a page");
    assert!(inline_free(&page), "{page}");
    contains_all(
        &page,
        &[
            "<p>The comment was added to 1 alert; 1 is no longer an alert.</p>",
            &format!(r#"<li><a href="/alerts/{three}">{three}</a></li>"#),
            &format!("<li>{gone}</li>"),
            r#"<a href="/?f=disposition:OPEN">Back</a>"#,
        ],
    );

    // what's refused changes nothing
    let audits = stack.audit_count().await;
    for (session, form, status) in [
        (&carols, ticked(&[one], "x"), StatusCode::FORBIDDEN),
        (&alices, ticked(&[], "x"), StatusCode::BAD_REQUEST),
        (&alices, ticked(&[one], "  "), StatusCode::BAD_REQUEST),
        (&alices, ticked(&[gone], "x"), StatusCode::NOT_FOUND),
        (
            &alices,
            vec![("comment", "x".to_owned()), ("alert", "x".to_owned())],
            StatusCode::BAD_REQUEST,
        ),
        (
            &alices,
            ticked(&vec![one; ace_gui::list::MAX_BULK + 1], "x"),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = post(session, form.clone()).await;
        assert_eq!(response.status(), status, "{form:?}");
    }
    assert_eq!(stack.audit_count().await, audits);

    // Set Disposition sends the box too: each alert it dispositions gets the comment
    let set = stack
        .confirm_disposition(
            &alices,
            vec![
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("comment", "closed together".to_owned()),
                ("alert", two.to_string()),
                ("alert", three.to_string()),
                ("next", "/".to_owned()),
            ],
        )
        .await;
    assert_eq!(set.status(), StatusCode::OK);
    for root in [two, three] {
        let comments = alert_comments_of(&stack, root).await;
        assert_eq!(
            comments.last().map(|c| c.comment.as_str()),
            Some("closed together")
        );
    }
}

/// PLAN.md 5.15 on an event's page, ace3's `event_alerts.html` and its bulk Add Comment
/// (`test_event_page_shows_alerts_and_comments_without_loading_them`, `test_bulk_add_comment_success`,
/// `test_bulk_add_comment_normalizes_line_breaks`, `test_bulk_add_comment_empty_rejected`): each alert's
/// comments are under its title, and the ticked alerts' Add Comment goes back to the event.
#[tokio::test]
async fn an_events_page_shows_its_alerts_comments_and_comments_on_the_ticked() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    grant_to(&stack, &alice, "event", "read").await;
    let session = session_of(&stack, "alice").await;
    let one = list_alert(&stack, "in the event", "2026-05-01T10:00:00Z", None).await;
    let two = list_alert(&stack, "also in it", "2026-05-01T11:00:00Z", None).await;
    let event = gui_event(&stack, "commented event", "2026-05-01", "OPEN").await;
    for root in [one, two] {
        sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
            .bind(event)
            .bind(root)
            .execute(stack.test_db.db().pool())
            .await
            .expect("adds");
    }
    let here = format!("/events/{event}");
    let added = stack
        .post(
            "/alerts/comment",
            &[
                ("alert", one.to_string().as_str()),
                ("alert", two.to_string().as_str()),
                ("comment", "  seen in the <campaign>\r\nagain\r\n"),
                ("next", &here),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&added), here);
    let page = stack
        .get(&here)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(inline_free(&page), "{page}");
    contains_all(
        &page,
        &[
            r#"<textarea id="event-comment" name="comment" rows="2" maxlength="16384"></textarea>"#,
            r#"<button type="submit" formaction="/alerts/comment">Add Comment</button>"#,
        ],
    );
    assert_eq!(
        page.matches(
            r#"<ul class="row-comments"><li>(alice) seen in the &#60;campaign&#62;
again</li></ul>"#
        )
        .count(),
        2,
        "{page}"
    );
}

/// PLAN.md decision 72 as amended: the Commonalities panel's shown and ignored are the analyst's
/// `alert_commonalities` preference, as ace3 keeps them in the browser's storage, and only the panel's own
/// controls store them, each a same-origin post. A GET whose URL says them, as a link from another site
/// can, holds for that view and writes nothing; a URL that says nothing takes the stored state, and its
/// links carry it; the URL still wins, `common=0` among it; the refresh keeps nothing; and another
/// analyst has their own.
#[tokio::test]
async fn the_commonalities_panel_is_kept_across_visits() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    let (alices, bobs) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "bob").await,
    );
    related_alert(&stack, "one", &["hostname:wks-7", "user:jdoe"]).await;
    related_alert(&stack, "two", &["hostname:wks-7", "user:jdoe"]).await;
    let get = |session: &str, path: &str| {
        let request = stack.get(path).header("cookie", cookie(session));
        async move {
            let response = request.send().await.expect("answered");
            assert_eq!(response.status(), StatusCode::OK);
            response.text().await.expect("a page")
        }
    };
    let keep = |session: &str, next: &str| {
        stack
            .post("/preferences/alert-commonalities", &[("next", next)])
            .header("cookie", cookie(session))
            .send()
    };
    let stored = || async {
        stack
            .service
            .commonalities_preference(&alice)
            .await
            .expect("reads")
    };
    let control = |next: &str| {
        format!(
            r#"<form method="post" action="/preferences/alert-commonalities" class="inline"><input type="hidden" name="next" value="{next}">"#
        )
    };

    // a fresh visit starts hidden, and the panel's toggle posts the link that shows it
    let plain = get(&alices, "/").await;
    assert!(!plain.contains("commonality-panel"), "{plain}");
    assert!(plain.contains(&control("/?common=1")), "{plain}");

    // a GET that says the state, as a link from anywhere can, shows it for that view and stores nothing
    let audits = stack.audit_count().await;
    let linked = get(&alices, "/?common=1&ignore=user%3Ajdoe").await;
    assert!(
        linked.contains(r#"<section id="commonality-panel""#),
        "{linked}"
    );
    assert_eq!(stack.audit_count().await, audits, "a GET writes nothing");
    assert!(stored().await.is_default());
    let after_link = get(&alices, "/").await;
    assert!(!after_link.contains("commonality-panel"), "{after_link}");

    // the panel's own control keeps it: a same-origin post of the link it leads to
    let kept = keep(&alices, "/?common=1&ignore=user%3Ajdoe")
        .await
        .expect("answered");
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&kept), "/?common=1&ignore=user%3Ajdoe");
    assert_eq!(
        stack.audit_count().await,
        audits + 1,
        "set_preference's row"
    );
    assert_eq!(
        stored().await,
        ace_service::CommonalitiesPreference {
            shown: true,
            ignore: vec!["user:jdoe".to_owned()],
        }
    );
    // the same again keeps nothing new
    keep(&alices, "/?common=1&ignore=user%3Ajdoe")
        .await
        .expect("answered");
    assert_eq!(stack.audit_count().await, audits + 1);
    // from another site it's refused, and a link that isn't the list's, or says nothing of the panel, too
    let cross_site = stack
        .http
        .post(format!("{}/preferences/alert-commonalities", stack.url))
        .header("cookie", cookie(&alices))
        .header("origin", "http://evil.example")
        .form(&[("next", "/?common=0")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    for next in [
        "https://evil.example/?common=0",
        "/admin?common=0",
        "/?sort=title",
        "/?common=2",
        "",
    ] {
        assert_eq!(
            keep(&alices, next).await.expect("answered").status(),
            StatusCode::BAD_REQUEST,
            "{next}"
        );
    }
    assert_eq!(stack.audit_count().await, audits + 1);

    // the next visit, and the refresh, start from it; the refresh writes nothing
    let again = get(&alices, "/").await;
    assert!(
        again.contains(r#"<section id="commonality-panel""#),
        "{again}"
    );
    assert!(again.contains("common=1&#38;ignore=user%3Ajdoe"), "{again}");
    // its ignored value's ✕ posts the link that groups by it again
    assert!(again.contains(&control("/?common=1")), "{again}");
    let refreshed = get(&alices, "/alerts/list").await;
    assert!(refreshed.contains("commonality-panel"), "{refreshed}");
    let refreshed = get(&alices, "/alerts/list?common=0").await;
    assert!(!refreshed.contains("commonality-panel"), "{refreshed}");
    // a GET that hides it holds for its view alone
    let hidden_view = get(&alices, "/?common=0").await;
    assert!(!hidden_view.contains("commonality-panel"), "{hidden_view}");
    assert_eq!(
        stack.audit_count().await,
        audits + 1,
        "neither a refresh nor a GET keeps anything"
    );
    assert!(!stored().await.is_default());

    // bob has his own
    let bobs_page = get(&bobs, "/").await;
    assert!(!bobs_page.contains("commonality-panel"), "{bobs_page}");

    // hiding says so in the link it posts, since the stored state would show it, and is kept
    assert!(
        again.contains(&control("/?common=0&#38;ignore=user%3Ajdoe")),
        "{again}"
    );
    let hid = keep(&alices, "/?common=0").await.expect("answered");
    assert_eq!(location(&hid), "/?common=0");
    assert!(stored().await.is_default());
    let after = get(&alices, "/").await;
    assert!(!after.contains("commonality-panel"), "{after}");
    assert!(after.contains(&control("/?common=1")), "{after}");

    // a value the preference can't keep is the link's alone: the post still leads to it
    let long = format!(
        "fqdn%3A{}",
        "x".repeat(ace_service::MAX_IGNORE_SPEC_CHARS + 1)
    );
    let next = format!("/?common=1&ignore={long}");
    let refused = keep(&alices, &next).await.expect("answered");
    assert_eq!(location(&refused), next);
    let page = get(&alices, &next).await;
    assert!(page.contains("commonality-panel"), "{page}");
    assert!(stored().await.is_default());
}

#[tokio::test]
async fn disposition_review_shows_the_targets_without_writing() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, HOSTILE, "2026-01-01T10:00:00Z", None).await;
    let audit = stack.audit_count().await;
    let answer = stack
        .post(
            "/alerts/disposition",
            &[
                ("alert", &id.to_string()),
                ("disposition", "FALSE_POSITIVE"),
                ("comment", "a draft"),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(answer.status(), StatusCode::OK);
    let review = answer.text().await.expect("review");
    assert!(
        review.contains(
            r#"id="disposition-review" method="post" action="/alerts/disposition/review""#
        )
    );
    // Even confirmation fields on the old URL can only open a fresh review.
    let form = confirmation(&review);
    let legacy = stack
        .http
        .post(format!("{}/alerts/disposition", stack.url))
        .header("origin", &stack.url)
        .header("cookie", cookie(&session))
        .form(&form)
        .send()
        .await
        .expect("answered");
    assert!(
        legacy
            .text()
            .await
            .expect("review")
            .contains("Confirm FALSE_POSITIVE for 1 alert")
    );
    assert_eq!(stack.audit_count().await, audit, "review must not write");
    assert!(alert_comments_of(&stack, id).await.is_empty());
    assert!(
        review.contains(&id.to_string()) && review.contains(HOSTILE_ESCAPED),
        "{review}"
    );
    assert!(
        review.contains(">a draft</textarea>")
            && review.contains("Confirm FALSE_POSITIVE for 1 alert"),
        "{review}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn confirming_the_same_review_twice_writes_one_comment() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(
        &stack,
        "known maintenance",
        "2026-01-01T10:00:00Z",
        Some("FALSE_POSITIVE"),
    )
    .await;
    let form = vec![
        ("alert", id.to_string()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("comment", "scheduled".to_owned()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .expect("review");
    let form = confirmation(&review);
    let audit = stack.audit_count().await;
    let pool = stack.test_db.db().pool();
    let mut lock = pool.begin().await.expect("lock transaction");
    let holder: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid() FROM analysis.roots WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *lock)
            .await
            .expect("lock alert");
    let release = async {
        loop {
            // The second waiter can be blocked by the first, which is blocked by our transaction.
            let waiting: i64 = sqlx::query_scalar(
                "WITH RECURSIVE blocked(pid) AS (
                    SELECT $1::int
                    UNION
                    SELECT a.pid FROM pg_stat_activity a JOIN blocked b ON b.pid = ANY(pg_blocking_pids(a.pid))
                    WHERE a.datname = current_database() AND a.wait_event_type = 'Lock'
                ) SELECT count(*) FROM blocked WHERE pid <> $1")
                .bind(holder).fetch_one(pool).await.expect("read waiters");
            if waiting == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        lock.rollback().await.expect("release alert");
    };
    let (a, b, ()) = tokio::join!(
        stack.disposition_post(&session, &form),
        stack.disposition_post(&session, &form),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(30), release)
                .await
                .expect("both confirmations must reach the lock")
        }
    );
    assert_eq!(
        stack.audit_count().await,
        audit + 1,
        "only one submit can win"
    );
    let mut statuses = [a.status(), b.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let summary = stack
        .service
        .alert(&alice, id)
        .await
        .expect("alert")
        .summary;
    assert_eq!(summary.disposition.as_deref(), Some("FALSE_POSITIVE"));
    assert_eq!(summary.owner.expect("owner").username, "alice");
    let comments = summary.comments.expect("comments");
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].comment, "scheduled");
}

#[tokio::test]
async fn a_changed_selection_or_bad_comment_needs_another_review() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "original", "2026-01-01T10:00:00Z", None).await;
    let other = list_alert(&stack, "other", "2026-01-01T10:00:00Z", None).await;
    let form = vec![
        ("alert", id.to_string()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .expect("review");
    let form = confirmation(&review);
    let audit = stack.audit_count().await;
    let mut changed = form.clone();
    set(&mut changed, "alert", &other.to_string());
    assert_eq!(
        stack.disposition_post(&session, &changed).await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut changed = form.clone();
    set(&mut changed, "disposition", "IGNORE");
    assert_eq!(
        stack.disposition_post(&session, &changed).await.status(),
        StatusCode::BAD_REQUEST
    );
    let draft = "x".repeat(ace_service::MAX_COMMENT_CHARS + 1);
    let mut form = form;
    set(&mut form, "comment", &draft);
    let bad = stack.disposition_post(&session, &form).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let html = bad.text().await.expect("a page");
    assert!(
        html.contains(&draft) && html.contains("a comment is at most"),
        "a failed review keeps the draft"
    );
    assert_eq!(stack.audit_count().await, audit);
}

#[tokio::test]
async fn a_disposition_review_shows_changes_before_review_and_rejects_later_changes() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "maintenance", "2026-01-01T10:00:00Z", None).await;
    let page = stack
        .get(&format!("/alerts/{id}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("alert")
        .text()
        .await
        .expect("page");
    assert!(page.contains(&format!(r#"data-version="{id}::""#)));
    let form = vec![
        ("alert", id.to_string()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
    ];
    stack
        .service
        .disposition(&alice, id, "DAMAGE", None, None)
        .await
        .expect("first change");
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .expect("review");
    assert!(
        review.contains(&format!("<code>{id}</code>Current disposition: DAMAGE")),
        "{review}"
    );
    let form = confirmation(&review);
    stack
        .service
        .disposition(&alice, id, "IGNORE", None, None)
        .await
        .expect("second change");
    let audit = stack.audit_count().await;
    assert_eq!(
        stack.disposition_post(&session, &form).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(stack.audit_count().await, audit);
    let alert = stack.service.alert(&alice, id).await.expect("alert");
    assert_eq!(alert.summary.disposition.as_deref(), Some("IGNORE"));
}

#[tokio::test]
async fn a_failed_disposition_review_logs_the_actor_and_selection_without_the_draft() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_to(&stack, &alice, "event", "read").await;
    let session = session_of(&stack, "alice").await;
    let event = gui_event(&stack, "review", "2026-05-01", "OPEN").await;
    let id = list_alert(&stack, "maintenance", "2026-01-01T10:00:00Z", None).await;
    sqlx::query("ALTER TABLE events.event_alerts RENAME TO unavailable")
        .execute(stack.test_db.db().pool())
        .await
        .expect("break event lookup");
    let capture = ace_testkit::LogCapture::this_thread();
    let response = stack
        .disposition_post(
            &session,
            &[
                ("alert", id.to_string()),
                ("alert", "raw-alert-field".to_owned()),
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("next", format!("/events/{event}")),
                ("comment", "private draft".to_owned()),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logs = capture.text();
    assert!(
        logs.lines().any(|line| line.contains("ERROR")
            && line.contains("events.event_alerts")
            && line.contains(&alice.to_string())
            && line.contains(&id.to_string())
            && line.contains(&format!("Id({event})"))
            && !line.contains("private draft")
            && !line.contains("raw-alert-field")),
        "{logs}"
    );
}

#[tokio::test]
async fn an_event_disposition_review_reads_only_linked_alerts_without_analysis_tags() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    let event = gui_event(&stack, "review", "2026-05-01", "OPEN").await;
    let linked = list_alert(&stack, "in this event", "2026-01-01T10:00:00Z", None).await;
    let unrelated = list_alert(&stack, "private title", "2026-01-01T10:00:00Z", None).await;
    let pool = stack.test_db.db().pool();
    sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
        .bind(event)
        .bind(linked)
        .execute(pool)
        .await
        .expect("link");
    let mut form = vec![
        ("alert", linked.to_string()),
        ("alert", unrelated.to_string()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("next", format!("/events/{event}")),
    ];
    assert_eq!(
        stack.disposition_post(&session, &form).await.status(),
        StatusCode::FORBIDDEN
    );
    grant_to(&stack, &alice, "event", "read").await;
    // A review must not read the tags of the event's observables.
    sqlx::query("ALTER TABLE analysis.observables RENAME COLUMN tags TO unavailable")
        .execute(pool)
        .await
        .expect("hide tags");
    let response = stack.disposition_post(&session, &form).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.text().await.expect("review");
    assert!(page.contains("in this event") && page.contains(&format!("{linked}::")));
    assert!(!page.contains("private title") && page.contains(&format!("{unrelated}:missing")));
    form.pop();
    assert_eq!(
        stack.disposition_post(&session, &form).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_reviewed_root_that_stopped_being_an_alert_is_unchanged() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "maintenance", "2026-01-01T10:00:00Z", None).await;
    let form = vec![
        ("alert", id.to_string()),
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("comment", "draft".to_owned()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .expect("review");
    let form = confirmation(&review);
    let pool = stack.test_db.db().pool();
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("clear alert");
    let audit = stack.audit_count().await;
    let refusal = stack.disposition_post(&session, &form).await;
    assert_eq!(refusal.status(), StatusCode::CONFLICT);
    assert!(
        refusal
            .text()
            .await
            .expect("refusal")
            .contains(&format!("no alert {id}"))
    );
    let unchanged: bool = sqlx::query_scalar(
        "SELECT owner_id IS NULL AND disposition IS NULL AND
             NOT EXISTS (SELECT 1 FROM analysis.alert_comments WHERE root_id = $1)
         FROM analysis.roots WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("root still exists");
    assert!(unchanged);
    assert_eq!(stack.audit_count().await, audit);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_disposition_comment_rolls_back_the_confirmation_and_keeps_the_draft() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "maintenance", "2026-01-01T10:00:00Z", None).await;
    sqlx::query(
        "ALTER TABLE analysis.alert_comments ADD CONSTRAINT reject_draft CHECK (false) NOT VALID",
    )
    .execute(stack.test_db.db().pool())
    .await
    .expect("break comment insert");
    let audit = stack.audit_count().await;
    // The HTTP handler logs on a worker thread. Match this alert UUID on the error line.
    let captured = ace_testkit::LogCapture::all_threads();
    let answer = stack
        .confirm_disposition(
            &session,
            vec![
                ("alert", id.to_string()),
                ("disposition", "FALSE_POSITIVE".to_owned()),
                ("comment", "retain this draft".to_owned()),
            ],
        )
        .await;
    assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let page = answer.text().await.expect("failure");
    let retry = drawn_form(&page, r#"class="retry">"#, None);
    assert!(retry.contains(&("comment".to_owned(), "retain this draft".to_owned())));
    let summary = stack
        .service
        .alert(&alice, id)
        .await
        .expect("alert")
        .summary;
    assert!(summary.owner.is_none() && summary.disposition.is_none());
    assert!(summary.comments.expect("comments").is_empty());
    assert_eq!(stack.audit_count().await, audit);
    let logs = captured.text();
    assert!(
        logs.lines().any(|line| line.contains("ERROR")
            && line.contains("a bulk disposition failed")
            && line.contains(&id.to_string())
            && line.contains("reject_draft")),
        "{logs}"
    );
}

#[tokio::test]
async fn bulk_disposition_checks_alert_write_once_per_request_and_rechecks_after_revocation() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;

    let mut alerts = Vec::new();
    for i in 0..6 {
        let time = format!("2026-01-01T10:{i:02}:00Z");
        alerts.push(list_alert(&stack, &format!("bulk-{i}"), &time, None).await);
    }

    let review_form = |ids: &[uuid::Uuid]| -> Vec<(&'static str, String)> {
        let mut form = vec![
            ("disposition", "FALSE_POSITIVE".to_owned()),
            ("next", "/".to_owned()),
        ];
        form.extend(ids.iter().map(|id| ("alert", id.to_string())));
        form
    };

    let prepare_confirm = |ids: &[uuid::Uuid]| {
        let form = review_form(ids);
        let stack = &stack;
        let session = &session;
        async move {
            let review = stack.disposition_post(session, &form).await;
            assert_eq!(review.status(), StatusCode::OK);
            confirmation(&review.text().await.expect("review page"))
        }
    };

    let count_perm_queries = |logs: &str| {
        logs.lines()
            .filter(|line| line.contains("FROM service.permissions"))
            .count()
    };

    // Denied batch of 1 vs 5 alerts: both run the same number of permission queries (1 alert:write check).
    let confirm_one = prepare_confirm(&alerts[..1]).await;
    let capture_denied_one = ace_testkit::LogCapture::this_thread();
    let denied_one = stack.disposition_post(&session, &confirm_one).await;
    assert_eq!(denied_one.status(), StatusCode::FORBIDDEN);
    let denied_one_queries = count_perm_queries(&capture_denied_one.text());

    let confirm_five = prepare_confirm(&alerts[..5]).await;
    let capture_denied_five = ace_testkit::LogCapture::this_thread();
    let denied_five = stack.disposition_post(&session, &confirm_five).await;
    assert_eq!(denied_five.status(), StatusCode::FORBIDDEN);
    let denied_five_queries = count_perm_queries(&capture_denied_five.text());
    assert_eq!(
        denied_five_queries, denied_one_queries,
        "denied bulk disposition must not scale permission lookups with alert count"
    );

    // Grant alert:write and compare 1-alert vs 5-alert confirmed batches.
    grant_to(&stack, &alice, "alert", "write").await;

    let confirm_one_ok = prepare_confirm(&alerts[5..6]).await;
    let capture_ok_one = ace_testkit::LogCapture::this_thread();
    let ok_one = stack.disposition_post(&session, &confirm_one_ok).await;
    assert_eq!(ok_one.status(), StatusCode::OK);
    let ok_one_queries = count_perm_queries(&capture_ok_one.text());

    let confirm_five_ok = prepare_confirm(&alerts[..5]).await;
    let capture_ok_five = ace_testkit::LogCapture::this_thread();
    let ok_five = stack.disposition_post(&session, &confirm_five_ok).await;
    assert_eq!(ok_five.status(), StatusCode::OK);
    let ok_five_queries = count_perm_queries(&capture_ok_five.text());
    assert_eq!(
        ok_five_queries, ok_one_queries,
        "authorized bulk disposition must not scale permission lookups with alert count"
    );

    // Revoke alert:write between requests: the next request fails and leaves alerts unchanged.
    let Actor::User { id: alice_id, .. } = alice else {
        panic!("expected user");
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(alice_id),
            &PermissionPattern::new("alert", "write").expect("pattern"),
            Effect::Deny,
        )
        .await
        .expect("denies");

    let mut next_form = vec![
        ("disposition", "IGNORE".to_owned()),
        ("next", "/".to_owned()),
    ];
    next_form.extend(alerts[..2].iter().map(|id| ("alert", id.to_string())));
    let review_after = stack.disposition_post(&session, &next_form).await;
    assert_eq!(review_after.status(), StatusCode::OK);
    let confirm_after = confirmation(&review_after.text().await.expect("review page"));
    let audit_before = stack.audit_count().await;
    let after_revoke = stack.disposition_post(&session, &confirm_after).await;
    assert_eq!(after_revoke.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit_before);
    for id in &alerts[..2] {
        let disp: Option<String> =
            sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
                .bind(id)
                .fetch_one(stack.test_db.db().pool())
                .await
                .expect("reads disposition");
        assert_eq!(disp.as_deref(), Some("FALSE_POSITIVE"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_disposition_logs_mid_batch_pool_interruption_once() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;

    let mut alerts = Vec::new();
    for i in 0..4 {
        let time = format!("2026-01-01T11:{i:02}:00Z");
        alerts.push(list_alert(&stack, &format!("pool-stop-{i}"), &time, None).await);
    }
    let mut review_form = vec![
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("next", "/".to_owned()),
    ];
    review_form.extend(alerts.iter().map(|id| ("alert", id.to_string())));
    let review = stack.disposition_post(&session, &review_form).await;
    assert_eq!(review.status(), StatusCode::OK);
    let confirm = confirmation(&review.text().await.expect("review page"));

    // Serve the confirmation on a dedicated pool so closing it mid-batch leaves `stack.test_db`
    // open for lock coordination and post-request assertions.
    let dedicated = ace_core::Db::connect(stack.test_db.config())
        .await
        .expect("connects dedicated pool");
    let dedicated_service = Service::new(
        dedicated.clone(),
        Orchestrator::new(Catalog::new(vec![]), Modes::ace3()),
    )
    .with_actions(test_actions());
    let dedicated_gui =
        Gui::with_limits(dedicated_service, Transport::Plain, LiveLimits::default());
    let (url, server_task) = serve_gui(&dedicated_gui).await;

    // Hold a row lock on the first alert so the confirmation passes authentication and the
    // up-front `alert:write` check, then pauses inside the first alert's transaction.
    let mut blocker = stack.test_db.db().begin().await.expect("starts blocker tx");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(alerts[0])
        .fetch_one(blocker.conn())
        .await
        .expect("locks first alert");

    // The HTTP handler logs on a worker thread. Scope matches to this test's actor UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let http = stack.http.clone();
    let post_url = format!("{url}/alerts/disposition/review");
    let cookie_header = cookie(&session);
    let post_task = tokio::spawn(async move {
        http.post(post_url)
            .header("cookie", cookie_header)
            .header("sec-fetch-site", "same-origin")
            .form(&confirm)
            .send()
            .await
            .expect("posts confirmation")
    });

    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let blocked: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads pg_stat_activity");
            if blocked >= 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("handler reached locked first alert");

    // Close the dedicated pool while the first alert's transaction holds its connection: the
    // first alert commits once unblocked, the second fails with PoolClosed, and the remaining two
    // are reported as unattempted without retrying acquire().
    let close_pool = dedicated.pool().clone();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    let close_task = tokio::spawn(async move {
        let close_fut = close_pool.close();
        closed_tx
            .send(close_pool.is_closed())
            .expect("sends pool closed status");
        close_fut.await;
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(10), closed_rx)
            .await
            .expect("pool close starts")
            .expect("close signal received"),
        "pool closes before releasing blocker"
    );
    drop(blocker);

    let answer = tokio::time::timeout(std::time::Duration::from_secs(30), post_task)
        .await
        .expect("confirmation finishes")
        .expect("post task did not panic");
    tokio::time::timeout(std::time::Duration::from_secs(10), close_task)
        .await
        .expect("pool close finishes")
        .expect("pool close task did not panic");
    server_task.abort();

    assert_eq!(answer.status(), StatusCode::OK);
    let page = answer.text().await.expect("summary page");
    assert!(page.contains("1 alert dispositioned, 3 not."), "{page}");
    for failed_id in &alerts[1..] {
        assert!(
            page.contains(&format!("{failed_id}: it couldn&#39;t be dispositioned")),
            "missing failure entry for {failed_id}: {page}"
        );
    }

    let first_disp: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(alerts[0])
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads first disposition");
    assert_eq!(first_disp.as_deref(), Some("FALSE_POSITIVE"));
    for unattempted in &alerts[1..] {
        let disp: Option<String> =
            sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
                .bind(unattempted)
                .fetch_one(stack.test_db.db().pool())
                .await
                .expect("reads disposition");
        assert_eq!(disp, None);
    }

    let actor = format!("actor={alice}");
    let logs = captured.text();
    let per_alert_errors: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains("ERROR")
                && line.contains("a bulk disposition failed")
                && line.contains(&actor)
        })
        .collect();
    assert_eq!(
        per_alert_errors.len(),
        1,
        "expected 1 per-alert ERROR for the failing alert, saw {}: {logs}",
        per_alert_errors.len()
    );
    assert!(
        per_alert_errors[0].contains(&alerts[1].to_string()),
        "expected failing alert {} in error log: {}",
        alerts[1],
        per_alert_errors[0]
    );
    let summary_errors: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains("ERROR")
                && line.contains("a bulk disposition stopped before attempting remaining alerts")
                && line.contains(&actor)
        })
        .collect();
    assert_eq!(
        summary_errors.len(),
        1,
        "expected 1 summary ERROR for unattempted alerts, saw {}: {logs}",
        summary_errors.len()
    );
    assert!(
        summary_errors[0].contains(&actor)
            && summary_errors[0].contains("unattempted=2")
            && summary_errors[0].contains("completed=1")
            && summary_errors[0].contains("total=4"),
        "{}",
        summary_errors[0]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_disposition_logs_and_hides_request_level_database_errors() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;

    let first = list_alert(&stack, "req-err-1", "2026-01-01T12:00:00Z", None).await;
    let second = list_alert(&stack, "req-err-2", "2026-01-01T12:01:00Z", None).await;
    let review_form = vec![
        ("disposition", "FALSE_POSITIVE".to_owned()),
        ("next", "/".to_owned()),
        ("alert", first.to_string()),
        ("alert", second.to_string()),
    ];
    let review = stack.disposition_post(&session, &review_form).await;
    assert_eq!(review.status(), StatusCode::OK);
    let confirm = confirmation(&review.text().await.expect("review page"));

    let audit = stack.audit_count().await;
    // Break `service.permissions` so `SignedIn`'s `layout_for` falls back and the handler reaches
    // `Service::bulk_disposition`, where `Gate::authorize` fails with a database error.
    sqlx::query("ALTER TABLE service.permissions RENAME TO permissions_gone")
        .execute(stack.test_db.db().pool())
        .await
        .expect("renames permissions");

    // The HTTP handler logs on a worker thread. Scope matches to this test's actor UUID.
    let captured = ace_testkit::LogCapture::all_threads();
    let answer = stack.disposition_post(&session, &confirm).await;

    assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let page = answer.text().await.expect("summary page");
    assert!(page.contains("0 alerts dispositioned, 2 not."), "{page}");
    for id in [first, second] {
        assert!(
            page.contains(&format!("{id}: it couldn&#39;t be dispositioned")),
            "missing failure entry for {id}: {page}"
        );
    }
    assert!(
        !page.contains("service.permissions") && !page.contains("does not exist"),
        "raw database error leaked to page: {page}"
    );

    for id in [first, second] {
        let unchanged: bool = sqlx::query_scalar(
            "SELECT owner_id IS NULL AND disposition IS NULL FROM analysis.roots WHERE id = $1",
        )
        .bind(id)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads root");
        assert!(unchanged, "alert {id} must stay unchanged");
    }
    assert_eq!(stack.audit_count().await, audit);

    let actor = format!("actor={alice}");
    let logs = captured.text();
    let error_lines: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains("ERROR")
                && line.contains("a bulk disposition failed")
                && line.contains(&actor)
        })
        .collect();
    assert_eq!(
        error_lines.len(),
        1,
        "expected 1 request-level ERROR record, saw {}: {logs}",
        error_lines.len()
    );
    assert!(
        error_lines[0].contains(&actor)
            && error_lines[0].contains("count=2")
            && error_lines[0].contains("service.permissions"),
        "unexpected error log line: {}",
        error_lines[0]
    );
}
