use crate::common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_observable_from_alert_page_adds_displays_source_and_enforces_guards() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let carol = user(&stack, "carol").await;
    for actor in [&alice, &carol] {
        grant_alert_read(&stack, actor).await;
    }
    grant_to(&stack, &alice, "alert", "write").await;
    let (alices, carols) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "carol").await,
    );
    let (root, _) = splunk_alert(&stack).await;
    let action = format!("/alerts/{root}/observables");

    // Reader without alert:write sees no Add Observable form and is refused with 403 on POST
    let reader_page = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&carols))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        !reader_page.contains(&format!(r#"action="{action}""#)),
        "{reader_page}"
    );
    let refused = stack
        .post(&action, &[("type", "ipv4"), ("value", "198.51.100.25")])
        .header("cookie", cookie(&carols))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    // Writer sees the Add Observable form with no inline script
    let writer_page = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(inline_free(&writer_page), "{writer_page}");
    contains_all(
        &writer_page,
        &[
            r#"<details class="add-observable">"#,
            &format!(r#"<form method="post" action="{action}">"#),
            r#"<option value="ipv4">ipv4</option>"#,
            r#"name="directive" value="crawl""#,
        ],
    );
    assert!(
        !writer_page.contains(r#"<option value="file">"#),
        "file observables need uploaded bytes and must not appear in Add Observable: {writer_page}"
    );

    // Adding an observable redirects to the full tree anchored on the new observable
    let audits = stack.audit_count().await;
    let added = stack
        .post(
            &action,
            &[
                ("type", "ipv4"),
                ("value", "198.51.100.25"),
                ("time", "2026-06-01 12:00:00"),
                ("directive", "crawl"),
            ],
        )
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    let dest = location(&added);
    assert!(
        dest.starts_with(&format!("/alerts/{root}?tree=full#o")),
        "{dest}"
    );
    assert_eq!(stack.audit_count().await, audits + 1);

    // Reloading shows the observable and who added it
    let after = stack
        .get(&format!("/alerts/{root}?tree=full"))
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(inline_free(&after), "{after}");
    contains_all(
        &after,
        &[
            "198.51.100.25",
            "added by alice at ",
            "2026-06-01 12:00:00 +0000",
        ],
    );

    // Validation errors return 400 and unknown alert returns 404
    for bad in [
        vec![("type", "no_such_type"), ("value", "x")],
        vec![("type", "ipv4"), ("value", "not-an-ip")],
        vec![
            ("type", "file"),
            (
                "value",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
        ],
        vec![
            ("type", "ipv4"),
            ("value", "198.51.100.26"),
            ("time", "not-a-date"),
        ],
    ] {
        let resp = stack
            .post(&action, &bad)
            .header("cookie", cookie(&alices))
            .send()
            .await
            .expect("answered");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad:?}");
    }
    let missing = stack
        .post(
            &format!("/alerts/{}/observables", uuid::Uuid::new_v4()),
            &[("type", "ipv4"), ("value", "198.51.100.26")],
        )
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Frozen alert hides the form and refuses POST with 409
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
         WHERE id = $1",
    )
    .bind(root)
    .execute(stack.test_db.db().pool())
    .await
    .expect("freezes alert");
    let frozen_page = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        !frozen_page.contains(&format!(r#"action="{action}""#)),
        "{frozen_page}"
    );
    let frozen_post = stack
        .post(&action, &[("type", "ipv4"), ("value", "198.51.100.27")])
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered");
    assert_eq!(frozen_post.status(), StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_add_observable_from_alert_list_updates_ticked_alerts_and_reports_failures() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let carol = user(&stack, "carol").await;
    for actor in [&alice, &carol] {
        grant_alert_read(&stack, actor).await;
    }
    grant_to(&stack, &alice, "alert", "write").await;
    let (alices, carols) = (
        session_of(&stack, "alice").await,
        session_of(&stack, "carol").await,
    );
    let one = list_alert(&stack, "bulk obs one", "2026-05-01T10:00:00Z", None).await;
    let two = list_alert(
        &stack,
        "bulk obs disp",
        "2026-05-01T11:00:00Z",
        Some("FALSE_POSITIVE"),
    )
    .await;
    let frozen = list_alert(
        &stack,
        "bulk obs frozen",
        "2026-05-01T12:00:00Z",
        Some("SIMULATED"),
    )
    .await;

    // Alert list shows bulk Add Observable only for alert:write
    let reader_list = stack
        .get("/")
        .header("cookie", cookie(&carols))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        !reader_list.contains(r#"formaction="/alerts/observables""#),
        "{reader_list}"
    );
    let writer_list = stack
        .get("/")
        .header("cookie", cookie(&alices))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(inline_free(&writer_list), "{writer_list}");
    assert!(
        writer_list.contains(
            r#"<button type="submit" formaction="/alerts/observables">Add Observable</button>"#
        ),
        "{writer_list}"
    );
    let form_start = writer_list
        .find(r#"<form id="bulk""#)
        .expect("bulk form present");
    let bulk_html = &writer_list[form_start..];
    let guard_pos = bulk_html
        .find(r#"<button type="submit" disabled hidden aria-hidden="true"></button>"#)
        .expect("disabled default submit guard prevents Enter from submitting Set Disposition");
    let set_disp_pos = bulk_html
        .find(r#"<button type="submit" class="primary">Set Disposition</button>"#)
        .expect("Set Disposition button present");
    assert!(
        guard_pos < set_disp_pos,
        "disabled submit guard must precede Set Disposition in tree order"
    );
    assert!(
        !writer_list.contains(r#"<option value="file">"#),
        "file observables must not appear in bulk Add Observable: {writer_list}"
    );

    let post_bulk = |session: &str, form: Vec<(&'static str, String)>| {
        let request = stack
            .http
            .post(format!("{}/alerts/observables", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(session))
            .form(&form);
        async move { request.send().await.expect("answered") }
    };

    // Reader gets 403
    let forbidden = post_bulk(
        &carols,
        vec![
            ("alert", one.to_string()),
            ("type", "fqdn".to_owned()),
            ("value", "bulk.example.com".to_owned()),
        ],
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Succeeding on all ticked alerts redirects back to next and restores correlation mode
    let ok = post_bulk(
        &alices,
        vec![
            ("alert", one.to_string()),
            ("alert", two.to_string()),
            ("type", "fqdn".to_owned()),
            ("value", "bulk.example.com".to_owned()),
            ("directive", "crawl".to_owned()),
            ("next", "/?f=disposition:OPEN".to_owned()),
        ],
    )
    .await;
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&ok), "/?f=disposition:OPEN");
    let mode: String = sqlx::query_scalar("SELECT analysis_mode FROM analysis.roots WHERE id = $1")
        .bind(two)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads mode");
    assert_eq!(mode, "correlation");

    // Partial failure (valid + missing + frozen) renders the summary page with escaped values
    let missing = uuid::Uuid::new_v4();
    let partial = post_bulk(
        &alices,
        vec![
            ("alert", one.to_string()),
            ("alert", missing.to_string()),
            ("alert", frozen.to_string()),
            ("type", "email_subject".to_owned()),
            ("value", "Invoice <b>#1</b>".to_owned()),
            ("next", "/".to_owned()),
        ],
    )
    .await;
    assert_eq!(partial.status(), StatusCode::OK);
    let body = partial.text().await.expect("a page");
    assert!(inline_free(&body), "{body}");
    contains_all(
        &body,
        &[
            "Invoice &#60;b&#62;#1&#60;/b&#62;",
            &one.to_string(),
            &missing.to_string(),
            &frozen.to_string(),
            "set only by ACE",
        ],
    );

    // 400 validation paths leave audit_count unchanged: empty alerts, > MAX_BULK alerts,
    // non-UUID alert id, invalid time, unknown type, invalid value, and file type.
    let audits_before_400 = stack.audit_count().await;
    let mut too_many: Vec<(&'static str, String)> = (0..=ace_service::MAX_BULK_OBSERVABLE_ALERTS)
        .map(|_| ("alert", uuid::Uuid::new_v4().to_string()))
        .collect();
    too_many.push(("type", "ipv4".to_owned()));
    too_many.push(("value", "198.51.100.1".to_owned()));
    for bad in [
        vec![
            ("type", "ipv4".to_owned()),
            ("value", "198.51.100.1".to_owned()),
        ],
        too_many,
        vec![
            ("alert", "not-a-uuid".to_owned()),
            ("type", "ipv4".to_owned()),
            ("value", "198.51.100.1".to_owned()),
        ],
        vec![
            ("alert", one.to_string()),
            ("type", "ipv4".to_owned()),
            ("value", "198.51.100.1".to_owned()),
            ("time", "not-a-time".to_owned()),
        ],
        vec![
            ("alert", one.to_string()),
            ("type", "no_such_type".to_owned()),
            ("value", "x".to_owned()),
        ],
        vec![
            ("alert", one.to_string()),
            ("type", "ipv4".to_owned()),
            ("value", "not-an-ip".to_owned()),
        ],
        vec![
            ("alert", one.to_string()),
            ("type", "file".to_owned()),
            ("value", "a".repeat(64)),
        ],
    ] {
        let resp = post_bulk(&alices, bad).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(stack.audit_count().await, audits_before_400);

    // Non-local next URLs are sanitized to "/" instead of open-redirecting.
    let external_next = post_bulk(
        &alices,
        vec![
            ("alert", one.to_string()),
            ("type", "ipv4".to_owned()),
            ("value", "198.51.100.70".to_owned()),
            ("next", "https://evil.example/phish".to_owned()),
        ],
    )
    .await;
    assert_eq!(external_next.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&external_next), "/");
}

#[test]
fn parse_utc_time_accepts_blank_rfc3339_datetime_local_and_ace3_formats() {
    use ace_gui::add_observable::parse_utc_time;
    use chrono::TimeZone;

    assert_eq!(parse_utc_time("").expect("blank"), None);
    assert_eq!(parse_utc_time("   ").expect("whitespace"), None);
    let expected = chrono::Utc
        .with_ymd_and_hms(2026, 6, 1, 12, 30, 45)
        .unwrap();
    assert_eq!(
        parse_utc_time("2026-06-01T12:30:45Z").expect("rfc3339"),
        Some(expected)
    );
    assert_eq!(
        parse_utc_time("2026-06-01T12:30:45").expect("datetime-local with seconds"),
        Some(expected)
    );
    assert_eq!(
        parse_utc_time("2026-06-01 12:30:45").expect("ace3 format"),
        Some(expected)
    );
    let no_secs = chrono::Utc.with_ymd_and_hms(2026, 6, 1, 12, 30, 0).unwrap();
    assert_eq!(
        parse_utc_time("2026-06-01T12:30").expect("datetime-local without seconds"),
        Some(no_secs)
    );
    assert_eq!(
        parse_utc_time("2026-06-01 12:30").expect("ace3 without seconds"),
        Some(no_secs)
    );
    assert!(parse_utc_time("not-a-time").is_err());
}

/// Issue #61 (R1-3): pressing Enter in `#bulk .bulk-observable` inputs runs `select.js`'s keydown
/// handler to click the Add Observable submit button instead of letting HTML implicit submission
/// trigger Set Disposition.
#[test]
fn bulk_observable_enter_submits_add_observable_not_set_disposition() {
    let select_js_path = ace_testkit::manifest_dir().join("static/select.js");
    let harness = r##"
const fs = require("fs");
const vm = require("vm");
const selectJsPath = process.argv[1];

class Element {
  constructor(opts) {
    this.tag = opts.tag;
    this.group = opts.group || null;
    this.submit = opts.submit || null;
    this.clicks = 0;
  }
  closest(sel) {
    return sel === "#bulk .bulk-observable" ? this.group : null;
  }
  matches(sel) {
    return sel === "input" && this.tag === "input";
  }
  querySelector(sel) {
    return sel === 'button[type="submit"]' ? this.submit : null;
  }
  click() {
    this.clicks += 1;
  }
}

const listeners = {};
const page = new Element({ tag: "div" });
const addSubmit = new Element({ tag: "button" });
const obsGroup = new Element({ tag: "details", submit: addSubmit });
const valueInput = new Element({ tag: "input", group: obsGroup });
const timeInput = new Element({ tag: "input", group: obsGroup });
const otherInput = new Element({ tag: "input", group: null });

const sandbox = {
  Element,
  document: {
    getElementById(id) {
      return id === "alert-page" ? page : null;
    },
    addEventListener(type, fn) {
      (listeners[type] = listeners[type] || []).push(fn);
    },
    querySelectorAll() {
      return [];
    },
  },
  setTimeout,
  CustomEvent: function () {},
};
vm.runInNewContext(fs.readFileSync(selectJsPath, "utf8"), sandbox);

function press(target, key, isComposing = false) {
  let prevented = false;
  const before = addSubmit.clicks;
  const evt = {
    key,
    isComposing,
    target,
    preventDefault() {
      prevented = true;
    },
  };
  for (const fn of listeners.keydown || []) {
    fn(evt);
  }
  return { prevented, clicked: addSubmit.clicks - before };
}

process.stdout.write(JSON.stringify({
  valueEnter: press(valueInput, "Enter"),
  timeEnter: press(timeInput, "Enter"),
  composingEnter: press(valueInput, "Enter", true),
  escape: press(valueInput, "Escape"),
  otherEnter: press(otherInput, "Enter"),
}));
"##;
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(harness)
        .arg("--")
        .arg(&select_js_path)
        .output()
        .expect("node runs in the dev container");
    assert!(
        output.status.success(),
        "node exited with {}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON from select.js harness");
    assert_eq!(
        result["valueEnter"],
        serde_json::json!({"prevented": true, "clicked": 1}),
        "{result}"
    );
    assert_eq!(
        result["timeEnter"],
        serde_json::json!({"prevented": true, "clicked": 1}),
        "{result}"
    );
    assert_eq!(
        result["composingEnter"],
        serde_json::json!({"prevented": false, "clicked": 0}),
        "{result}"
    );
    assert_eq!(
        result["escape"],
        serde_json::json!({"prevented": false, "clicked": 0}),
        "{result}"
    );
    assert_eq!(
        result["otherEnter"],
        serde_json::json!({"prevented": false, "clicked": 0}),
        "{result}"
    );
}
