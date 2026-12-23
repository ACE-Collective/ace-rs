use crate::common::*;

/// The data health pages and the JSON routes their scripts call, through the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_data_health_pages_need_signature_read_and_their_api_answers_json() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    const API: &str = "/signatures/data-health/api";

    let page = stack
        .get("/signatures/data-health")
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&page), "/login?next=%2Fsignatures%2Fdata-health");
    let api = stack
        .get(&format!("{API}/dashboard"))
        .send()
        .await
        .expect("answered");
    assert_eq!(
        api.status(),
        StatusCode::UNAUTHORIZED,
        "no redirect for a script"
    );

    let session = session_of(&stack, "alice").await;
    let get = async |path: String| {
        let answer = stack
            .get(&path)
            .header("cookie", cookie(&session))
            .send()
            .await;
        answer.expect("answered")
    };
    for path in ["/signatures/data-health", "/signatures/telemetry"] {
        assert_eq!(
            get(path.to_owned()).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for path in [
        format!("{API}/dashboard"),
        "/signatures/telemetry/api/sources".to_owned(),
    ] {
        let refused = get(path.clone()).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
        let body: serde_json::Value = refused.json().await.expect("JSON");
        assert!(
            body["error"]
                .as_str()
                .expect("why")
                .contains("signature:read"),
            "{body}"
        );
    }

    grant_to(&stack, &alice, "signature", "read").await;
    let hub = get("/signatures".to_owned())
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        hub.contains(r#"<a href="/signatures/data-health"><b>Data Health</b>"#),
        "{hub}"
    );
    assert!(
        hub.contains(r#"<a href="/signatures/telemetry"><b>Telemetry</b>"#),
        "{hub}"
    );
    for (path, scripts) in [
        (
            "/signatures/data-health",
            ["dh_common", "dh_charts", "data_health"],
        ),
        (
            "/signatures/telemetry",
            ["dh_common", "sort_filter_table", "telemetry"],
        ),
    ] {
        let page = get(path.to_owned()).await;
        assert_eq!(page.status(), StatusCode::OK, "{path}");
        let html = page.text().await.expect("a page");
        assert!(inline_free(&html), "{html}");
        assert!(html.contains(r#"href="/static/data_health."#), "{html}");
        for stem in scripts {
            let start = html
                .find(&format!("/static/{stem}."))
                .unwrap_or_else(|| panic!("{stem}: {html}"));
            let asset = &html[start..start + html[start..].find('"').expect("quoted")];
            assert_eq!(
                get(asset.to_owned()).await.status(),
                StatusCode::OK,
                "{asset}"
            );
        }
    }

    let dashboard = get(format!("{API}/dashboard")).await;
    assert_eq!(dashboard.status(), StatusCode::OK);
    let dashboard: serde_json::Value = dashboard.json().await.expect("JSON");
    assert_eq!(dashboard["findings"]["open"], serde_json::json!([]));
    assert_eq!(
        get(format!("{API}/sources")).await.status(),
        StatusCode::NOT_FOUND
    );
    let fields = get("/signatures/telemetry/api/fields?q=user".to_owned()).await;
    assert_eq!(fields.status(), StatusCode::OK);

    // a post passes the same-origin check before anything is read
    let verify = |origin: String| {
        stack
            .http
            .post(format!("{}{API}/verifications", stack.url))
            .header("cookie", cookie(&session))
            .header("origin", origin)
            .json(&serde_json::json!({"kind": "source", "target": "be:none"}))
            .send()
    };
    let foreign = verify("https://elsewhere.example".to_owned())
        .await
        .expect("answered");
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let own = verify(stack.url.clone()).await.expect("answered");
    assert_eq!(own.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = own.json().await.expect("JSON");
    assert_eq!(
        body["error"],
        "be:none is not a source the last check sampled"
    );
}
