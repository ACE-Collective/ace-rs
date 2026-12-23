use crate::common::*;

/// Data health's tables as the `data-health` process leaves them: one open finding with a hunt, one
/// parser change with its diff, and one source's measurement.
async fn seed(stack: &Stack) {
    let pool = stack.test_db.db().pool();
    sqlx::query("INSERT INTO data_health.findings (id, source_id, status, finding) VALUES ('f1', 'be:one', 'open', $1)")
        .bind(json!({
            "id": "f1", "source_id": "be:one", "rule": "hunt_field_missing", "severity": "warning", "score": 1,
            "message": "gone", "hunts": ["A hunt"], "hunt_count": 1,
            "hunt_refs": [{"name": "A hunt", "uuid": "dddddddd-1111-4111-8111-dddddddddddd", "path": "h.yaml"}],
            "fields": ["user.name"], "status": "open", "first_seen": "2026-01-01T00:00:00Z",
        }))
        .execute(pool)
        .await
        .expect("a finding");
    sqlx::query(
        "INSERT INTO data_health.parser_changes (id, platform, detected_at, change) VALUES ('c1', 'p', now(), $1)",
    )
    .bind(json!({
        "kind": "updated", "platform": "p", "id": "c1", "parser": "web", "severity": "info",
        "diff": "--- a\n+++ b\n+x\n",
    }))
    .execute(pool)
    .await
    .expect("a change");
    sqlx::query("INSERT INTO data_health.sources (source_id, backend, kind) VALUES ('be:one', 'be', 'source')")
        .execute(pool)
        .await
        .expect("a source");
    let profile: i64 = sqlx::query_scalar(
        "INSERT INTO data_health.profiles (source_id, origin, taken_at, sample_count)
         VALUES ('be:one', 'check', now(), 100) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .expect("a measurement");
    sqlx::query("INSERT INTO data_health.fields (profile_id, name, populated) VALUES ($1, 'user.name', 0.5)")
        .bind(profile)
        .execute(pool)
        .await
        .expect("a field");
}

async fn report(stack: &Stack) {
    sqlx::query("INSERT INTO data_health.documents (key, value) VALUES ('health_report', $1)")
        .bind(json!({
            "checked_at": "2026-01-01T00:00:00Z", "summary": {"healthy": 1}, "alerts": {},
            "sources": [{"source_id": "be:one", "backend": "be", "status": "healthy", "findings": []}],
            "senders": {"checked_at": "2026-01-01T00:00:00Z", "summary": {}, "feeds": []},
        }))
        .execute(stack.test_db.db().pool())
        .await
        .expect("a report");
}

/// `/api/data-health/v1` and its telemetry on the AI investigation API, with each documented status
/// that the credential sweeps don't reach.
pub(crate) async fn data_health(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let token = key(stack, &["signature:read", "alert:write"]).await;
    let k = Some(token.as_str());
    let nothing = || Send::Nothing;

    for (route, path) in [(DH_SOURCES, DH_SOURCES), (DH_SENDERS, DH_SENDERS)] {
        client
            .json(M::GET, route, path, k, nothing(), S::NOT_FOUND)
            .await;
    }
    seed(stack).await;
    report(stack).await;

    let dashboard = client
        .json(M::GET, DH_DASHBOARD, DH_DASHBOARD, k, nothing(), S::OK)
        .await;
    assert_eq!(dashboard["findings"]["open"][0]["id"], "f1");
    assert_eq!(dashboard["parser_changes"][0]["has_diff"], true);
    assert_eq!(dashboard["parser_changes"][0].get("diff"), None);
    let sources = client
        .json(M::GET, DH_SOURCES, DH_SOURCES, k, nothing(), S::OK)
        .await;
    assert_eq!(sources["sources"][0]["source_id"], "be:one");
    client
        .json(M::GET, DH_SENDERS, DH_SENDERS, k, nothing(), S::OK)
        .await;
    client
        .json(M::GET, DH_HISTORY, DH_HISTORY, k, nothing(), S::OK)
        .await;

    let diff = client
        .call(
            M::GET,
            DH_DIFF,
            &DH_DIFF.replace("{id}", "c1"),
            k,
            nothing(),
        )
        .await;
    assert_eq!(diff.status(), S::OK);
    assert!(
        diff.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert!(diff.text().await.expect("a diff").contains("+x"));
    client
        .json(
            M::GET,
            DH_DIFF,
            &DH_DIFF.replace("{id}", "none"),
            k,
            nothing(),
            S::NOT_FOUND,
        )
        .await;

    let verify = |body: Value| Send::Json(body);
    let asked = verify(json!({"kind": "source", "target": "be:one"}));
    let queued = client
        .json(
            M::POST,
            DH_VERIFICATIONS,
            DH_VERIFICATIONS,
            k,
            asked,
            S::ACCEPTED,
        )
        .await;
    assert_eq!(queued["status"], "queued");
    let again = verify(json!({"kind": "source", "target": "be:one"}));
    let same = client
        .json(
            M::POST,
            DH_VERIFICATIONS,
            DH_VERIFICATIONS,
            k,
            again,
            S::ACCEPTED,
        )
        .await;
    assert_eq!(same["id"], queued["id"], "one open check a target");
    for (body, status) in [
        (json!({"kind": "parser", "target": "p/web"}), S::ACCEPTED),
        (json!({"kind": "parser", "target": "p/none"}), S::NOT_FOUND),
        (json!({"kind": "other", "target": "p/web"}), S::BAD_REQUEST),
    ] {
        client
            .json(
                M::POST,
                DH_VERIFICATIONS,
                DH_VERIFICATIONS,
                k,
                verify(body),
                status,
            )
            .await;
    }
    client
        .json(
            M::POST,
            DH_VERIFICATIONS,
            DH_VERIFICATIONS,
            k,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let one = DH_VERIFICATION.replace("{id}", queued["id"].as_str().expect("an id"));
    client
        .json(M::GET, DH_VERIFICATION, &one, k, nothing(), S::OK)
        .await;
    for (id, status) in [
        ("x".to_owned(), S::BAD_REQUEST),
        (Uuid::new_v4().to_string(), S::NOT_FOUND),
    ] {
        client
            .json(
                M::GET,
                DH_VERIFICATION,
                &DH_VERIFICATION.replace("{id}", &id),
                k,
                nothing(),
                status,
            )
            .await;
    }

    let send = |problem: &str| {
        Send::Json(json!({"kind": "finding", "problem_id": problem,
                          "hunt_uuid": "dddddddd-1111-4111-8111-dddddddddddd"}))
    };
    let sent = client
        .json(M::POST, DH_TUNING, DH_TUNING, k, send("f1"), S::CREATED)
        .await;
    assert_eq!(
        (&sent["created"], &sent["hunt"]),
        (&json!(true), &json!("A hunt"))
    );
    client
        .json(M::POST, DH_TUNING, DH_TUNING, k, send("none"), S::NOT_FOUND)
        .await;
    client
        .json(M::POST, DH_TUNING, DH_TUNING, k, send(""), S::BAD_REQUEST)
        .await;
    client
        .json(
            M::POST,
            DH_TUNING,
            DH_TUNING,
            k,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;

    let ai = key(stack, &["ai:data_health"]).await;
    for (routes, token) in [
        (
            [DH_TELEMETRY, DH_SOURCE, DH_FIELD_HISTORY, DH_FIELDS],
            token.as_str(),
        ),
        (
            [
                AI_DH_SOURCES,
                AI_DH_SOURCE,
                AI_DH_FIELD_HISTORY,
                AI_DH_FIELDS,
            ],
            ai.as_str(),
        ),
    ] {
        telemetry(client, routes, token).await;
    }
    let recorded: Vec<(String, Value)> =
        sqlx::query_as("SELECT target_id, details FROM service.audit WHERE target_kind = 'data_health_telemetry' ORDER BY id")
            .fetch_all(stack.test_db.db().pool())
            .await
            .expect("audit rows");
    assert_eq!(
        recorded[0],
        (
            "sources".to_owned(),
            json!({"event": "telemetry_sources", "status": 200, "result_count": 1})
        )
    );
    assert!(
        recorded
            .iter()
            .any(|(target, details)| target == "be:none" && details["status"] == 404),
        "a source that isn't there is recorded too: {recorded:?}"
    );
}

/// The four telemetry routes of one API: the listing, one source, a field's history and the search.
async fn telemetry(client: &mut Client<'_>, routes: [&str; 4], token: &str) {
    use StatusCode as S;
    let [list, source, history, fields] = routes;
    for (route, query, status) in [
        (list, "", S::OK),
        (list, "?kind=bogus", S::BAD_REQUEST),
        (source, "?source_id=be:one", S::OK),
        (source, "", S::BAD_REQUEST),
        (source, "?source_id=be:none", S::NOT_FOUND),
        (history, "?source_id=be:one&name=user.name", S::OK),
        (history, "?source_id=be:one", S::BAD_REQUEST),
        (history, "?source_id=be:none&name=x", S::NOT_FOUND),
        (fields, "?q=user", S::OK),
        (fields, "?q=u", S::BAD_REQUEST),
    ] {
        let answer = client
            .json(
                Method::GET,
                route,
                &format!("{route}{query}"),
                Some(token),
                Send::Nothing,
                status,
            )
            .await;
        if status == S::OK && route == source {
            assert_eq!(answer["fields"][0]["name"], "user.name");
        }
    }
}
