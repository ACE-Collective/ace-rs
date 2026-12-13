use crate::common::*;

/// The users router's administration: users, groups, grants, the catalog and keys.
pub(crate) async fn manages_users(client: &mut Client<'_>, token: &str) {
    use Method as M;
    use StatusCode as S;
    let t = Some(token);
    let missing = Uuid::from_u128(0xBAD);
    let json = Send::Json;

    // users
    let rows = audit_count(client.stack).await;
    let made = client
        .json(
            M::POST,
            USERS,
            USERS,
            t,
            json(json!({
                "username": "Analyst",
                "password": PASSWORD,
                "display_name": "An Analyst",
                "email": "analyst@example.com",
                "timezone": "Europe/London",
                "queue": "triage",
            })),
            S::CREATED,
        )
        .await;
    let analyst = id_of(&made);
    assert_eq!(audit_count(client.stack).await, rows + 1, "the user's row");
    for bad in [
        json!({"username": "weak", "password": "short"}),
        json!({"username": "no spaces", "password": PASSWORD}),
        json!({"username": "zoned", "password": PASSWORD, "timezone": "Mars/Olympus"}),
        json!({"username": "queued", "password": PASSWORD, "queue": "   "}),
        json!({"username": "extra", "password": PASSWORD, "admin": true}),
        json!({"password": PASSWORD}),
    ] {
        client
            .json(M::POST, USERS, USERS, t, json(bad), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::POST,
            USERS,
            USERS,
            t,
            json(json!({"username": "analyst", "password": PASSWORD})),
            S::CONFLICT,
        )
        .await;
    client
        .json(M::POST, USERS, USERS, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;

    let listed = client
        .json(M::GET, USERS, USERS, t, Send::Nothing, S::OK)
        .await;
    let names: Vec<&str> = listed
        .as_array()
        .expect("users")
        .iter()
        .map(|user| user["username"].as_str().expect("a name"))
        .collect();
    assert!(names.contains(&"analyst"), "{names:?}");
    client
        .json(
            M::GET,
            USERS,
            &format!("{USERS}?include_disabled=maybe"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    let one = at(USER, analyst, "");
    let detail = client
        .json(M::GET, USER, &one, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(detail["user"]["username"], "analyst");
    assert_eq!(detail["user"]["display_name"], "An Analyst");
    assert_eq!(detail["user"]["timezone"], "Europe/London");
    assert_eq!(
        detail["user"]["queue"], "triage",
        "the default queue (PLAN.md 7.13)"
    );
    assert!(detail["user"].get("password_hash").is_none());
    client
        .json(
            M::GET,
            USER,
            &at(USER, "nope", ""),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::GET,
            USER,
            &at(USER, missing, ""),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    let changed = client
        .json(
            M::PATCH,
            USER,
            &one,
            t,
            json(json!({"timezone": "Asia/Tokyo"})),
            S::OK,
        )
        .await;
    assert_eq!(changed, json!({"changed": true}));
    let again = client
        .json(
            M::PATCH,
            USER,
            &one,
            t,
            json(json!({"timezone": "Asia/Tokyo"})),
            S::OK,
        )
        .await;
    assert_eq!(again, json!({"changed": false}));
    client
        .json(
            M::PATCH,
            USER,
            &one,
            t,
            json(json!({"email": "nope"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PATCH,
            USER,
            &at(USER, missing, ""),
            t,
            json(json!({"timezone": "UTC"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::PATCH, USER, &one, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;

    let enabled = at(ENABLED, analyst, "");
    let off = client
        .json(
            M::PUT,
            ENABLED,
            &enabled,
            t,
            json(json!({"enabled": false})),
            S::OK,
        )
        .await;
    assert_eq!(off, json!({"changed": true}));
    client
        .json(
            M::PUT,
            ENABLED,
            &enabled,
            t,
            json(json!({"enabled": true})),
            S::OK,
        )
        .await;
    client
        .json(
            M::PUT,
            ENABLED,
            &enabled,
            t,
            json(json!({"enabled": "no"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            ENABLED,
            &at(ENABLED, missing, ""),
            t,
            json(json!({"enabled": true})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::PUT,
            ENABLED,
            &enabled,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;

    let reset = at(RESET, analyst, "");
    let response = client
        .call(
            M::PUT,
            RESET,
            &reset,
            t,
            json(json!({"password": OTHER_PASSWORD})),
        )
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    client
        .stack
        .service
        .login("analyst", Password::new(OTHER_PASSWORD), None)
        .await
        .expect("the new password works");
    client
        .json(
            M::PUT,
            RESET,
            &reset,
            t,
            json(json!({"password": "short"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            RESET,
            &at(RESET, missing, ""),
            t,
            json(json!({"password": PASSWORD})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::PUT, RESET, &reset, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;

    // groups, members and grants
    let triage = id_of(
        &client
            .json(
                M::POST,
                GROUPS,
                GROUPS,
                t,
                json(json!({"name": "triage"})),
                S::CREATED,
            )
            .await,
    );
    client
        .json(
            M::POST,
            GROUPS,
            GROUPS,
            t,
            json(json!({"name": "triage"})),
            S::CONFLICT,
        )
        .await;
    client
        .json(
            M::POST,
            GROUPS,
            GROUPS,
            t,
            json(json!({"name": " "})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::POST,
            GROUPS,
            GROUPS,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let member = at(MEMBER, triage, analyst);
    for _ in 0..2 {
        let response = client.call(M::PUT, MEMBER, &member, t, Send::Nothing).await;
        assert_eq!(
            response.status(),
            S::NO_CONTENT,
            "putting a member in twice"
        );
    }
    client
        .json(
            M::PUT,
            MEMBER,
            &at(MEMBER, missing, analyst),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::PUT,
            MEMBER,
            &at(MEMBER, triage, "nope"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let to_triage = |effect: &str| {
        json!({
            "holder": {"kind": "group", "id": triage},
            "major": "Alert",
            "minor": "READ",
            "effect": effect,
        })
    };
    let granted = client
        .json(M::POST, GRANTS, GRANTS, t, json(to_triage("allow")), S::OK)
        .await;
    assert_eq!(granted, json!({"changed": true}));
    for bad in [
        json!({"holder": {"kind": "group", "id": triage}, "major": "alert:x", "minor": "read", "effect": "allow"}),
        json!({"holder": {"kind": "component", "id": triage}, "major": "alert", "minor": "read", "effect": "allow"}),
        json!({"holder": {"kind": "group", "id": triage}, "major": "alert", "minor": "read", "effect": "maybe"}),
    ] {
        client
            .json(M::POST, GRANTS, GRANTS, t, json(bad), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::POST,
            GRANTS,
            GRANTS,
            t,
            json(json!({
                "holder": {"kind": "user", "id": missing},
                "major": "alert",
                "minor": "read",
                "effect": "allow",
            })),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::POST,
            GRANTS,
            GRANTS,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let detail = client
        .json(M::GET, USER, &one, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(detail["groups"][0]["name"], "triage");
    assert_eq!(detail["groups"][0]["members"], json!([analyst]));
    assert_eq!(detail["groups"][0]["grants"][0]["major"], "alert");
    assert_eq!(detail["groups"][0]["grants"][0]["minor"], "read");
    let groups = client
        .json(M::GET, GROUPS, GROUPS, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(groups.as_array().expect("groups").len(), 1);

    // keys: one for the analyst, which holds what both it and the analyst hold
    let catalog = client
        .json(M::GET, CATALOG, CATALOG, t, Send::Nothing, S::OK)
        .await;
    assert!(
        catalog
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["major"] == "user" && entry["minor"] == "self"),
        "{catalog}"
    );
    let mut body = scope_body("analyst's", &[("alert", "read"), ("observable", "read")]);
    body["owner"] = json!(analyst);
    let response = client.call(M::POST, KEYS, KEYS, t, json(body)).await;
    assert_eq!(response.status(), S::CREATED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let made: Value = response.json().await.expect("a key");
    let (analysts_key, analysts_token) = (
        id_of(&made),
        made["token"].as_str().expect("a token").to_owned(),
    );
    let reads = client
        .stack
        .http
        .get(format!("{}{LIST}", client.stack.url))
        .bearer_auth(&analysts_token)
        .send()
        .await
        .expect("answered");
    assert_eq!(
        reads.status(),
        200,
        "the analyst reads alerts through triage"
    );
    let looks = client
        .stack
        .http
        .post(format!("{}{LOOKUP}", client.stack.url))
        .bearer_auth(&analysts_token)
        .json(&json!({"observables": [{"type": "fqdn", "value": "a.example"}]}))
        .send()
        .await
        .expect("answered");
    assert_eq!(
        looks.status(),
        403,
        "the analyst doesn't hold observable:read"
    );
    let mut no_owner = scope_body("orphan", &[("alert", "read")]);
    no_owner["owner"] = json!(missing);
    client
        .json(M::POST, KEYS, KEYS, t, json(no_owner), S::NOT_FOUND)
        .await;
    for bad in [
        scope_body("selfish", &[("user", "self")]),
        scope_body(" ", &[("alert", "read")]),
        json!({"name": "x"}),
    ] {
        client
            .json(M::POST, KEYS, KEYS, t, json(bad), S::BAD_REQUEST)
            .await;
    }
    client
        .json(M::POST, KEYS, KEYS, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;
    let theirs = client
        .json(
            M::GET,
            KEYS,
            &format!("{KEYS}?owner={analyst}"),
            t,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(theirs.as_array().expect("keys").len(), 1);
    assert_eq!(theirs[0]["name"], "analyst's");
    assert_eq!(theirs[0]["owner"], json!(analyst));
    assert_eq!(theirs[0]["grants"].as_array().expect("grants").len(), 2);
    assert!(theirs[0].get("token").is_none());
    client
        .json(
            M::GET,
            KEYS,
            &format!("{KEYS}?owner=nope"),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;

    let key = at(KEY, analysts_key, "");
    let rescoped = client
        .json(
            M::PUT,
            KEY,
            &key,
            t,
            json(scope_body("analyst's", &[("observable", "read")])),
            S::OK,
        )
        .await;
    assert_eq!(rescoped, json!({"changed": true}));
    let reads = client
        .stack
        .http
        .get(format!("{}{LIST}", client.stack.url))
        .bearer_auth(&analysts_token)
        .send()
        .await
        .expect("answered");
    assert_eq!(reads.status(), 403, "the same token, with its new scope");
    client
        .json(
            M::PUT,
            KEY,
            &key,
            t,
            json(scope_body("analyst's", &[("bad:part", "read")])),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            KEY,
            &at(KEY, missing, ""),
            t,
            json(scope_body("x", &[])),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::PUT, KEY, &key, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;

    // revoking
    let revoked = client
        .json(M::POST, REVOKE, REVOKE, t, json(to_triage("allow")), S::OK)
        .await;
    assert_eq!(revoked, json!({"changed": true}));
    client
        .json(
            M::POST,
            REVOKE,
            REVOKE,
            t,
            json(
                json!({"holder": {"kind": "group"}, "major": "a", "minor": "b", "effect": "allow"}),
            ),
            S::BAD_REQUEST,
        )
        .await;
    // nor can it take its own user:write, or deny it to itself
    let Ok(Actor::ApiKey { id: me, .. }) = client.stack.service.authenticate_api_key(token).await
    else {
        panic!("the admin's key");
    };
    for effect in ["allow", "deny"] {
        let path = if effect == "allow" { REVOKE } else { GRANTS };
        let refused = client
            .json(
                M::POST,
                path,
                path,
                t,
                json(json!({
                    "holder": {"kind": "api_key", "id": me.0},
                    "major": "user",
                    "minor": "write",
                    "effect": effect,
                })),
                S::BAD_REQUEST,
            )
            .await;
        assert!(
            refused["error"]
                .as_str()
                .is_some_and(|error| error.contains("would take user:write from you")),
            "{refused}"
        );
    }
    client
        .json(
            M::POST,
            REVOKE,
            REVOKE,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let response = client.call(M::DELETE, KEY, &key, t, Send::Nothing).await;
    assert_eq!(response.status(), S::NO_CONTENT);
    client
        .json(M::DELETE, KEY, &key, t, Send::Nothing, S::NOT_FOUND)
        .await;
    client
        .json(
            M::DELETE,
            KEY,
            &at(KEY, "nope", ""),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let response = client
        .call(M::DELETE, MEMBER, &member, t, Send::Nothing)
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    client
        .json(M::DELETE, MEMBER, &member, t, Send::Nothing, S::NOT_FOUND)
        .await;
    client
        .json(
            M::DELETE,
            MEMBER,
            &at(MEMBER, "nope", analyst),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let group = at(GROUP, triage, "");
    let response = client
        .call(M::DELETE, GROUP, &group, t, Send::Nothing)
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    client
        .json(M::DELETE, GROUP, &group, t, Send::Nothing, S::NOT_FOUND)
        .await;
    client
        .json(
            M::DELETE,
            GROUP,
            &at(GROUP, "nope", ""),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
}

/// The caller's own account, password and keys, as a GUI session.
pub(crate) async fn serves_me(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let me = stack
        .service
        .create_user(
            &bootstrap(),
            &Username::new("me").expect("a name"),
            Password::new(PASSWORD),
            &Profile::default(),
        )
        .await
        .expect("makes a user");
    for grant in ["user:self", "alert:read"] {
        let (major, minor) = grant.split_once(':').expect("a grant");
        stack
            .service
            .grant(
                &bootstrap(),
                &Holder::User(me),
                &PermissionPattern::new(major, minor).expect("a pattern"),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
    let session = stack
        .service
        .login("me", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let token = session.token.expose().to_owned();
    let t = Some(token.as_str());

    let mine = client.json(M::GET, ME, ME, t, Send::Nothing, S::OK).await;
    assert_eq!(mine["id"], json!(me.0));
    assert_eq!(mine["username"], "me");
    let changed = client
        .json(
            M::PATCH,
            ME,
            ME,
            t,
            json(json!({"display_name": "Me", "timezone": "Europe/Paris", "queue": "mine"})),
            S::OK,
        )
        .await;
    assert_eq!(changed["display_name"], "Me");
    assert_eq!(changed["timezone"], "Europe/Paris");
    assert_eq!(changed["queue"], "mine");
    client
        .json(
            M::PATCH,
            ME,
            ME,
            t,
            json(json!({"email": "me@example.com"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(M::PATCH, ME, ME, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;
    // a session's write from another site is refused
    let refused = stack
        .http
        .patch(format!("{}{ME}", stack.url))
        .header("cookie", format!("ace_rs_session={token}"))
        .header("origin", "https://evil.example")
        .json(&json!({"display_name": "Evil"}))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), 403);

    let made = client
        .json(
            M::POST,
            MY_KEYS,
            MY_KEYS,
            t,
            json(scope_body("mine", &[("alert", "read")])),
            S::CREATED,
        )
        .await;
    let key = id_of(&made);
    for bad in [
        scope_body("mine", &[("alert", "*")]),
        scope_body("mine", &[]),
        scope_body("mine", &[("nothing", "here")]),
    ] {
        client
            .json(M::POST, MY_KEYS, MY_KEYS, t, json(bad), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::POST,
            MY_KEYS,
            MY_KEYS,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let listed = client
        .json(M::GET, MY_KEYS, MY_KEYS, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed.as_array().expect("keys").len(), 1);
    assert_eq!(listed[0]["owner"], json!(me.0));

    let one = at(MY_KEY, key, "");
    let renamed = client
        .json(
            M::PUT,
            MY_KEY,
            &one,
            t,
            json(scope_body("renamed", &[("alert", "read")])),
            S::OK,
        )
        .await;
    assert_eq!(renamed, json!({"changed": true}));
    client
        .json(
            M::PUT,
            MY_KEY,
            &one,
            t,
            json(scope_body("x", &[])),
            S::BAD_REQUEST,
        )
        .await;
    // another user's key is no key of mine
    let theirs = stack
        .service
        .create_api_key(&bootstrap(), "theirs", None, &[])
        .await
        .expect("makes a key");
    client
        .json(
            M::PUT,
            MY_KEY,
            &at(MY_KEY, theirs.id.0, ""),
            t,
            json(scope_body("mine now", &[("alert", "read")])),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::PUT, MY_KEY, &one, t, too_large(), S::PAYLOAD_TOO_LARGE)
        .await;
    client
        .json(
            M::DELETE,
            MY_KEY,
            &at(MY_KEY, theirs.id.0, ""),
            t,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            MY_KEY,
            &at(MY_KEY, "nope", ""),
            t,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let response = client.call(M::DELETE, MY_KEY, &one, t, Send::Nothing).await;
    assert_eq!(response.status(), S::NO_CONTENT);

    // the password, last, since a change ends the session
    client
        .json(
            M::PUT,
            MY_PASSWORD,
            MY_PASSWORD,
            t,
            json(json!({"current": PASSWORD, "new": "short"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            MY_PASSWORD,
            MY_PASSWORD,
            t,
            json(json!({"current": OTHER_PASSWORD, "new": OTHER_PASSWORD})),
            S::UNAUTHORIZED,
        )
        .await;
    client
        .json(
            M::PUT,
            MY_PASSWORD,
            MY_PASSWORD,
            t,
            too_large(),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    let response = client
        .call(
            M::PUT,
            MY_PASSWORD,
            MY_PASSWORD,
            t,
            json(json!({"current": PASSWORD, "new": OTHER_PASSWORD})),
        )
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    let cleared = response.headers()["set-cookie"].to_str().expect("text");
    assert!(
        cleared.starts_with("ace_rs_session=;") && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    client
        .json(M::GET, ME, ME, t, Send::Nothing, S::UNAUTHORIZED)
        .await;
}

/// ace3's `observable_comments` router: a comment on a type and value, listed for it from any alert,
/// written by a person, and changed or deleted only by its author. Its text comes back as sent.
pub(crate) async fn comments(client: &mut Client<'_>, file_alert: Uuid, file_bytes: &[u8]) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let grants = ["observable:read", "observable:write"];
    let (alice, alices) = session_of(stack, "commenter", &grants).await;
    let (_, bobs) = session_of(stack, "other-commenter", &grants).await;
    let (a, b) = (Some(alices.as_str()), Some(bobs.as_str()));
    let ownerless = key(stack, &["observable:write"]).await;
    let reader = bootstrap_reader(stack).await;
    let rows = audit_count(stack).await;

    let text = "<script>alert(1)</script>\r\n../../etc/passwd \u{FFFD}";
    let sha256 = sha256_hex(file_bytes);
    let added = client
        .json(
            M::POST,
            COMMENTS,
            COMMENTS,
            a,
            json(json!({"type": "file", "value": sha256.to_uppercase(), "comment": text})),
            S::CREATED,
        )
        .await;
    assert_eq!(added["type"], "file");
    assert_eq!(added["value"], sha256, "matched as the lookup matches");
    // as it was sent, its line breaks normalized (ace3 130b9e3c)
    assert_eq!(
        added["comment"],
        "<script>alert(1)</script>\n../../etc/passwd \u{FFFD}"
    );
    assert_eq!(added["author"]["id"], json!(alice));
    assert_eq!(added["author"]["username"], "commenter");
    assert_eq!(added["created_by"]["kind"], "user");
    assert_eq!(added["edited_at"], Value::Null);
    let id = added["id"].as_i64().expect("an id");
    assert_eq!(audit_count(stack).await, rows + 1);

    // listed for the file, which the submitted alert holds, and in that alert's comments
    let list = format!("{COMMENTS}?type=file&value={sha256}");
    let listed = client
        .json(M::GET, COMMENTS, &list, b, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed, json!({"comments": [added.clone()]}));
    let in_alert = stack
        .service
        .alert_observable_comments(&reader, file_alert)
        .await
        .expect("reads");
    assert_eq!(in_alert.len(), 1);
    assert_eq!(in_alert[0].id, id);
    for bad in [
        format!("{COMMENTS}?type=no_such_type&value=x"),
        format!("{COMMENTS}?type=fqdn"),
    ] {
        client
            .json(M::GET, COMMENTS, &bad, a, Send::Nothing, S::BAD_REQUEST)
            .await;
    }

    // the author edits it; another user can't, and a key with no owner can't write one
    let one = at(COMMENT, id, "");
    let edited = client
        .json(
            M::PATCH,
            COMMENT,
            &one,
            a,
            json(json!({"comment": "the dropper"})),
            S::OK,
        )
        .await;
    assert_eq!(edited["comment"], "the dropper");
    assert!(edited["edited_at"].is_string(), "{edited}");
    let error = client
        .json(
            M::PATCH,
            COMMENT,
            &one,
            b,
            json(json!({"comment": "mine now"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(
        error["error"],
        "only a comment's author can change or delete it"
    );
    client
        .json(M::DELETE, COMMENT, &one, b, Send::Nothing, S::FORBIDDEN)
        .await;
    let error = client
        .json(
            M::POST,
            COMMENTS,
            COMMENTS,
            Some(&ownerless),
            json(json!({"type": "fqdn", "value": "a.example", "comment": "x"})),
            S::FORBIDDEN,
        )
        .await;
    assert!(
        error["error"]
            .as_str()
            .is_some_and(|e| e.starts_with("a comment is a person's")),
        "{error}"
    );

    // what isn't taken
    for body in [
        json!({"type": "fqdn", "value": "a.example", "comment": "  "}),
        json!({"type": "fqdn", "value": "a.example", "comment": "x".repeat(16385)}),
        json!({"type": "no_such_type", "value": "a.example", "comment": "x"}),
        json!({"type": "fqdn", "value": "a.example"}),
    ] {
        client
            .json(M::POST, COMMENTS, COMMENTS, a, json(body), S::BAD_REQUEST)
            .await;
    }
    client
        .json(
            M::PATCH,
            COMMENT,
            &one,
            a,
            json(json!({"comment": ""})),
            S::BAD_REQUEST,
        )
        .await;
    for route in [COMMENTS, COMMENT] {
        let method = if route == COMMENTS { M::POST } else { M::PATCH };
        let path = at(route, id, "");
        let response = client.call(method, route, &path, a, too_large()).await;
        assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE, "{route}");
    }
    let not_an_id = at(COMMENT, "x", "");
    client
        .json(
            M::PATCH,
            COMMENT,
            &not_an_id,
            a,
            json(json!({"comment": "x"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::DELETE,
            COMMENT,
            &not_an_id,
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(
        audit_count(stack).await,
        rows + 2,
        "only the add and the edit"
    );

    // the author deletes it, and then it isn't there
    let response = client
        .call(M::DELETE, COMMENT, &one, a, Send::Nothing)
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    assert_eq!(audit_count(stack).await, rows + 3);
    let listed = client
        .json(M::GET, COMMENTS, &list, b, Send::Nothing, S::OK)
        .await;
    assert_eq!(listed, json!({"comments": []}));
    client
        .json(
            M::PATCH,
            COMMENT,
            &one,
            a,
            json(json!({"comment": "x"})),
            S::NOT_FOUND,
        )
        .await;
    client
        .json(M::DELETE, COMMENT, &one, a, Send::Nothing, S::NOT_FOUND)
        .await;
}

/// Alert comments (PLAN.md 5.15): ace3's `TestUpdateAlertComment` (its author edits one, another user
/// can't, one on another alert or none at all is 404, an id that isn't one is 400, an empty comment is
/// refused) and `test_list.py`'s `test_comments_oldest_first` and
/// `test_csv_puts_each_comment_on_its_own_line`: the list's rows and its exports carry them, and a
/// disposition takes one.
pub(crate) async fn alert_comments(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let grants = ["alert:read", "alert:write"];
    let (alice, alices) = session_of(stack, "alert-commenter", &grants).await;
    let (_, bobs) = session_of(stack, "other-alert-commenter", &grants).await;
    let (a, b) = (Some(alices.as_str()), Some(bobs.as_str()));
    let alice_actor = Actor::User {
        id: ace_service::UserId(alice),
        name: "alert-commenter".to_owned(),
    };
    let commented = alert(stack, "commented on", &[]).await;
    let quiet = alert(stack, "not commented on", &[]).await;
    for text in ["first", "second, with a comma"] {
        stack
            .service
            .add_alert_comment(&alice_actor, &[commented], text)
            .await
            .expect("comments");
    }
    let one = ONE.replace("{id}", &commented.to_string());
    let read = client
        .json(M::GET, ONE, &one, a, Send::Nothing, S::OK)
        .await;
    let comments = &read["alert"]["comments"];
    assert_eq!(comments[0]["comment"], "first");
    assert_eq!(comments[1]["comment"], "second, with a comma");
    assert_eq!(comments[0]["author"]["id"], json!(alice));
    assert_eq!(comments[0]["author_name"], "alert-commenter");
    assert_eq!(comments[0]["created_by"]["kind"], "user");
    assert_eq!(comments[0]["edited_at"], Value::Null);
    let id = comments[0]["id"].as_i64().expect("an id");
    let quiet_one = ONE.replace("{id}", &quiet.to_string());
    let read = client
        .json(M::GET, ONE, &quiet_one, a, Send::Nothing, S::OK)
        .await;
    assert_eq!(read["alert"]["comments"], json!([]));
    let (status, _, csv) = client
        .text(
            ALERT_CSV,
            &format!("{ALERT_CSV}?f=description:commented%20on&f=!description:not"),
            alices.as_str(),
        )
        .await;
    assert_eq!(status, S::OK, "{csv}");
    assert!(
        csv.ends_with(",\"first\nsecond, with a comma\"\r\n"),
        "each comment on its own line: {csv:?}"
    );

    // its author edits it, with LF line breaks, and it's marked edited
    let path = ALERT_COMMENT
        .replace("{id}", &commented.to_string())
        .replace("{comment}", &id.to_string());
    let rows = audit_count(stack).await;
    let edited = client
        .json(
            M::PATCH,
            ALERT_COMMENT,
            &path,
            a,
            json(json!({"comment": "  edited\r\ncomment\n"})),
            S::OK,
        )
        .await;
    assert_eq!(edited["id"], id);
    assert_eq!(edited["alert"], json!(commented));
    assert_eq!(edited["comment"], "edited\ncomment");
    assert!(edited["edited_at"].is_string(), "{edited}");
    assert_eq!(audit_count(stack).await, rows + 1);
    // the same text again isn't an edit
    let same = client
        .json(
            M::PATCH,
            ALERT_COMMENT,
            &path,
            a,
            json(json!({"comment": "edited\r\ncomment"})),
            S::OK,
        )
        .await;
    assert_eq!(same["edited_at"], edited["edited_at"]);
    assert_eq!(audit_count(stack).await, rows + 1);

    // another user can't; on another alert, or none, it's not found; and what isn't a comment or an id
    let error = client
        .json(
            M::PATCH,
            ALERT_COMMENT,
            &path,
            b,
            json(json!({"comment": "mine now"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(
        error["error"],
        "only a comment's author can change or delete it"
    );
    for missing in [
        ALERT_COMMENT
            .replace("{id}", &quiet.to_string())
            .replace("{comment}", &id.to_string()),
        ALERT_COMMENT
            .replace("{id}", &commented.to_string())
            .replace("{comment}", "999999999"),
    ] {
        client
            .json(
                M::PATCH,
                ALERT_COMMENT,
                &missing,
                a,
                json(json!({"comment": "x"})),
                S::NOT_FOUND,
            )
            .await;
    }
    for bad in [
        ALERT_COMMENT
            .replace("{id}", "not-a-uuid")
            .replace("{comment}", &id.to_string()),
        ALERT_COMMENT
            .replace("{id}", &commented.to_string())
            .replace("{comment}", "x"),
    ] {
        client
            .json(
                M::PATCH,
                ALERT_COMMENT,
                &bad,
                a,
                json(json!({"comment": "x"})),
                S::BAD_REQUEST,
            )
            .await;
    }
    for body in [json!({"comment": "   \n"}), json!({})] {
        client
            .json(
                M::PATCH,
                ALERT_COMMENT,
                &path,
                a,
                json(body),
                S::BAD_REQUEST,
            )
            .await;
    }
    let response = client
        .call(M::PATCH, ALERT_COMMENT, &path, a, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);
    assert_eq!(audit_count(stack).await, rows + 1);

    // a disposition with a comment adds it, by the caller
    let disposition = DISPOSITION.replace("{id}", &quiet.to_string());
    client
        .json(
            M::PUT,
            DISPOSITION,
            &disposition,
            a,
            json(json!({"disposition": "FALSE_POSITIVE", "comment": "the vendor's mailer"})),
            S::OK,
        )
        .await;
    let read = client
        .json(M::GET, ONE, &quiet_one, a, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        read["alert"]["comments"][0]["comment"],
        "the vendor's mailer"
    );
    assert_eq!(read["alert"]["comments"][0]["author"]["id"], json!(alice));
}

/// ace3's `user_preferences` router: the caller's own, with no grant, defaults filled in, a value checked
/// by its key, and refused to a key.
pub(crate) async fn preferences(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let (_, token) = session_of(stack, "prefers", &[]).await;
    let t = Some(token.as_str());
    let theme = fill(PREFERENCE, Uuid::nil(), 0);

    let all = client
        .json(M::GET, PREFERENCES, PREFERENCES, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        all,
        json!({"preferences": [
            {"key": "theme", "value": {"mode": "system"}, "updated_at": null, "is_default": true},
            {"key": "alert_sections", "value": {"sections": {}}, "updated_at": null, "is_default": true},
            {
                "key": "manage_columns",
                "value": {"order": ["date", "description", "remediation", "queue", "owner", "disposition", "status"], "hidden": []},
                "updated_at": null,
                "is_default": true,
            },
            {
                "key": "alert_commonalities",
                "value": {"shown": false, "ignore": []},
                "updated_at": null,
                "is_default": true,
            },
            {"key": "workspace", "value": {"id": null}, "updated_at": null, "is_default": true},
        ]})
    );
    let one = client
        .json(M::GET, PREFERENCE, &theme, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(one, all["preferences"][0]);

    let before = audit_count(stack).await;
    let set = client
        .json(
            M::PUT,
            PREFERENCE,
            &theme,
            t,
            Send::Json(json!({"mode": "dark"})),
            S::OK,
        )
        .await;
    assert_eq!(set["value"], json!({"mode": "dark"}));
    assert_eq!(set["is_default"], false);
    assert!(set["updated_at"].is_string(), "{set}");
    assert_eq!(audit_count(stack).await, before + 1, "a set has a row");
    let read = client
        .json(M::GET, PREFERENCE, &theme, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, set);
    // left out is the default, as ace3's schema fills it in
    let set = client
        .json(M::PUT, PREFERENCE, &theme, t, Send::Json(json!({})), S::OK)
        .await;
    assert_eq!(set["value"], json!({"mode": "system"}));
    assert_eq!(
        set["is_default"], false,
        "stored, even though it's the default's value"
    );

    for bad in [
        json!({"mode": "neon"}),
        json!({"mode": "dark", "extra": true}),
        json!(["dark"]),
    ] {
        let error = client
            .json(
                M::PUT,
                PREFERENCE,
                &theme,
                t,
                Send::Json(bad.clone()),
                S::BAD_REQUEST,
            )
            .await;
        assert!(
            error["error"]
                .as_str()
                .is_some_and(|e| e.contains("theme preference")),
            "{bad}: {error}"
        );
    }
    client
        .json(
            M::PUT,
            PREFERENCE,
            &theme,
            t,
            Send::Bytes(format!("{{\"mode\": \"{}\"}}", "x".repeat(MAX_JSON)).into_bytes()),
            S::PAYLOAD_TOO_LARGE,
        )
        .await;
    // 5.8's alert_sections: section ids as ace3's schema has them, at most 100
    let sections = "/api/users/v1/me/preferences/alert_sections";
    let set = client
        .json(
            M::PUT,
            PREFERENCE,
            sections,
            t,
            Send::Json(json!({"sections": {"alert_details": false, "url_clicks": true}})),
            S::OK,
        )
        .await;
    assert_eq!(
        set["value"],
        json!({"sections": {"alert_details": false, "url_clicks": true}})
    );
    let many: serde_json::Map<String, Value> =
        (0..101).map(|i| (format!("s{i}"), json!(true))).collect();
    for bad in [
        json!({"sections": {"Alert Details": true}}),
        json!({"sections": {"": true}}),
        json!({"sections": {"x".repeat(65): true}}),
        json!({"sections": {"alert_details": "yes"}}),
        json!({"sections": many}),
        json!({"sections": {}, "extra": 1}),
    ] {
        let error = client
            .json(
                M::PUT,
                PREFERENCE,
                sections,
                t,
                Send::Json(bad.clone()),
                S::BAD_REQUEST,
            )
            .await;
        assert!(
            error["error"]
                .as_str()
                .is_some_and(|e| e.contains("alert_sections preference")),
            "{bad}: {error}"
        );
    }
    let read = client
        .json(M::GET, PREFERENCE, sections, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(read, set, "a refused value changes nothing");

    let unknown = "/api/users/v1/me/preferences/search_columns";
    for method in [M::GET, M::DELETE] {
        let error = client
            .json(method, PREFERENCE, unknown, t, Send::Nothing, S::NOT_FOUND)
            .await;
        assert_eq!(error["error"], "no preference is named \"search_columns\"");
    }
    client
        .json(
            M::PUT,
            PREFERENCE,
            unknown,
            t,
            Send::Json(json!({"mode": "dark"})),
            S::NOT_FOUND,
        )
        .await;

    let reset = client
        .json(M::DELETE, PREFERENCE, &theme, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        reset,
        json!({"key": "theme", "value": {"mode": "system"}, "updated_at": null, "is_default": true})
    );
    let before = audit_count(stack).await;
    client
        .json(M::DELETE, PREFERENCE, &theme, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        audit_count(stack).await,
        before,
        "a reset of a default has no row"
    );

    // Another site's page can't change it with the analyst's cookie.
    let refused = stack
        .http
        .put(format!("{}{theme}", stack.url))
        .header("cookie", format!("ace_rs_session={token}"))
        .header("origin", "https://evil.example")
        .json(&json!({"mode": "halloween"}))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), 403);
    let read = client
        .json(M::GET, PREFERENCE, &theme, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(read["value"], json!({"mode": "system"}));
}

#[tokio::test]
async fn a_workspace_can_be_read_after_retirement_but_not_saved() {
    use Method as M;
    use StatusCode as S;
    let stack = stack().await;
    let mut client = Client::new(&stack);
    let (id, token) = session_of(&stack, "prefers", &[]).await;
    let t = Some(token.as_str());
    let path = "/api/users/v1/me/preferences/workspace";
    let saved = client
        .json(
            M::PUT,
            PREFERENCE,
            path,
            t,
            Send::Json(json!({"id":"classic"})),
            S::OK,
        )
        .await;
    let before = audit_count(&stack).await;
    client
        .json(
            M::PUT,
            PREFERENCE,
            path,
            t,
            Send::Json(json!({"id":"retired"})),
            S::BAD_REQUEST,
        )
        .await;
    assert_eq!(audit_count(&stack).await, before);
    assert_eq!(
        client
            .json(M::GET, PREFERENCE, path, t, Send::Nothing, S::OK)
            .await,
        saved
    );

    // The previous configuration could write the ID to this same database.
    let actor = Actor::User {
        id: ace_service::UserId(id),
        name: "prefers".into(),
    };
    let value = ace_service::PreferenceKey::Workspace
        .parse(json!({"id": "retired"}))
        .expect("valid ID");
    stack
        .service
        .clone()
        .with_workspace_ids(["classic", "retired"])
        .set_preference(&actor, &value)
        .await
        .expect("previously available");
    let old = client
        .json(M::GET, PREFERENCE, path, t, Send::Nothing, S::OK)
        .await;
    assert_eq!(old["value"], json!({"id":"retired"}));
}
