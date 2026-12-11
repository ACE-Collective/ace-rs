use crate::common::*;

fn catalog_entries(names: &[&str]) -> Vec<&'static ace_service::CatalogEntry> {
    CATALOG
        .iter()
        .filter(|entry| names.contains(&entry.name.to_string().as_str()))
        .collect()
}

/// The preferences page's view functions, called directly: the profile with what 5.6 lets a user change,
/// the theme, the column chooser coming back here, and the keys with what `user:self` allows, with every
/// outside value escaped and nothing inline.
#[test]
fn the_preferences_view_draws_the_profile_theme_columns_and_keys() {
    let user = fixture_user("alice");
    let keys = [
        fixture_key(0xA, "triage", &[("alert", "read", Effect::Allow)]),
        fixture_key(0xB, "everything", &[("*", "*", Effect::Allow)]),
        fixture_key(
            0xC,
            "scoped",
            &[
                ("signature", "*", Effect::Allow),
                ("signature", "download", Effect::Deny),
            ],
        ),
    ];
    let held = catalog_entries(&["alert:read", "signature:read"]);
    let layout = || {
        Layout::new(
            "n0nce",
            Theme::Dark,
            Some("alice".to_owned()),
            "/preferences",
        )
    };
    let page = PreferencesPage {
        layout: layout(),
        view: preferences_view(
            &user,
            &keys,
            &held,
            true,
            &ace_service::ManageColumnsPreference::default(),
        ),
    }
    .render()
    .expect("renders");
    for part in [
        r#"<form method="post" action="/preferences/profile" class="fields">"#,
        r#"<input id="profile-username" type="text" value="alice" disabled>"#,
        r#"<input id="profile-email" type="text" value="alice" disabled>"#,
        r#"name="display_name" value="alice""#,
        r#"<option value="America/New_York" selected>America/New_York</option>"#,
        r#"<option value="Europe/London">Europe/London</option>"#,
        // the default queue (PLAN.md 7.13), its text escaped
        r#"<input id="profile-queue" type="text" name="queue" value="&#60;b&#62;tier2&#60;/b&#62;" maxlength="64" required>"#,
        r#"<a href="/login/change">Change password</a>"#,
        r#"<a href="/preferences">Preferences</a>"#,
        r#"<input type="radio" name="mode" value="dark" checked> Dark"#,
        r#"<input type="radio" name="mode" value="light"> Light"#,
        r#"<form method="post" action="/preferences/manage-columns" class="inline">"#,
        r#"<input type="hidden" name="next" value="/preferences">"#,
        "<td>triage</td>",
        "<code>alert:read</code>",
        "<code>*:*</code>",
        "<code>signature:*</code>, <code>deny signature:download</code>",
        "2026-10-26 08:53 EDT",
        r#"<a href="/preferences/keys/00000000-0000-0000-0000-00000000000a">Edit</a>"#,
        r#"<a href="/preferences/keys/00000000-0000-0000-0000-00000000000c">Edit</a>"#,
        r#"action="/preferences/keys/00000000-0000-0000-0000-00000000000b/revoke""#,
        r#"<form method="post" action="/preferences/keys" class="fields">"#,
        r#"<input type="checkbox" name="scope" value="alert:read"> <code>alert:read</code>"#,
        r#"<input type="checkbox" name="scope" value="signature:read"> <code>signature:read</code>"#,
        r#"<textarea id="key-other" name="other""#,
    ] {
        assert!(page.contains(part), "{part}: {page}");
    }
    // the email is shown, not sent; a *:* key isn't edited here; only held permissions are offered
    assert!(!page.contains(r#"name="email""#), "{page}");
    assert!(!page.contains("00000000000b\">Edit"), "{page}");
    assert!(!page.contains(r#"value="user:self""#), "{page}");
    assert!(!page.contains(r#"value="alert:write""#), "{page}");
    assert_eq!(
        page.matches("<option value=").count(),
        chrono_tz::TZ_VARIANTS.len() + Theme::ALL.len(),
        "every chrono-tz timezone, and the menu's themes"
    );
    assert!(!page.contains(r#"role="alert""#), "{page}");
    assert!(inline_free(&page), "{page}");

    // without user:self the keys are listed, with no control to change them
    let page = PreferencesPage {
        layout: layout(),
        view: preferences_view(
            &user,
            &keys,
            &held,
            false,
            &ace_service::ManageColumnsPreference::default(),
        ),
    }
    .render()
    .expect("renders");
    assert!(page.contains("<td>triage</td>"), "{page}");
    assert!(!page.contains("/revoke"), "{page}");
    assert!(!page.contains(">Edit</a>"), "{page}");
    assert!(!page.contains(r#"action="/preferences/keys""#), "{page}");
    assert!(page.contains("Ask an administrator to make or change your API keys."));
    let page = PreferencesPage {
        layout: layout(),
        view: preferences_view(
            &user,
            &[],
            &held,
            true,
            &ace_service::ManageColumnsPreference::default(),
        ),
    }
    .render()
    .expect("renders");
    assert!(page.contains("You have no API keys."), "{page}");

    // hostile text in every outside value
    let escaped = "&#34;&#62;&#60;script&#62;alert(&#39;x&#39;)&#60;/script&#62;&#60;img src=x \
                   onerror=alert(1)&#62;&#38;amp;";
    let hostile_user = fixture_user(HOSTILE);
    let hostile_keys = [fixture_key(
        0xA,
        HOSTILE,
        &[("alert", "read", Effect::Allow)],
    )];
    let mut view = preferences_view(
        &hostile_user,
        &hostile_keys,
        &held,
        true,
        &ace_service::ManageColumnsPreference::default(),
    );
    view.profile_problem = Some(HOSTILE.to_owned());
    view.key_problem = Some(HOSTILE.to_owned());
    view.draft = KeyDraft {
        name: HOSTILE.to_owned(),
        ticked: vec![],
        other: HOSTILE.to_owned(),
    };
    let page = PreferencesPage {
        layout: layout(),
        view,
    }
    .render()
    .expect("renders");
    assert!(!page.contains("<script>alert"), "{page}");
    assert!(!page.contains("<img"), "{page}");
    // username, email and display name; the key's name; two problems; the draft's name and patterns
    assert_eq!(page.matches(escaped).count(), 8, "{page}");
    assert!(page.contains(&format!(r#"<p class="error" role="alert">{escaped}</p>"#)));
    // the hostile text has " onerror=" in it, escaped, so the page's own markup is checked without it
    assert!(inline_free(&page.replace(escaped, "")), "{page}");

    let key = KeyPage {
        layout: layout(),
        id: uuid::Uuid::from_u128(0xC),
        offered: ace_gui::preferences::offered(&held, &["signature:read".to_owned()]),
        draft: KeyDraft {
            name: HOSTILE.to_owned(),
            ticked: vec!["signature:read".to_owned()],
            other: HOSTILE.to_owned(),
        },
        denies: vec!["signature:download".to_owned()],
        problem: Some(HOSTILE.to_owned()),
    }
    .render()
    .expect("renders");
    for part in [
        r#"<form method="post" action="/preferences/keys/00000000-0000-0000-0000-00000000000c" class="fields">"#,
        r#"<input type="checkbox" name="scope" value="signature:read" checked>"#,
        r#"<input type="checkbox" name="scope" value="alert:read"> "#,
        "denies this key <code>signature:download</code>",
    ] {
        assert!(key.contains(part), "{part}: {key}");
    }
    assert_eq!(key.matches(escaped).count(), 3, "{key}");
    assert!(!key.contains("<script>alert"), "{key}");
    // the hostile text has " onerror=" in it, escaped, so the page's own markup is checked without it
    assert!(inline_free(&key.replace(escaped, "")), "{key}");

    let made = NewKeyPage {
        layout: layout(),
        name: HOSTILE.to_owned(),
        token: "ace-rs-k_the-token".to_owned(),
    };
    assert!(!format!("{made:?}").contains("the-token"), "Debug hides it");
    let made = made.render().expect("renders");
    assert!(
        made.contains(
            r#"<input id="new-key" class="token" type="text" value="ace-rs-k_the-token" readonly"#
        ),
        "{made}"
    );
    assert_eq!(made.matches(escaped).count(), 1, "{made}");
    assert!(inline_free(&made.replace(escaped, "")), "{made}");
}

/// The page and its profile form through the server: signed out goes to the login, the page reads the
/// user's own account, a save writes through `update_own_profile` with its audit row, and each refusal,
/// a cross-site post among them, changes nothing. An email in the form is ignored, as 5.6 leaves it to an
/// administrator.
#[tokio::test]
async fn the_preferences_page_saves_the_profile() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    let page = stack.get("/preferences").send().await.expect("answered");
    assert_eq!(page.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&page), "/login?next=%2Fpreferences");
    let post = stack
        .post(
            "/preferences/profile",
            &[("display_name", "Alice"), ("timezone", "UTC")],
        )
        .send()
        .await
        .expect("answered");
    assert_eq!(post.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&post), "/login");

    let session = session_of(&stack, "alice").await;
    let page = stack
        .get("/preferences")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        page.contains(r#"<option value="UTC" selected>UTC</option>"#),
        "{page}"
    );
    assert!(page.contains("Ask an administrator to make or change your API keys."));

    let audit = stack.audit_count().await;
    let profile = |form: &[(&str, &str)]| {
        stack
            .post("/preferences/profile", form)
            .header("cookie", cookie(&session))
    };
    for (what, request, status, says) in [
        (
            "a timezone chrono-tz doesn't know",
            profile(&[("display_name", "Alice"), ("timezone", "Mars/Olympus_Mons")]),
            StatusCode::BAD_REQUEST,
            "Not saved: &#34;Mars/Olympus_Mons&#34; isn&#39;t an IANA timezone",
        ),
        (
            "a blank queue",
            profile(&[
                ("display_name", "Alice"),
                ("timezone", "UTC"),
                ("queue", "   "),
            ]),
            StatusCode::BAD_REQUEST,
            "Not saved: a queue needs a name.",
        ),
        (
            "a queue too long",
            profile(&[
                ("display_name", "Alice"),
                ("timezone", "UTC"),
                ("queue", &"q".repeat(65)),
            ]),
            StatusCode::BAD_REQUEST,
            "is longer than 64 characters",
        ),
        (
            "a display name with a control character",
            profile(&[("display_name", "Al\u{7}ice"), ("timezone", "UTC")]),
            StatusCode::BAD_REQUEST,
            "Not saved: a display name is up to 1024 characters with no control characters.",
        ),
        (
            "an incomplete form",
            profile(&[("display_name", "Alice")]),
            StatusCode::BAD_REQUEST,
            "The form wasn&#39;t complete.",
        ),
        (
            "a post from another site",
            stack
                .http
                .post(format!("{}/preferences/profile", stack.url))
                .header("origin", "https://evil.example")
                .header("cookie", cookie(&session))
                .form(&[("display_name", "Alice"), ("timezone", "UTC")]),
            StatusCode::FORBIDDEN,
            "this request came from another site",
        ),
    ] {
        let response = request.send().await.expect("answered");
        assert_eq!(response.status(), status, "{what}");
        let page = response.text().await.expect("a page");
        assert!(page.contains(says), "{what}: {page}");
    }
    assert_eq!(stack.audit_count().await, audit, "nothing changed");

    let saved = profile(&[
        ("display_name", "Alice A."),
        ("timezone", "Europe/London"),
        ("queue", " tier2 "),
        ("email", "alice@evil.example"),
    ])
    .send()
    .await
    .expect("answered");
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&saved), "/preferences?done=profile");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "update_own_profile");
    let account = stack.service.own_account(&alice).await.expect("reads");
    assert_eq!(account.display_name.as_deref(), Some("Alice A."));
    assert_eq!(
        account.queue, "tier2",
        "the default queue, trimmed (PLAN.md 7.13)"
    );
    assert_eq!(account.timezone, "Europe/London");
    assert_eq!(account.email, None, "an email isn't the user's to change");
    let page = stack
        .get("/preferences?done=profile")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains("Your profile is saved."), "{page}");
    assert!(page.contains(r#"<option value="Europe/London" selected>"#));
    assert!(page.contains(r#"name="display_name" value="Alice A.""#));

    // the theme and the columns come back here
    let themed = stack
        .post(
            "/preferences/theme",
            &[("mode", "jd"), ("next", "/preferences")],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&themed), "/preferences");
    let moved = stack
        .post(
            "/preferences/manage-columns",
            &[
                ("column", "description"),
                ("action", "up"),
                ("next", "/preferences"),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&moved), "/preferences");
    let page = stack
        .get("/preferences")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains(r#"value="jd" checked"#), "{page}");
}

/// A user's own keys through the server: without `user:self` there's nothing to change and a post is
/// refused; with it a key is made with its token shown once, in an answer no cache keeps and no URL
/// holds, then changed and revoked, each with its audit row. A scope `_check_scope_within_grants` refuses
/// comes back with the service's reason and the form as it was, and each refusal changes nothing.
#[tokio::test]
async fn own_api_keys_are_made_shown_once_changed_and_revoked() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_to(&stack, &alice, "alert", "read").await;
    let session = session_of(&stack, "alice").await;
    let make = |form: &[(&str, &str)]| {
        stack
            .post("/preferences/keys", form)
            .header("cookie", cookie(&session))
    };
    let audit = stack.audit_count().await;
    let refused = make(&[("name", "mine"), ("scope", "alert:read")])
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN, "no user:self");
    assert!(refused.text().await.expect("a page").contains("user:self"));
    let page = stack
        .get("/preferences/keys/00000000-0000-0000-0000-00000000000a")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(page.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit);

    grant_to(&stack, &alice, "user", "self").await;
    let audit = stack.audit_count().await;
    let page = stack
        .get("/preferences")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains(r#"value="alert:read""#), "{page}");
    assert!(!page.contains(r#"value="user:self""#), "{page}");

    for (what, form, says) in [
        (
            "a pattern covering what alice doesn't hold",
            vec![
                ("name", "mine"),
                ("scope", "alert:read"),
                ("other", "alert:*"),
            ],
            "No key was made: alert:* covers alert:create, alert:queue, alert:write, which you don&#39;t hold.",
        ),
        (
            "a pattern covering nothing",
            vec![("name", "mine"), ("other", "alret:read")],
            "alret:read matches no permission ACE checks",
        ),
        (
            "user:self",
            vec![("name", "mine"), ("other", "user:self")],
            "user:self is only ever a person&#39;s",
        ),
        (
            "no scope",
            vec![("name", "mine")],
            "a key you make yourself has to list the permissions it needs",
        ),
        (
            "text that isn't a pattern",
            vec![("name", "mine"), ("other", "alert")],
            "alert isn&#39;t a pattern, which is major:minor",
        ),
        (
            "no name",
            vec![("name", " "), ("scope", "alert:read")],
            "an API key&#39;s name is 1 to 255 characters",
        ),
    ] {
        let response = make(&form).send().await.expect("answered");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
        let page = response.text().await.expect("a page");
        assert!(page.contains(says), "{what}: {page}");
        assert!(!page.contains("ace-rs-k_"), "{what}: {page}");
    }
    // the refused form comes back as it was sent
    let page = make(&[
        ("name", "mine"),
        ("scope", "alert:read"),
        ("other", "alert:*"),
    ])
    .send()
    .await
    .expect("answered")
    .text()
    .await
    .expect("a page");
    assert!(page.contains(r#"name="name" value="mine""#), "{page}");
    assert!(page.contains(r#"value="alert:read" checked"#), "{page}");
    assert!(page.contains(">alert:*</textarea>"), "{page}");
    let cross_site = stack
        .http
        .post(format!("{}/preferences/keys", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("name", "mine"), ("scope", "alert:read")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let signed_out = stack
        .post(
            "/preferences/keys",
            &[("name", "mine"), ("scope", "alert:read")],
        )
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&signed_out), "/login");
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    assert!(
        stack
            .service
            .own_api_keys(&alice)
            .await
            .expect("reads")
            .is_empty()
    );

    // made, and shown once
    let made = make(&[("name", "triage"), ("scope", "alert:read")])
        .send()
        .await
        .expect("answered");
    assert_eq!(made.status(), StatusCode::CREATED);
    assert_eq!(made.headers()["cache-control"], "no-store");
    assert!(made.headers().get(LOCATION).is_none(), "no redirect");
    let page = made.text().await.expect("a page");
    let token = page
        .split(r#"class="token" type="text" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the token")
        .to_owned();
    assert!(token.starts_with("ace-rs-k_"), "{page}");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "create_own_api_key");
    let as_key = stack
        .service
        .authenticate_api_key(&token)
        .await
        .expect("the token works");
    assert!(
        stack
            .service
            .allowed(&as_key, &ace_service::ALERT_READ)
            .await
            .expect("checks")
    );
    let keys = stack.service.own_api_keys(&alice).await.expect("reads");
    let id = keys[0].id.0;
    let listing = stack
        .get("/preferences")
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(listing.contains("<td>triage</td>"), "{listing}");
    assert!(!listing.contains(&token), "shown once");

    // changed
    let edit = stack
        .get(&format!("/preferences/keys/{id}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(edit.status(), StatusCode::OK);
    let edit = edit.text().await.expect("a page");
    assert!(edit.contains(r#"name="name" value="triage""#), "{edit}");
    assert!(edit.contains(r#"value="alert:read" checked"#), "{edit}");
    let change = |id: &str, form: &[(&str, &str)]| {
        stack
            .post(&format!("/preferences/keys/{id}"), form)
            .header("cookie", cookie(&session))
    };
    let audit = stack.audit_count().await;
    let refused = change(
        &id.to_string(),
        &[("name", "renamed"), ("other", "alert:*")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let page = refused.text().await.expect("a page");
    assert!(
        page.contains("Not changed: alert:* covers alert:create, alert:queue, alert:write"),
        "{page}"
    );
    assert!(page.contains(r#"name="name" value="renamed""#), "{page}");
    assert_eq!(stack.audit_count().await, audit);
    let changed = change(
        &id.to_string(),
        &[("name", "renamed"), ("scope", "alert:read")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(changed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&changed), "/preferences?done=key");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "set_own_api_key_scope");
    assert_eq!(
        stack.service.own_api_keys(&alice).await.expect("reads")[0].name,
        "renamed"
    );

    // another user's key isn't there, to alice; an id that isn't a uuid is a bad request
    let bob = user(&stack, "bob").await;
    grant_to(&stack, &bob, "user", "self").await;
    grant_to(&stack, &bob, "alert", "read").await;
    let bobs = stack
        .service
        .create_own_api_key(
            &bob,
            "bob's",
            &[PermissionPattern::new("alert", "read").expect("a pattern")],
        )
        .await
        .expect("makes bob's key")
        .id
        .0
        .to_string();
    let audit = stack.audit_count().await;
    for (what, response, status) in [
        (
            "bob's key's page",
            stack
                .get(&format!("/preferences/keys/{bobs}"))
                .header("cookie", cookie(&session))
                .send()
                .await,
            StatusCode::NOT_FOUND,
        ),
        (
            "changing bob's key",
            change(&bobs, &[("name", "mine now"), ("scope", "alert:read")])
                .send()
                .await,
            StatusCode::NOT_FOUND,
        ),
        (
            "revoking bob's key",
            stack
                .post(&format!("/preferences/keys/{bobs}/revoke"), &[])
                .header("cookie", cookie(&session))
                .send()
                .await,
            StatusCode::NOT_FOUND,
        ),
        (
            "a revoke from another site",
            stack
                .http
                .post(format!("{}/preferences/keys/{id}/revoke", stack.url))
                .header("origin", "https://evil.example")
                .header("cookie", cookie(&session))
                .send()
                .await,
            StatusCode::FORBIDDEN,
        ),
        (
            "an id that isn't a uuid",
            stack
                .post("/preferences/keys/not-a-uuid/revoke", &[])
                .header("cookie", cookie(&session))
                .send()
                .await,
            StatusCode::BAD_REQUEST,
        ),
        (
            "a page for an id that isn't a uuid",
            stack
                .get("/preferences/keys/not-a-uuid")
                .header("cookie", cookie(&session))
                .send()
                .await,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(response.expect("answered").status(), status, "{what}");
    }
    let signed_out = stack
        .post(&format!("/preferences/keys/{id}/revoke"), &[])
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&signed_out), "/login");
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    assert_eq!(
        stack.service.own_api_keys(&bob).await.expect("reads")[0].name,
        "bob's"
    );

    // revoked
    let revoked = stack
        .post(&format!("/preferences/keys/{id}/revoke"), &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(revoked.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&revoked), "/preferences?done=revoked");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "revoke_own_api_key");
    assert!(stack.service.authenticate_api_key(&token).await.is_err());
    let again = stack
        .post(&format!("/preferences/keys/{id}/revoke"), &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
}

/// The view functions draw the user's saved filters: the quick filters numbered in their order, each with
/// Up and Down forms but at its end, the rest with Pin, every row's Open, Rename and Delete, every value
/// escaped and nothing inline. A move swaps a place, stops at either end, and refuses a filter that isn't a
/// quick filter.
#[test]
fn the_saved_filters_views_draw_the_order_and_the_rename_form() {
    let saved = [
        fixture_filter(1, "First", None, Some(0)),
        fixture_filter(2, HOSTILE, Some(HOSTILE), Some(1)),
        fixture_filter(3, "Unpinned", None, None),
    ];
    let back = "/?f=disposition%3AOPEN";
    let view = manage_view(&saved, back);
    assert_eq!(
        view.rows.iter().map(|row| row.place).collect::<Vec<_>>(),
        [Some(1), Some(2), None]
    );
    assert_eq!(
        view.here,
        "/filters/saved?next=%2F%3Ff%3Ddisposition%253AOPEN"
    );
    assert_eq!(
        view.rows[2].rename,
        format!(
            "/filters/saved/{}?next=%2F%3Ff%3Ddisposition%253AOPEN",
            uuid::Uuid::from_u128(3)
        )
    );
    assert_eq!(view.rows[0].href, "/?f=disposition%3AOPEN");
    let page = ManagePage {
        layout: Layout::new(
            "n",
            Theme::default(),
            Some("alice".to_owned()),
            "/filters/saved",
        ),
        view,
    }
    .render()
    .expect("renders");
    let escaped = "&#34;&#62;&#60;script&#62;alert(&#39;x&#39;)&#60;/script&#62;&#60;img src=x \
                   onerror=alert(1)&#62;&#38;amp;";
    assert_eq!(page.matches(escaped).count(), 2, "its name and description");
    assert!(!page.contains("<script>alert"), "{page}");
    assert!(inline_free(&page.replace(escaped, "")), "{page}");
    assert_eq!(page.matches(r#"name="to" value="up""#).count(), 2);
    assert_eq!(page.matches(r#"title="Move up" disabled"#).count(), 1);
    assert_eq!(page.matches(r#"title="Move down" disabled"#).count(), 1);
    assert_eq!(page.matches(">Unpin</button>").count(), 2);
    assert_eq!(page.matches(">Pin</button>").count(), 1);
    assert_eq!(page.matches(">Delete</button>").count(), 3);
    assert_eq!(page.matches("with its count").count(), 1);
    assert!(page.contains(r#"<a href="/?f=disposition%3AOPEN">Back to the alert list</a>"#));
    assert_eq!(
        page.matches(r#"name="next" value="/filters/saved?next=%2F%3Ff%3Ddisposition%253AOPEN""#)
            .count(),
        10,
        "every form comes back here: three pins, two pairs of moves, three deletes"
    );
    let empty = ManagePage {
        layout: Layout::signed_out("n"),
        view: manage_view(&[], "/"),
    }
    .render()
    .expect("renders");
    assert!(empty.contains("You have no saved filters yet."), "{empty}");
    // ace3's tip under the table (PLAN.md 7.13), with its `$USER` half (7.17)
    assert!(
        page.contains(
            "Tip: use <code>$USER_QUEUE</code> as a Queue value or <code>$USER</code> as an Owner value \
             to make a shared link adapt to whoever opens it."
        ),
        "{page}"
    );
    assert!(empty.contains(r#"<a href="/">Back to the alert list</a>"#));

    let edit = EditPage {
        layout: Layout::signed_out("n"),
        id: uuid::Uuid::from_u128(2),
        draft: FilterDraft {
            name: HOSTILE.to_owned(),
            description: HOSTILE.to_owned(),
            indicator: true,
        },
        quick: false,
        next: "/".to_owned(),
        manage: "/filters/saved".to_owned(),
        problem: Some(HOSTILE.to_owned()),
        max_name: 255,
        max_description: 1024,
        alerts: true,
    }
    .render()
    .expect("renders");
    assert_eq!(edit.matches(escaped).count(), 3, "{edit}");
    assert!(inline_free(&edit.replace(escaped, "")), "{edit}");
    assert!(edit.contains(&format!(
        r#"action="/filters/saved/{}""#,
        uuid::Uuid::from_u128(2)
    )));
    assert!(edit.contains(r#"name="indicator" checked"#));
    assert!(edit.contains("It isn't a quick filter now."));

    let (a, b, c) = (
        uuid::Uuid::from_u128(1),
        uuid::Uuid::from_u128(2),
        uuid::Uuid::from_u128(3),
    );
    assert_eq!(moved(&[a, b, c], b, true), Ok(Some(vec![b, a, c])));
    assert_eq!(moved(&[a, b, c], b, false), Ok(Some(vec![a, c, b])));
    assert_eq!(moved(&[a, b, c], a, true), Ok(None));
    assert_eq!(moved(&[a, b, c], c, false), Ok(None));
    assert!(moved(&[a, b], c, true).is_err());
}

/// Through the server: signed out goes to the login, a user without `alert:read` is refused, the page
/// lists the user's own filters, a move and a rename each write through the service with one audit row,
/// and each refusal, a cross-site post among them, changes nothing. Another user's filter is no filter.
#[tokio::test]
async fn saved_filters_are_renamed_and_reordered() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let bob = user(&stack, "bob").await;
    grant_alert_read(&stack, &bob).await;
    user(&stack, "carol").await;
    let save = |actor: &Actor, name: &str, quick: bool| {
        let (service, actor) = (stack.service.clone(), actor.clone());
        let new = NewSavedFilter {
            name: name.to_owned(),
            filters: vec![FilterEntry::text("Disposition", false, &["OPEN"])],
            quick_filter: quick,
            ..NewSavedFilter::default()
        };
        async move {
            service
                .create_saved_filter(&actor, FilterScreen::Alerts, &new)
                .await
                .expect("saves")
                .id
        }
    };
    let first = save(&alice, "First", true).await;
    let second = save(&alice, HOSTILE, true).await;
    let loose = save(&alice, "Loose", false).await;
    let bobs = save(&bob, "Bob's", true).await;
    let order = || async {
        stack
            .service
            .saved_filters(&alice, FilterScreen::Alerts)
            .await
            .expect("lists")
            .into_iter()
            .map(|filter| (filter.name, filter.quick_filter_order))
            .collect::<Vec<_>>()
    };

    // signed out
    for path in [
        "/filters/saved".to_owned(),
        format!("/filters/saved/{first}"),
    ] {
        let page = stack.get(&path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&page), format!("/login?{}", next_query(&path)));
    }
    let post = stack
        .post(&format!("/filters/saved/{first}/move"), &[("to", "down")])
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&post), "/login");

    // without alert:read
    let carol = session_of(&stack, "carol").await;
    for path in [
        "/filters/saved".to_owned(),
        format!("/filters/saved/{first}"),
    ] {
        let page = stack
            .get(&path)
            .header("cookie", cookie(&carol))
            .send()
            .await
            .expect("answered");
        assert_eq!(page.status(), StatusCode::FORBIDDEN, "{path}");
    }

    let session = session_of(&stack, "alice").await;
    let get = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    let page = get("/filters/saved?next=%2F%3Fsize%3D10".to_owned()).await;
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        page.contains(r#"<a href="/?size=10">Back to the alert list</a>"#),
        "{page}"
    );
    assert!(page.contains(">First</a>"));
    assert!(page.contains("&#60;script&#62;alert"), "{page}");
    assert!(!page.contains("<script>alert"), "{page}");
    assert!(!page.contains("Bob&#39;s"), "only her own filters");
    let list = get("/".to_owned()).await.text().await.expect("a page");
    assert!(
        list.contains(r#"<a href="/filters/saved">Manage…</a>"#),
        "{list}"
    );

    let audit = stack.audit_count().await;
    let send = |path: String, form: Vec<(&'static str, &'static str)>| {
        let request = stack.post(&path, &form).header("cookie", cookie(&session));
        async move { request.send().await.expect("answered") }
    };
    for (what, response, status) in [
        (
            "moving the first up",
            send(
                format!("/filters/saved/{first}/move"),
                vec![("to", "up"), ("next", "/filters/saved")],
            )
            .await,
            StatusCode::SEE_OTHER,
        ),
        (
            "moving one that isn't a quick filter",
            send(format!("/filters/saved/{loose}/move"), vec![("to", "up")]).await,
            StatusCode::BAD_REQUEST,
        ),
        (
            "a direction that isn't one",
            send(
                format!("/filters/saved/{second}/move"),
                vec![("to", "sideways")],
            )
            .await,
            StatusCode::BAD_REQUEST,
        ),
        (
            "another user's filter",
            send(format!("/filters/saved/{bobs}/move"), vec![("to", "down")]).await,
            StatusCode::NOT_FOUND,
        ),
        (
            "an id that isn't one",
            send("/filters/saved/nope/move".to_owned(), vec![("to", "down")]).await,
            StatusCode::NOT_FOUND,
        ),
        (
            "a move from another site",
            stack
                .http
                .post(format!("{}/filters/saved/{first}/move", stack.url))
                .header("origin", "https://evil.example")
                .header("cookie", cookie(&session))
                .form(&[("to", "down")])
                .send()
                .await
                .expect("answered"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(response.status(), status, "{what}");
    }
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    assert_eq!(
        order().await,
        [
            ("First".to_owned(), Some(0)),
            (HOSTILE.to_owned(), Some(1)),
            ("Loose".to_owned(), None)
        ]
    );

    let down = send(
        format!("/filters/saved/{first}/move"),
        vec![
            ("to", "down"),
            ("next", "/filters/saved?next=%2F%3Fsize%3D10"),
        ],
    )
    .await;
    assert_eq!(down.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&down), "/filters/saved?next=%2F%3Fsize%3D10");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "set_quick_filters");
    assert_eq!(
        order().await,
        [
            (HOSTILE.to_owned(), Some(0)),
            ("First".to_owned(), Some(1)),
            ("Loose".to_owned(), None)
        ]
    );
    let pinned = send(
        format!("/filters/saved/{loose}/quick"),
        vec![("pin", "true"), ("next", "/filters/saved")],
    )
    .await;
    assert_eq!(location(&pinned), "/filters/saved");
    let up = send(format!("/filters/saved/{loose}/move"), vec![("to", "up")]).await;
    assert_eq!(up.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&up), "/");
    assert_eq!(
        order().await,
        [
            (HOSTILE.to_owned(), Some(0)),
            ("Loose".to_owned(), Some(1)),
            ("First".to_owned(), Some(2))
        ]
    );
    assert_eq!(stack.audit_count().await, audit + 3);

    // rename
    let page = get(format!("/filters/saved/{first}?next=%2F%3Fsize%3D10")).await;
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(page.contains(r#"name="name" value="First""#), "{page}");
    assert!(
        page.contains(r#"<input type="hidden" name="next" value="/?size=10">"#),
        "{page}"
    );
    assert!(
        page.contains(r#"<a href="/filters/saved?next=%2F%3Fsize%3D10">Back to Saved filters</a>"#)
    );
    for path in [
        format!("/filters/saved/{bobs}"),
        "/filters/saved/nope".to_owned(),
    ] {
        assert_eq!(
            get(path.clone()).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let audit = stack.audit_count().await;
    let rename = |id: uuid::Uuid, form: Vec<(&'static str, &'static str)>| {
        send(format!("/filters/saved/{id}"), form)
    };
    for (what, response, status, says) in [
        (
            "a name she has already",
            rename(first, vec![("name", "Loose"), ("description", "")]).await,
            StatusCode::CONFLICT,
            "You have a saved filter named &#34;Loose&#34; already.",
        ),
        (
            "a blank name",
            rename(first, vec![("name", "   "), ("description", "")]).await,
            StatusCode::BAD_REQUEST,
            "Not saved: a saved filter&#39;s name is 1 to 255 characters, not all whitespace.",
        ),
        (
            "another user's filter",
            rename(bobs, vec![("name", "Mine now")]).await,
            StatusCode::NOT_FOUND,
            "There&#39;s no such saved filter.",
        ),
        (
            "a rename from another site",
            stack
                .http
                .post(format!("{}/filters/saved/{first}", stack.url))
                .header("origin", "https://evil.example")
                .header("cookie", cookie(&session))
                .form(&[("name", "Renamed")])
                .send()
                .await
                .expect("answered"),
            StatusCode::FORBIDDEN,
            "this request came from another site",
        ),
    ] {
        assert_eq!(response.status(), status, "{what}");
        let page = response.text().await.expect("a page");
        assert!(page.contains(says), "{what}: {page}");
    }
    let refused = rename(first, vec![("name", "Loose"), ("description", "kept <b>")])
        .await
        .text()
        .await
        .expect("a page");
    assert!(
        refused.contains(r#"name="description" value="kept &#60;b&#62;""#),
        "the form comes back as it was sent: {refused}"
    );
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    let bobs_now = stack.service.saved_filter(&bob, bobs).await.expect("reads");
    assert_eq!(bobs_now.name, "Bob's");

    // the same values change nothing and write no row
    let same = rename(first, vec![("name", "First"), ("description", "")]).await;
    assert_eq!(same.status(), StatusCode::SEE_OTHER);
    assert_eq!(stack.audit_count().await, audit);

    let renamed = rename(
        first,
        vec![
            ("name", "  Renamed  "),
            ("description", "Open ones"),
            ("indicator", "on"),
            ("next", "/?size=10"),
        ],
    )
    .await;
    assert_eq!(renamed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&renamed), "/filters/saved?next=%2F%3Fsize%3D10");
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "update_saved_filter");
    let now = stack
        .service
        .saved_filter(&alice, first)
        .await
        .expect("reads");
    assert_eq!(now.name, "Renamed");
    assert_eq!(now.description.as_deref(), Some("Open ones"));
    assert!(now.quick_filter_indicator);
    assert_eq!(now.quick_filter_order, Some(2), "its place is kept");
    assert_eq!(
        now.filters,
        vec![FilterEntry::text("Disposition", false, &["OPEN"])]
    );
    let list = get("/".to_owned()).await.text().await.expect("a page");
    assert!(list.contains(">Renamed <span class=\"count\">"), "{list}");
}
