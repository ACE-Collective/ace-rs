use crate::common::*;

fn fixture_grant(id: i64, major: &str, minor: &str, effect: Effect) -> Grant {
    Grant {
        id,
        major: major.to_owned(),
        minor: minor.to_owned(),
        effect,
    }
}

/// The area's view functions, called directly: the users list with each user's grants and groups, a
/// user's page with what each grant gives and the self-harm notes, a group's page, the hub, the confirm
/// for an allow covering `user:write`, a key's edit and the page that shows a secret once, each with
/// hostile text escaped and nothing inline, and without `user:write` no forms.
#[test]
fn the_admin_views_draw_users_groups_grants_and_keys() {
    let layout = || Layout::new("n", Theme::default(), Some("boss".to_owned()), "/admin");
    let mut alice = fixture_user("alice");
    alice.display_name = Some(HOSTILE.to_owned());
    alice.email = Some(HOSTILE.to_owned());
    let mut bob = fixture_user("bob");
    bob.id = ace_service::UserId(uuid::Uuid::from_u128(2));
    bob.enabled = false;
    let group = Group {
        id: GroupId(uuid::Uuid::from_u128(6)),
        name: HOSTILE.to_owned(),
        members: vec![alice.id],
        grants: vec![fixture_grant(5, "user", "*", Effect::Allow)],
    };
    let other = Group {
        id: GroupId(uuid::Uuid::from_u128(7)),
        name: "readers".to_owned(),
        members: vec![],
        grants: vec![],
    };
    let alice_detail = UserDetail {
        user: alice.clone(),
        grants: vec![
            fixture_grant(1, "*", "*", Effect::Allow),
            fixture_grant(2, "signature", "download", Effect::Deny),
        ],
        groups: vec![group.clone()],
    };
    let bob_detail = UserDetail {
        user: bob.clone(),
        grants: vec![],
        groups: vec![],
    };
    let mut service_key = fixture_key(0xB, "pipeline", &[("alert", "create", Effect::Allow)]);
    service_key.owner = None;
    let keys = [
        fixture_key(0xA, HOSTILE, &[("alert", "read", Effect::Allow)]),
        service_key,
    ];

    // what a grant gives
    let every = gives(&PermissionPattern::new("*", "*").expect("a pattern"));
    assert!(every.everything && every.escalates);
    assert_eq!(every.covers.len(), CATALOG.len());
    let alerts = gives(&PermissionPattern::new("alert", "*").expect("a pattern"));
    assert_eq!(
        alerts.covers,
        ["alert:create", "alert:queue", "alert:read", "alert:write"],
        "the catalog's order"
    );
    assert!(!alerts.escalates);
    assert_eq!(
        alerts.summary(false),
        "Gives alert:create, alert:queue, alert:read, alert:write."
    );
    assert_eq!(
        alerts.summary(true),
        "Takes away alert:create, alert:queue, alert:read, alert:write, whatever else allows them."
    );
    let none = gives(&PermissionPattern::new("alret", "read").expect("a pattern"));
    assert_eq!(none.summary(false), "Covers nothing ACE checks today.");
    assert!(gives(&PermissionPattern::new("user", "w*").expect("a pattern")).escalates);

    // the list
    let users = drawn_safely(&UsersPage {
        layout: layout(),
        view: users_view(
            &[alice_detail.clone(), bob_detail.clone()],
            &[group.clone(), other.clone()],
            &keys,
            false,
            true,
        ),
    });
    for part in [
        r#"<a href="/admin/users/00000000-0000-0000-0000-000000000001">alice</a>"#,
        r#"<a href="/admin/users/00000000-0000-0000-0000-000000000002">bob</a>"#,
        "<td><b>no</b></td>",
        &format!("<td>{HOSTILE_ESCAPED}</td>"),
        &format!(
            r#"allow <code>user:*</code> <span class="muted">(through {HOSTILE_ESCAPED})</span>"#
        ),
        "deny <code>signature:download</code>",
        &format!(
            r#"<a href="/admin/groups/00000000-0000-0000-0000-000000000006">{HOSTILE_ESCAPED}</a>"#
        ),
        "Keys with no owner",
        "<td>pipeline</td>",
        r#"<form method="post" action="/admin/users" class="fields">"#,
        r#"<form method="post" action="/admin/groups" class="fields">"#,
        r#"<a href="/admin/users?disabled=hide">Hide disabled users</a>"#,
    ] {
        assert!(users.contains(part), "{part}: {users}");
    }
    assert!(!users.contains(&format!(
        "<td>{HOSTILE_ESCAPED}</td>\n          <td>alert:read"
    )));
    let read_only = drawn_safely(&UsersPage {
        layout: layout(),
        view: users_view(
            &[alice_detail.clone(), bob_detail.clone()],
            std::slice::from_ref(&group),
            &keys,
            true,
            false,
        ),
    });
    assert!(!read_only.contains(">bob</a>"), "hidden: {read_only}");
    assert!(read_only.contains("Changing users and groups needs user:write."));
    assert!(
        !read_only.contains("<form method=\"post\" action=\"/admin"),
        "{read_only}"
    );
    assert!(read_only.contains(r#"<a href="/admin/users">Show disabled users</a>"#));

    // alice's own page: no Disable, and the note
    let own = drawn_safely(&UserPage {
        layout: layout(),
        view: user_view(
            &alice_detail,
            &[group.clone(), other.clone()],
            &keys,
            Some(alice.id),
            true,
        ),
    });
    for part in [
        "You can't disable yourself: another user with user:write has to.",
        "You can't take user:write from yourself",
        "Gives everything ACE checks, now and as permissions are added: full administration.",
        "With user:write they can change any grant, and give themselves *:*.",
        "Takes away signature:download, whatever else allows them.",
        &format!(r#"<span class="muted">through {HOSTILE_ESCAPED}</span>"#),
        r#"<input type="hidden" name="holder_kind" value="user">"#,
        r#"<input type="hidden" name="major" value="signature">"#,
        r#"<option value="00000000-0000-0000-0000-000000000007">readers</option>"#,
        r#"action="/admin/groups/00000000-0000-0000-0000-000000000006/members/00000000-0000-0000-0000-000000000001/remove""#,
        &format!("<td>{HOSTILE_ESCAPED}</td>"),
        r#"<a href="/admin/keys/00000000-0000-0000-0000-00000000000a">Edit</a>"#,
        r#"<option value="*:*">*:*: Everything ACE checks"#,
        "so they can give themselves <code>*:*</code>",
        &format!(r#"name="display_name" value="{HOSTILE_ESCAPED}""#),
    ] {
        assert!(own.contains(part), "{part}: {own}");
    }
    assert!(!own.contains(r#"name="enabled" value="false""#), "{own}");
    assert!(!own.contains("<td>pipeline</td>"), "only alice's keys");
    assert!(
        !own.contains(r#"name="scope" value="user:self""#),
        "no key holds user:self"
    );
    let theirs = drawn_safely(&UserPage {
        layout: layout(),
        view: user_view(
            &alice_detail,
            std::slice::from_ref(&group),
            &keys,
            Some(bob.id),
            true,
        ),
    });
    assert!(
        theirs.contains(r#"name="enabled" value="false""#),
        "{theirs}"
    );
    assert!(!theirs.contains("You can't disable yourself"));
    let disabled = drawn_safely(&UserPage {
        layout: layout(),
        view: user_view(
            &bob_detail,
            std::slice::from_ref(&group),
            &[],
            Some(alice.id),
            true,
        ),
    });
    assert!(
        disabled.contains(r#"name="enabled" value="true""#),
        "{disabled}"
    );
    assert!(disabled.contains("bob <span class=\"muted\">(disabled)</span>"));
    let looking = drawn_safely(&UserPage {
        layout: layout(),
        view: user_view(
            &alice_detail,
            std::slice::from_ref(&group),
            &keys,
            None,
            false,
        ),
    });
    assert!(
        !looking.contains("<form method=\"post\" action=\"/admin"),
        "{looking}"
    );

    // a group
    let group_page = drawn_safely(&GroupPage {
        layout: layout(),
        view: group_view(&group, &[alice.clone(), bob.clone()], true),
    });
    for part in [
        &format!("<h1>Group {HOSTILE_ESCAPED}</h1>"),
        r#"<a href="/admin/users/00000000-0000-0000-0000-000000000001">alice</a>"#,
        r#"<option value="00000000-0000-0000-0000-000000000002">bob</option>"#,
        "With user:write its members can change any grant",
        r#"<input type="hidden" name="holder_kind" value="group">"#,
        r#"action="/admin/groups/00000000-0000-0000-0000-000000000006/delete""#,
    ] {
        assert!(group_page.contains(part), "{part}: {group_page}");
    }

    // the hub
    let hub = drawn_safely(&HubPage {
        layout: layout(),
        modules: vec![],
    });
    assert!(hub.contains("You do not have access to any administration areas."));

    // the confirm
    let confirm = drawn_safely(&ConfirmGrantPage {
        layout: layout(),
        holder_kind: "group",
        holder_id: group.id.0,
        holder_name: HOSTILE.to_owned(),
        pattern: "user:*".to_owned(),
        gives: gives(&PermissionPattern::new("user", "*").expect("a pattern")),
        back: "/admin/groups/00000000-0000-0000-0000-000000000006".to_owned(),
    });
    for part in [
        &format!("Grant <code>user:*</code> to {HOSTILE_ESCAPED}?"),
        "Gives user:read, user:self, user:write.",
        &format!("every member of {HOSTILE_ESCAPED} can change any grant"),
        r#"<input type="hidden" name="confirm" value="yes">"#,
        r#"<input type="hidden" name="other" value="user:*">"#,
        r#"<a href="/admin/groups/00000000-0000-0000-0000-000000000006">Cancel</a>"#,
    ] {
        assert!(confirm.contains(part), "{part}: {confirm}");
    }

    // a key's edit
    let key = drawn_safely(&AdminKeyPage {
        layout: layout(),
        id: uuid::Uuid::from_u128(0xA),
        owner: Some(Named {
            id: alice.id.0,
            name: HOSTILE.to_owned(),
        }),
        back: "/admin/users/00000000-0000-0000-0000-000000000001".to_owned(),
        scope: scope_choices(&["alert:read".to_owned()]),
        draft: KeyDraft {
            name: HOSTILE.to_owned(),
            ticked: vec!["alert:read".to_owned()],
            other: HOSTILE.to_owned(),
        },
        inherit: true,
        denies: vec!["signature:download".to_owned()],
        problem: Some(HOSTILE.to_owned()),
    });
    for part in [
        r#"value="inherit" checked"#,
        r#"value="alert:read" checked"#,
        "This key is denied <code>signature:download</code>",
        &format!(r#"name="name" value="{HOSTILE_ESCAPED}""#),
        &format!(r#"<p class="error" role="alert">{HOSTILE_ESCAPED}</p>"#),
    ] {
        assert!(key.contains(part), "{part}: {key}");
    }

    // a secret, once
    let secret = SecretPage {
        layout: layout(),
        title: "New user",
        what: format!("The password for {HOSTILE}"),
        secret: "s3cret-value".to_owned(),
        hint: "hand it over",
        back: "/admin/users".to_owned(),
    };
    assert!(!format!("{secret:?}").contains("s3cret-value"));
    let secret = drawn_safely(&secret);
    assert_eq!(shown_secret(&secret), "s3cret-value");
    assert!(secret.contains(r#"<p data-workspace-return="secret"><a href="/admin/users">"#));
    assert!(secret.contains(&format!("The password for {HOSTILE_ESCAPED} is below.")));
}

async fn grant_effect(stack: &Stack, actor: &Actor, major: &str, minor: &str, effect: Effect) {
    let Actor::User { id, .. } = actor else {
        panic!("a user");
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new(major, minor).expect("a pattern"),
            effect,
        )
        .await
        .expect("grants");
}

/// The area through the server: signed out goes to the login; without `admin:read` every page and
/// form is 403 and the layout has no Admin link; with it the hub shows only what the viewer may open,
/// Users & Roles needs `user:read`, and its forms need `user:write`, each refusal changing nothing.
#[tokio::test]
async fn the_admin_area_needs_admin_read_then_each_page_s_own_permission() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    for (path, back) in [
        ("/admin", "/login?next=%2Fadmin"),
        ("/admin/users", "/login?next=%2Fadmin%2Fusers"),
    ] {
        let page = stack.get(path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(location(&page), back);
    }
    let post = stack
        .post("/admin/users", &[("username", "mallory")])
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&post), "/login");

    let session = session_of(&stack, "alice").await;
    let get = |path: &str| stack.get(path).header("cookie", cookie(&session)).send();
    let audit = stack.audit_count().await;
    for path in ["/admin", "/admin/users", "/admin/users/not-a-uuid"] {
        let page = get(path).await.expect("answered");
        assert_eq!(page.status(), StatusCode::FORBIDDEN, "{path}");
        assert!(page.text().await.expect("a page").contains("admin:read"));
    }
    for (path, form) in [
        (
            "/admin/users",
            vec![("username", "mallory"), ("password", PASSWORD)],
        ),
        ("/admin/groups", vec![("name", "mine")]),
    ] {
        let refused = stack
            .post(path, &form)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let home = get("/")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(!home.contains(r#"href="/admin""#), "{home}");

    grant_to(&stack, &alice, "admin", "read").await;
    let hub = get("/admin").await.expect("answered");
    assert_eq!(hub.status(), StatusCode::OK);
    let hub = hub.text().await.expect("a page");
    assert!(hub.contains("You do not have access to any administration areas."));
    assert!(
        hub.contains(r#"<a href="/admin" aria-current="page">Admin</a>"#),
        "{hub}"
    );
    let users = get("/admin/users").await.expect("answered");
    assert_eq!(users.status(), StatusCode::FORBIDDEN);
    assert!(users.text().await.expect("a page").contains("user:read"));

    grant_to(&stack, &alice, "user", "read").await;
    let hub = get("/admin")
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        hub.contains(r#"<a href="/admin/users"><b>Users &#38; Roles</b>"#),
        "{hub}"
    );
    let users = get("/admin/users").await.expect("answered");
    assert_eq!(users.status(), StatusCode::OK);
    let users = users.text().await.expect("a page");
    assert!(users.contains("Changing users and groups needs user:write."));
    assert!(users.contains(">alice</a>"), "{users}");

    let Actor::User { id: alice_id, .. } = &alice else {
        panic!("a user");
    };
    let alice_id = alice_id.0.to_string();
    let audit_now = stack.audit_count().await;
    for (what, path, form) in [
        (
            "a new user",
            "/admin/users".to_owned(),
            vec![
                ("username", "mallory"),
                ("password", PASSWORD),
                ("timezone", "UTC"),
            ],
        ),
        (
            "a new group",
            "/admin/groups".to_owned(),
            vec![("name", "mine")],
        ),
        (
            "granting herself *:*",
            "/admin/grants".to_owned(),
            vec![
                ("holder_kind", "user"),
                ("holder", alice_id.as_str()),
                ("effect", "allow"),
                ("permission", "*:*"),
            ],
        ),
        (
            "a reset",
            format!("/admin/users/{alice_id}/password"),
            vec![("password", "")],
        ),
    ] {
        let refused = stack
            .post(&path, &form)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{what}");
        let page = refused.text().await.expect("a page");
        assert!(page.contains("user:write"), "{what}: {page}");
        assert!(!page.contains(r#"id="secret""#), "{what}");
    }
    assert_eq!(stack.audit_count().await, audit_now, "nothing changed");
    assert_eq!(audit_now, audit + 2, "only the two grants");
    assert!(
        !stack
            .service
            .allowed(&alice, &ace_service::USER_WRITE)
            .await
            .expect("checks")
    );

    let nil = uuid::Uuid::nil();
    for (path, status) in [
        (
            "/admin/users/not-a-uuid".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (format!("/admin/users/{nil}"), StatusCode::NOT_FOUND),
        (format!("/admin/groups/{nil}"), StatusCode::NOT_FOUND),
        (format!("/admin/keys/{nil}"), StatusCode::NOT_FOUND),
        ("/admin/keys/nope".to_owned(), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            get(&path).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
}

/// Users through the area: made with a typed password or one made and shown once, their profile saved,
/// disabled and enabled, and their password reset, each with its one audit row; a refusal the service
/// gives draws the page again with its reason, and disabling yourself is refused.
#[tokio::test]
async fn users_are_made_changed_disabled_and_reset_through_the_admin_area() {
    let stack = stack().await;
    let boss = user(&stack, "boss").await;
    grant_to(&stack, &boss, "*", "*").await;
    let session = session_of(&stack, "boss").await;
    let post = |path: &str, form: &[(&str, &str)]| {
        stack.post(path, form).header("cookie", cookie(&session))
    };
    let page = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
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

    // made, with a typed password
    let audit = stack.audit_count().await;
    let made = post(
        "/admin/users",
        &[
            ("username", "Carol"),
            ("password", PASSWORD),
            ("display_name", HOSTILE),
            ("email", "carol@example.com"),
            ("timezone", "Europe/London"),
            ("queue", "<i>tier2</i>"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(made.status(), StatusCode::SEE_OTHER);
    let carol_page = location(&made).to_owned();
    assert!(carol_page.starts_with("/admin/users/") && carol_page.ends_with("?done=created"));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "create_user");
    let carol = stack
        .service
        .users(&boss, true)
        .await
        .expect("reads")
        .into_iter()
        .find(|user| user.username == "carol")
        .expect("carol");
    assert_eq!(carol.timezone, "Europe/London");
    assert_eq!(
        carol.queue, "<i>tier2</i>",
        "her default queue (PLAN.md 7.13)"
    );
    let carol_id = carol.id.0;
    let carol_session = session_of(&stack, "carol").await;
    let shown = page(carol_page).await;
    assert!(shown.contains("The user is made."), "{shown}");
    assert!(shown.contains(&format!(r#"value="{HOSTILE_ESCAPED}""#)));
    let listed = page("/admin/users".to_owned()).await;
    assert!(
        listed.contains(&format!("<td>{HOSTILE_ESCAPED}</td>")),
        "{listed}"
    );
    assert!(!listed.contains("<script>alert"));
    assert!(
        listed.contains("<td>&#60;i&#62;tier2&#60;/i&#62;</td>"),
        "{listed}"
    );

    // made, with one made for her, shown once
    let audit = stack.audit_count().await;
    let made = post(
        "/admin/users",
        &[("username", "dave"), ("password", ""), ("timezone", "UTC")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(made.status(), StatusCode::CREATED);
    assert_eq!(made.headers()["cache-control"], "no-store");
    assert!(made.headers().get(LOCATION).is_none(), "no redirect");
    let password = shown_secret(&made.text().await.expect("a page"));
    assert_eq!(password.len(), 48);
    assert_eq!(stack.audit_count().await, audit + 1);
    assert!(session_set(stack.log_in("dave", &password).await.headers()).is_some());
    let listed = page("/admin/users".to_owned()).await;
    assert!(!listed.contains(&password), "shown once");

    // refusals draw the page again, and change nothing
    let audit = stack.audit_count().await;
    for (what, form, status, says) in [
        (
            "a taken username",
            vec![
                ("username", "carol"),
                ("password", PASSWORD),
                ("timezone", "UTC"),
            ],
            StatusCode::CONFLICT,
            "No user was made: that username is taken.",
        ),
        (
            "a username that isn't one",
            vec![
                ("username", "carol smith"),
                ("password", PASSWORD),
                ("timezone", "UTC"),
            ],
            StatusCode::BAD_REQUEST,
            "No user was made: a username is 1 to 64 ASCII letters",
        ),
        (
            "a weak password",
            vec![
                ("username", "erin"),
                ("password", "short"),
                ("timezone", "UTC"),
            ],
            StatusCode::BAD_REQUEST,
            "No user was made: a password has to be at least 12 characters",
        ),
        (
            "an email that isn't one",
            vec![
                ("username", "erin"),
                ("password", PASSWORD),
                ("email", "erin"),
                ("timezone", "UTC"),
            ],
            StatusCode::BAD_REQUEST,
            "No user was made: an email is a name, an @ and a domain",
        ),
    ] {
        let response = post("/admin/users", &form).send().await.expect("answered");
        assert_eq!(response.status(), status, "{what}");
        let text = response.text().await.expect("a page");
        assert!(text.contains(says), "{what}: {text}");
        assert!(
            !text.contains(PASSWORD),
            "{what}: a password isn't drawn back"
        );
        assert!(!text.contains(r#"id="secret""#), "{what}");
    }
    let refilled = post(
        "/admin/users",
        &[
            ("username", "carol"),
            ("password", PASSWORD),
            ("display_name", "C"),
            ("timezone", "UTC"),
        ],
    )
    .send()
    .await
    .expect("answered")
    .text()
    .await
    .expect("a page");
    assert!(
        refilled.contains(r#"name="username" value="carol""#),
        "{refilled}"
    );
    assert!(refilled.contains(r#"name="display_name" value="C""#));
    let cross_site = stack
        .http
        .post(format!("{}/admin/users", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("username", "erin"), ("password", PASSWORD)])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit, "nothing changed");

    // the profile
    let profile = format!("/admin/users/{carol_id}/profile");
    let saved = post(
        &profile,
        &[
            ("display_name", "Carol"),
            ("email", "c@example.com"),
            ("timezone", "UTC"),
            ("queue", "triage"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&saved),
        format!("/admin/users/{carol_id}?done=profile")
    );
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "update_user");
    let same = post(
        &profile,
        &[
            ("display_name", "Carol"),
            ("email", "c@example.com"),
            ("timezone", "UTC"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&same),
        format!("/admin/users/{carol_id}?done=unchanged")
    );
    assert_eq!(
        stack.audit_count().await,
        audit + 1,
        "the same values write no row"
    );
    let refused = post(
        &profile,
        &[
            ("display_name", "Carol"),
            ("email", ""),
            ("timezone", "Mars/Olympus_Mons"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(
        refused
            .text()
            .await
            .expect("a page")
            .contains("Not saved: &#34;Mars/Olympus_Mons&#34; isn&#39;t an IANA timezone")
    );

    // disabled, which ends her session, and enabled
    let enabled = format!("/admin/users/{carol_id}/enabled");
    let audit = stack.audit_count().await;
    let off = post(&enabled, &[("enabled", "false")])
        .send()
        .await
        .expect("answered");
    assert_eq!(
        location(&off),
        format!("/admin/users/{carol_id}?done=disabled")
    );
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "set_user_enabled");
    let hers = stack
        .get("/preferences")
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(hers.status(), StatusCode::SEE_OTHER, "her session ended");
    let shown = page(format!("/admin/users/{carol_id}?done=disabled")).await;
    assert!(shown.contains("The user is disabled."), "{shown}");
    assert!(shown.contains(r#"name="enabled" value="true""#));
    let on = post(&enabled, &[("enabled", "true")])
        .send()
        .await
        .expect("answered");
    assert_eq!(
        location(&on),
        format!("/admin/users/{carol_id}?done=enabled")
    );
    assert_eq!(stack.audit_count().await, audit + 2);
    let bad = post(&enabled, &[("enabled", "maybe")])
        .send()
        .await
        .expect("answered");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // nobody disables themselves
    let Actor::User { id: boss_id, .. } = &boss else {
        panic!("a user");
    };
    let own = page(format!("/admin/users/{}", boss_id.0)).await;
    assert!(own.contains("You can't disable yourself"), "{own}");
    let audit = stack.audit_count().await;
    let refused = post(
        &format!("/admin/users/{}/enabled", boss_id.0),
        &[("enabled", "false")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let text = refused.text().await.expect("a page");
    assert!(
        text.contains(
            "Not changed: a user can&#39;t disable themselves: another user with user:write has to."
        ),
        "{text}"
    );
    assert_eq!(stack.audit_count().await, audit);
    assert!(
        stack
            .get("/admin")
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered")
            .status()
            .is_success()
    );

    // a reset, made and shown once, which ends her sessions
    let carol_session = session_of(&stack, "carol").await;
    let audit = stack.audit_count().await;
    let reset = format!("/admin/users/{carol_id}/password");
    let made = post(&reset, &[("password", "")])
        .send()
        .await
        .expect("answered");
    assert_eq!(made.status(), StatusCode::OK);
    assert_eq!(made.headers()["cache-control"], "no-store");
    assert!(made.headers().get(LOCATION).is_none());
    let text = made.text().await.expect("a page");
    assert!(
        text.contains("The new password for carol is below."),
        "{text}"
    );
    let password = shown_secret(&text);
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "reset_password");
    assert_eq!(
        stack
            .get("/preferences")
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered")
            .status(),
        StatusCode::SEE_OTHER
    );
    assert!(session_set(stack.log_in("carol", PASSWORD).await.headers()).is_none());
    assert!(session_set(stack.log_in("carol", &password).await.headers()).is_some());
    let audit = stack.audit_count().await;
    let weak = post(&reset, &[("password", "short")])
        .send()
        .await
        .expect("answered");
    assert_eq!(weak.status(), StatusCode::BAD_REQUEST);
    assert!(
        weak.text()
            .await
            .expect("a page")
            .contains("Not reset: a password has to be")
    );
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    let typed = post(&reset, &[("password", PASSWORD)])
        .send()
        .await
        .expect("answered");
    assert_eq!(
        location(&typed),
        format!("/admin/users/{carol_id}?done=password")
    );
    assert!(session_set(stack.log_in("carol", PASSWORD).await.headers()).is_some());
}

/// Groups, grants and keys through the area, each write with its one audit row: a group made, joined,
/// granted, left and deleted; an allow covering `user:write` confirmed before it's made; a grant revoked;
/// the administrator refused when a change would take their own `user:write`; and a key made with its
/// token shown once, changed and revoked.
#[tokio::test]
async fn groups_grants_and_keys_through_the_admin_area() {
    let stack = stack().await;
    let boss = user(&stack, "boss").await;
    grant_to(&stack, &boss, "*", "*").await;
    let carol = user(&stack, "carol").await;
    let Actor::User { id: carol_id, .. } = &carol else {
        panic!("a user");
    };
    let Actor::User { id: boss_id, .. } = &boss else {
        panic!("a user");
    };
    let (carol_id, boss_id) = (carol_id.0.to_string(), boss_id.0.to_string());
    let session = session_of(&stack, "boss").await;
    let post = |path: &str, form: &[(&str, &str)]| {
        stack.post(path, form).header("cookie", cookie(&session))
    };

    // a group, made
    let audit = stack.audit_count().await;
    let made = post("/admin/groups", &[("name", HOSTILE)])
        .send()
        .await
        .expect("answered");
    assert_eq!(made.status(), StatusCode::SEE_OTHER);
    let group_page = location(&made).to_owned();
    assert!(group_page.ends_with("?done=group"), "{group_page}");
    let group = group_page
        .trim_start_matches("/admin/groups/")
        .trim_end_matches("?done=group")
        .to_owned();
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "create_group");
    let shown = stack
        .get(&group_page)
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        shown.contains(&format!("<h1>Group {HOSTILE_ESCAPED}</h1>")),
        "{shown}"
    );
    for (name, status, says) in [
        (
            HOSTILE,
            StatusCode::CONFLICT,
            "No group was made: that group name is taken.",
        ),
        (
            " ",
            StatusCode::BAD_REQUEST,
            "No group was made: a group&#39;s name is 1 to 255",
        ),
    ] {
        let refused = post("/admin/groups", &[("name", name)])
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), status, "{name}");
        assert!(refused.text().await.expect("a page").contains(says));
    }
    assert_eq!(stack.audit_count().await, audit + 1);

    // joined, from the group's page and from the user's
    let joined = post(
        &format!("/admin/groups/{group}/members"),
        &[("user", &carol_id), ("back", "group")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&joined),
        format!("/admin/groups/{group}?done=joined")
    );
    assert_eq!(last_action(&stack).await, "add_group_member");
    let readers = stack
        .service
        .create_group(&boss, "readers")
        .await
        .expect("makes")
        .0;
    let joined = post(
        &format!("/admin/users/{carol_id}/groups"),
        &[("group", &readers.to_string())],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&joined),
        format!("/admin/users/{carol_id}?done=joined")
    );
    let audit = stack.audit_count().await;

    // a grant to the group
    let grant = |holder_kind: &str, holder: &str, extra: &[(&str, &str)]| {
        let mut form = vec![
            ("holder_kind", holder_kind.to_owned()),
            ("holder", holder.to_owned()),
        ];
        form.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
        stack
            .http
            .post(format!("{}/admin/grants", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(&session))
            .form(&form)
    };
    let granted = grant(
        "group",
        &group,
        &[("effect", "allow"), ("permission", "alert:read")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&granted),
        format!("/admin/groups/{group}?done=granted")
    );
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "grant");
    assert!(
        stack
            .service
            .allowed(&carol, &ace_service::ALERT_READ)
            .await
            .expect("checks")
    );
    let shown = stack
        .get(&format!("/admin/groups/{group}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(shown.contains("Gives alert:read."), "{shown}");
    for (what, holder_kind, holder, extra, says) in [
        (
            "both a choice and a pattern",
            "group",
            group.as_str(),
            vec![
                ("effect", "allow"),
                ("permission", "alert:read"),
                ("other", "alert:write"),
            ],
            "No grant was made: choose a permission or type a pattern, not both.",
        ),
        (
            "neither",
            "group",
            group.as_str(),
            vec![("effect", "allow")],
            "No grant was made: choose a permission or type a pattern.",
        ),
        (
            "text that isn't a pattern",
            "user",
            carol_id.as_str(),
            vec![("effect", "deny"), ("other", "alert")],
            "No grant was made: alert isn&#39;t a pattern, which is major:minor.",
        ),
    ] {
        let refused = grant(holder_kind, holder, &extra)
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{what}");
        let text = refused.text().await.expect("a page");
        assert!(text.contains(says), "{what}: {text}");
    }
    for form in [
        vec![
            ("holder_kind", "key"),
            ("holder", carol_id.as_str()),
            ("effect", "allow"),
            ("permission", "alert:read"),
        ],
        vec![
            ("holder_kind", "user"),
            ("holder", "nope"),
            ("effect", "allow"),
            ("permission", "alert:read"),
        ],
        vec![
            ("holder_kind", "user"),
            ("holder", carol_id.as_str()),
            ("effect", "maybe"),
            ("permission", "alert:read"),
        ],
    ] {
        let refused = post("/admin/grants", &form).send().await.expect("answered");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{form:?}");
    }
    let cross_site = stack
        .http
        .post(format!("{}/admin/grants", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[
            ("holder_kind", "user"),
            ("holder", carol_id.as_str()),
            ("effect", "allow"),
            ("permission", "*:*"),
        ])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audit + 1, "nothing more changed");

    // an allow covering user:write is confirmed first
    let asked = grant(
        "user",
        &carol_id,
        &[("effect", "allow"), ("permission", "user:write")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(asked.status(), StatusCode::OK);
    let text = asked.text().await.expect("a page");
    assert!(
        text.contains("Grant <code>user:write</code> to carol?"),
        "{text}"
    );
    assert!(text.contains("carol can change any grant, their own included"));
    assert_eq!(
        stack.audit_count().await,
        audit + 1,
        "asking writes nothing"
    );
    assert!(
        !stack
            .service
            .allowed(&carol, &ace_service::USER_WRITE)
            .await
            .expect("checks")
    );
    let confirmed = grant(
        "user",
        &carol_id,
        &[
            ("effect", "allow"),
            ("other", "user:write"),
            ("confirm", "yes"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&confirmed),
        format!("/admin/users/{carol_id}?done=granted")
    );
    assert_eq!(stack.audit_count().await, audit + 2);
    assert!(
        stack
            .service
            .allowed(&carol, &ace_service::USER_WRITE)
            .await
            .expect("checks")
    );
    let denied = grant(
        "user",
        &carol_id,
        &[("effect", "deny"), ("permission", "*:*")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&denied),
        format!("/admin/users/{carol_id}?done=granted"),
        "a deny isn't asked"
    );
    assert_eq!(stack.audit_count().await, audit + 3);

    // revoked
    let revoke = |holder_kind: &str, holder: &str, major: &str, minor: &str, effect: &str| {
        let form = [
            ("holder_kind", holder_kind.to_owned()),
            ("holder", holder.to_owned()),
            ("major", major.to_owned()),
            ("minor", minor.to_owned()),
            ("effect", effect.to_owned()),
        ];
        stack
            .http
            .post(format!("{}/admin/grants/revoke", stack.url))
            .header("origin", &stack.url)
            .header("cookie", cookie(&session))
            .form(&form)
    };
    for (major, minor, effect) in [("user", "write", "allow"), ("*", "*", "deny")] {
        let revoked = revoke("user", &carol_id, major, minor, effect)
            .send()
            .await
            .expect("answered");
        assert_eq!(
            location(&revoked),
            format!("/admin/users/{carol_id}?done=revoked")
        );
        assert_eq!(last_action(&stack).await, "revoke");
    }
    assert_eq!(stack.audit_count().await, audit + 5);
    let again = revoke("user", &carol_id, "user", "write", "allow")
        .send()
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
    let bad = revoke("user", &carol_id, "user:", "write", "allow")
        .send()
        .await
        .expect("answered");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // the administrator can't take their own user:write
    let audit = stack.audit_count().await;
    let refused = revoke("user", &boss_id, "*", "*", "allow")
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let text = refused.text().await.expect("a page");
    assert!(
        text.contains("Not revoked: that would take user:write from you, and only another user with user:write could give it back."),
        "{text}"
    );
    let refused = grant(
        "user",
        &boss_id,
        &[("effect", "deny"), ("permission", "user:write")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(
        refused
            .text()
            .await
            .expect("a page")
            .contains("would take user:write from you")
    );
    assert_eq!(stack.audit_count().await, audit, "nothing changed");
    assert!(
        stack
            .service
            .allowed(&boss, &ace_service::USER_WRITE)
            .await
            .expect("checks")
    );

    // left
    let left = post(
        &format!("/admin/groups/{group}/members/{carol_id}/remove"),
        &[("back", "user")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&left),
        format!("/admin/users/{carol_id}?done=left")
    );
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "remove_group_member");
    assert!(
        !stack
            .service
            .allowed(&carol, &ace_service::ALERT_READ)
            .await
            .expect("checks")
    );
    let again = post(
        &format!("/admin/groups/{group}/members/{carol_id}/remove"),
        &[],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(again.status(), StatusCode::NOT_FOUND);

    // a key, made and shown once
    grant_effect(&stack, &carol, "alert", "read", Effect::Allow).await;
    let keys = format!("/admin/users/{carol_id}/keys");
    let audit = stack.audit_count().await;
    for (what, form, says) in [
        (
            "user:self",
            vec![("name", "triage"), ("other", "user:self")],
            "No key was made: user:self is only ever a person&#39;s",
        ),
        (
            "text that isn't a pattern",
            vec![("name", "triage"), ("other", "alert")],
            "No key was made: alert isn&#39;t a pattern",
        ),
        (
            "no name",
            vec![("name", " "), ("scope", "alert:read")],
            "No key was made: an API key&#39;s name is 1 to 255 characters",
        ),
    ] {
        let refused = post(&keys, &form).send().await.expect("answered");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{what}");
        let text = refused.text().await.expect("a page");
        assert!(text.contains(says), "{what}: {text}");
        assert!(!text.contains("ace-rs-k_"), "{what}");
    }
    assert_eq!(stack.audit_count().await, audit);
    let made = post(
        &keys,
        &[
            ("name", "triage"),
            ("mode", "restricted"),
            ("scope", "alert:read"),
        ],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(made.status(), StatusCode::CREATED);
    assert_eq!(made.headers()["cache-control"], "no-store");
    assert!(made.headers().get(LOCATION).is_none());
    let token = shown_secret(&made.text().await.expect("a page"));
    assert!(token.starts_with("ace-rs-k_"));
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(last_action(&stack).await, "create_api_key");
    let as_key = stack
        .service
        .authenticate_api_key(&token)
        .await
        .expect("works");
    assert!(
        stack
            .service
            .allowed(&as_key, &ace_service::ALERT_READ)
            .await
            .expect("checks")
    );
    let key = stack.service.api_keys(&boss, None).await.expect("reads")[0]
        .id
        .0;
    let shown = stack
        .get(&format!("/admin/users/{carol_id}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(shown.contains("<td>triage</td>"), "{shown}");
    assert!(!shown.contains(&token), "shown once");

    // changed
    let edit = stack
        .get(&format!("/admin/keys/{key}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(edit.status(), StatusCode::OK);
    let edit = edit.text().await.expect("a page");
    assert!(edit.contains(r#"name="name" value="triage""#), "{edit}");
    assert!(edit.contains(r#"value="alert:read" checked"#));
    assert!(edit.contains(r#"value="restricted" checked"#));
    let refused = post(
        &format!("/admin/keys/{key}"),
        &[("name", "renamed"), ("other", "user:self")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let text = refused.text().await.expect("a page");
    assert!(
        text.contains("Not changed: user:self is only ever"),
        "{text}"
    );
    assert!(text.contains(r#"name="name" value="renamed""#));
    let changed = post(
        &format!("/admin/keys/{key}"),
        &[("name", "renamed"), ("mode", "inherit")],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&changed),
        format!("/admin/users/{carol_id}?done=key")
    );
    assert_eq!(stack.audit_count().await, audit + 2);
    assert_eq!(last_action(&stack).await, "set_api_key_scope");
    let now = &stack.service.api_keys(&boss, None).await.expect("reads")[0];
    assert_eq!(now.name, "renamed");
    assert_eq!(
        (now.grants[0].major.as_str(), now.grants[0].minor.as_str()),
        ("*", "*")
    );

    // revoked
    let revoked = post(
        &format!("/admin/keys/{key}/revoke"),
        &[("owner", &carol_id)],
    )
    .send()
    .await
    .expect("answered");
    assert_eq!(
        location(&revoked),
        format!("/admin/users/{carol_id}?done=key-revoked")
    );
    assert_eq!(stack.audit_count().await, audit + 3);
    assert_eq!(last_action(&stack).await, "revoke_api_key");
    assert!(stack.service.authenticate_api_key(&token).await.is_err());
    let again = post(&format!("/admin/keys/{key}/revoke"), &[])
        .send()
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::NOT_FOUND);

    // the group, deleted
    let deleted = post(&format!("/admin/groups/{group}/delete"), &[])
        .send()
        .await
        .expect("answered");
    assert_eq!(location(&deleted), "/admin/users?done=deleted");
    assert_eq!(stack.audit_count().await, audit + 4);
    assert_eq!(last_action(&stack).await, "delete_group");
    let again = post(&format!("/admin/groups/{group}/delete"), &[])
        .send()
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
}

fn command_run(id: i64, state: ace_service::CommandState, text: &str) -> ace_service::CommandRun {
    let at = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a time");
    ace_service::CommandRun {
        id,
        command: text.to_owned(),
        state,
        user: None,
        username: text.to_owned(),
        started_by: RecordedActor {
            kind: "user".to_owned(),
            id: "u".to_owned(),
            name: Some(text.to_owned()),
        },
        timeout_seconds: 30,
        exit_code: (state == ace_service::CommandState::Completed).then_some(2),
        error: Some(text.to_owned()),
        cancel_requested: false,
        cancelled_by: None,
        created_at: at,
        started_at: Some(at),
        deadline_at: Some(at + chrono::Duration::seconds(30)),
        finished_at: None,
    }
}

/// PLAN.md 5.12: the console, a run's page and its fragment draw a run's command, user, error and output
/// only as text, and a run's fragment polls only while the run hasn't ended.
#[test]
fn the_cli_pages_draw_a_run_as_text() {
    use ace_gui::cli::{ConsolePage, RunFragment, RunPage, console_view, run_view};
    use ace_service::{CommandDetail, CommandPage, CommandState};
    let layout = || Layout::new("n0nce", Theme::Dark, Some("alice".to_owned()), "/admin/cli");
    let running = CommandDetail {
        run: command_run(7, CommandState::Running, HOSTILE),
        output: format!("{HOSTILE}\n\u{fffd}"),
        output_truncated: true,
    };
    let console = drawn_safely(&ConsolePage {
        layout: layout(),
        view: console_view(
            &CommandPage {
                commands: vec![
                    running.run.clone(),
                    command_run(6, CommandState::Completed, "--help"),
                ],
                next: Some(6),
            },
            false,
        ),
    });
    for part in [
        r#"<form method="post" action="/admin/cli" class="fields" autocomplete="off">"#,
        r#"<a href="/admin/cli/7">7</a>"#,
        &format!("<code>{HOSTILE_ESCAPED}</code>"),
        "completed (exit 2)",
        r#"<a href="/admin/cli?after=6">Next</a>"#,
        r#"max="3600""#,
    ] {
        assert!(console.contains(part), "{part}: {console}");
    }
    let page = drawn_safely(&RunPage {
        layout: layout(),
        run: run_view(&running),
        problem: Some(HOSTILE.to_owned()),
    });
    for part in [
        &format!("<code>ace {HOSTILE_ESCAPED}</code>"),
        &format!(r#"<pre class="cli-output">{HOSTILE_ESCAPED}"#),
        r#"data-refresh="/admin/cli/7/output""#,
        r#"data-on-interval__duration.2s="!document.hidden && @get(el.dataset.refresh)""#,
        r#"action="/admin/cli/7/cancel""#,
        "It wrote more than the 1 MiB kept",
    ] {
        assert!(page.contains(part), "{part}: {page}");
    }
    let ended = CommandDetail {
        run: command_run(6, CommandState::TimedOut, "sleep"),
        output: String::new(),
        output_truncated: false,
    };
    let fragment = drawn_safely(&RunFragment {
        run: run_view(&ended),
    });
    assert!(
        fragment.starts_with(r#"<div id="cli-output">"#),
        "{fragment}"
    );
    assert!(
        !fragment.contains("data-on-interval"),
        "an ended run doesn't poll"
    );
    assert!(!fragment.contains("/cancel"), "nor can it be cancelled");
    assert!(fragment.contains("(no output)"));
    assert!(fragment.contains("timed out"));
}

/// PLAN.md 5.12: the CLI through the server. A start and a cancel are this site's posts, each one
/// audited write; the pages need `admin:read` and `cli:execute`; a refusal draws the form again or says
/// why, and writes nothing.
#[tokio::test]
async fn the_cli_starts_follows_and_cancels_a_command() {
    let stack = stack().await;
    let operator = user(&stack, "operator").await;
    grant_to(&stack, &operator, "admin", "read").await;
    grant_to(&stack, &operator, "cli", "execute").await;
    let admin_only = user(&stack, "admin-only").await;
    grant_to(&stack, &admin_only, "admin", "read").await;
    user(&stack, "nobody").await;
    let session = |name: &'static str| {
        let stack = &stack;
        async move { session_set(stack.log_in(name, PASSWORD).await.headers()).expect("a session") }
    };
    let (op, adm, none) = (
        session("operator").await,
        session("admin-only").await,
        session("nobody").await,
    );

    // the hub offers the CLI to whoever holds cli:execute
    let hub = stack
        .get("/admin")
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert!(
        hub.text()
            .await
            .expect("text")
            .contains(r#"href="/admin/cli""#)
    );
    let hub = stack
        .get("/admin")
        .header("cookie", cookie(&adm))
        .send()
        .await
        .expect("answered");
    assert!(
        !hub.text()
            .await
            .expect("text")
            .contains(r#"href="/admin/cli""#)
    );

    // a start from this site, which goes to the run's page
    let rows = stack.audit_count().await;
    let started = stack
        .post(
            "/admin/cli",
            &[("command", "ace --help"), ("timeout_seconds", "60")],
        )
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let page = location(&started).to_owned();
    let id: i64 = page
        .strip_prefix("/admin/cli/")
        .expect("a run")
        .parse()
        .expect("an id");
    assert_eq!(stack.audit_count().await, rows + 1);
    assert_eq!(last_action(&stack).await, "start_command");
    let run = stack
        .get(&page)
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert_eq!(run.status(), StatusCode::OK);
    let html = run.text().await.expect("text");
    assert!(html.contains("<code>ace --help</code>"), "{html}");
    assert!(html.contains("waiting for output"), "{html}");
    let console = stack
        .get("/admin/cli")
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert_eq!(console.status(), StatusCode::OK);
    assert!(
        console
            .text()
            .await
            .expect("text")
            .contains(&format!(r#"href="/admin/cli/{id}""#))
    );

    // the fragment its page polls, while the run is queued
    let fragment = stack
        .get(&format!("/admin/cli/{id}/output"))
        .header("cookie", cookie(&op))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(fragment.status(), StatusCode::OK);
    assert!(
        fragment
            .text()
            .await
            .expect("text")
            .contains("data-on-interval")
    );

    // refusals: a line the service won't take draws the form again with it, and writes nothing
    let rows = stack.audit_count().await;
    for (line, timeout) in [
        ("-c x node list", "10"),
        ("--help", "0"),
        ("--help", "soon"),
    ] {
        let refused = stack
            .post(
                "/admin/cli",
                &[("command", line), ("timeout_seconds", timeout)],
            )
            .header("cookie", cookie(&op))
            .send()
            .await
            .expect("answered");
        assert_eq!(
            refused.status(),
            StatusCode::BAD_REQUEST,
            "{line} {timeout}"
        );
        let html = refused.text().await.expect("text");
        assert!(html.contains("Nothing ran:"), "{html}");
        assert!(html.contains(&format!(r#"value="{timeout}""#)), "{html}");
    }
    // another site's post, a viewer without cli:execute or admin:read, and one signed out
    let cross = stack
        .http
        .post(format!("{}/admin/cli", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&op))
        .form(&[("command", "--help")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    for (token, path) in [
        (&adm, "/admin/cli".to_owned()),
        (&adm, page.clone()),
        (&none, "/admin/cli".to_owned()),
        (&none, page.clone()),
    ] {
        let refused = stack
            .get(&path)
            .header("cookie", cookie(token))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for token in [&adm, &none] {
        let refused = stack
            .post("/admin/cli", &[("command", "--help")])
            .header("cookie", cookie(token))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let refused = stack
            .post(&format!("/admin/cli/{id}/cancel"), &[])
            .header("cookie", cookie(token))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let refused = stack
            .get(&format!("/admin/cli/{id}/output"))
            .header("cookie", cookie(token))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    }
    let signed_out = stack.get(&page).send().await.expect("answered");
    assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);
    assert!(location(&signed_out).starts_with("/login?next="));
    let signed_out = stack
        .get(&format!("/admin/cli/{id}/output"))
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(signed_out.status(), StatusCode::UNAUTHORIZED);
    for (path, status) in [
        ("/admin/cli/x".to_owned(), StatusCode::BAD_REQUEST),
        (format!("/admin/cli/{}", i64::MAX), StatusCode::NOT_FOUND),
        ("/admin/cli?after=x".to_owned(), StatusCode::BAD_REQUEST),
        (
            format!("/admin/cli/{}/output", i64::MAX),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let answered = stack
            .get(&path)
            .header("cookie", cookie(&op))
            .send()
            .await
            .expect("answered");
        assert_eq!(answered.status(), status, "{path}");
    }
    assert_eq!(stack.audit_count().await, rows, "no refusal wrote");

    // a cancel ends the queued run, with its row; a second is a conflict on the run's page
    let cancelled = stack
        .post(&format!("/admin/cli/{id}/cancel"), &[])
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert_eq!(cancelled.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&cancelled), page);
    assert_eq!(last_action(&stack).await, "cancel_command");
    let rows = stack.audit_count().await;
    let again = stack
        .post(&format!("/admin/cli/{id}/cancel"), &[])
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert!(
        again
            .text()
            .await
            .expect("text")
            .contains("Nothing was cancelled")
    );
    assert_eq!(stack.audit_count().await, rows);
    let fragment = stack
        .get(&format!("/admin/cli/{id}/output"))
        .header("cookie", cookie(&op))
        .send()
        .await
        .expect("answered");
    let html = fragment.text().await.expect("text");
    assert!(html.contains("cancelled before a pool took it"), "{html}");
    assert!(!html.contains("data-on-interval"), "it no longer polls");
}

impl ace_sdk::Module for DetectionReader {
    const NAME: &'static str = "test_detection_reader";
    const INPUTS: &'static [ace_results::ObservableKind] = &[ace_results::ObservableKind::Fqdn];
    const LISTS: &'static [ace_sdk::lists::ListSpec] = &[ace_sdk::lists::ListSpec {
        name: "observable_detection",
        description: "the observables ACE detects",
        typed: true,
    }];
    type Output = ace_results::types::snort::SnortSignatureAnalysis;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ace_sdk::ModuleError> {
        Ok(DetectionReader)
    }
}

impl ace_sdk::Lookup for DetectionReader {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(
        &self,
        _: &ace_sdk::TaskContext<()>,
    ) -> Result<ace_sdk::Outcome<Self::Output>, ace_sdk::ModuleError> {
        Ok(ace_sdk::Outcome::Skipped("a stub".to_owned()))
    }
}

fn detection_fixture(id: i64, kind: &str, value: &str) -> ace_service::Detection {
    let at = chrono::DateTime::parse_from_rfc3339("2030-01-02T03:04:05Z")
        .expect("a time")
        .to_utc();
    ace_service::Detection {
        id,
        observable_type: kind.to_owned(),
        value: value.to_owned(),
        expires_at: Some(at),
        expired: true,
        context: HOSTILE.to_owned(),
        created_by: RecordedActor {
            kind: "user".to_owned(),
            id: "u".to_owned(),
            name: Some(HOSTILE.to_owned()),
        },
        created_at: at,
        modified_by: RecordedActor {
            kind: "user".to_owned(),
            id: "u".to_owned(),
            name: None,
        },
        modified_at: at,
        comments: vec![ObservableComment {
            id: 1,
            kind: kind.to_owned(),
            value: value.to_owned(),
            author: CommentAuthor {
                id: ace_service::UserId(uuid::Uuid::from_u128(1)),
                username: "alice".to_owned(),
                display_name: Some(HOSTILE.to_owned()),
            },
            created_by: RecordedActor {
                kind: "user".to_owned(),
                id: "u".to_owned(),
                name: None,
            },
            comment: HOSTILE.to_owned(),
            created_at: at,
            edited_at: None,
        }],
    }
}

/// The Observables page's view, called directly: ace3's filters, pager and table, each detection's
/// expiry and delete as forms that carry the filters back, hostile text escaped and nothing inline, and
/// without `detection:write` no forms. An expiry is typed as UTC.
#[test]
fn the_observables_page_draws_detections_as_text() {
    use ace_gui::detection::{DetectionSettingsPage, detection_view, parse_expiry};
    use ace_service::{DetectionFilter, DetectionPage, DetectionStatus, DetectionTypes};
    let filter = DetectionFilter {
        search: Some(HOSTILE.to_owned()),
        observable_type: Some("fqdn".to_owned()),
        status: DetectionStatus::All,
        page: 2,
        page_size: 25,
    };
    let page = || DetectionPage {
        items: vec![detection_fixture(7, "fqdn", HOSTILE)],
        total: 60,
        page: 2,
        page_size: 25,
        total_pages: 3,
    };
    let types = || DetectionTypes {
        present: vec!["fqdn".to_owned()],
        all: vec!["file".to_owned(), "fqdn".to_owned(), "ipv4".to_owned()],
    };
    let layout = || {
        Layout::new(
            "n0nce",
            Theme::Dark,
            Some("alice".to_owned()),
            "/admin/detection",
        )
    };
    let html = drawn_safely(&DetectionSettingsPage {
        layout: layout(),
        view: detection_view(&filter, page(), types(), true),
    });
    let query = "q=%22%3E%3Cscript%3Ealert%28%27x%27%29%3C%2Fscript%3E%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E%26amp%3B&#38;type=fqdn&#38;status=all&#38;page_size=25";
    for part in [
        "Showing 26–26 of 60",
        "Page 2 of 3",
        &format!(r#"<a href="/admin/detection?{query}&#38;page=1">First</a>"#),
        &format!(r#"<a href="/admin/detection?{query}&#38;page=3">Last</a>"#),
        r#"<option value="all" selected>all</option>"#,
        r#"<option value="25" selected>25</option>"#,
        r#"<option value="fqdn" selected>fqdn</option>"#,
        r#"<form method="post" action="/admin/detection" class="detection-add" autocomplete="off">"#,
        r#"<option value="ipv4">ipv4</option>"#,
        r#"action="/admin/detection/7/expiration""#,
        r#"<button type="submit" name="action" value="never">never</button>"#,
        r#"action="/admin/detection/7/delete""#,
        r#"<input type="hidden" name="page" value="2">"#,
        &format!(r#"<input type="hidden" name="q" value="{HOSTILE_ESCAPED}">"#),
        &format!("<code>{HOSTILE_ESCAPED}</code>"),
        "2030-01-02 03:04:05 UTC",
        r#"<span class="badge">expired</span>"#,
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }

    // a reader sees no forms, and an empty listing says so
    let empty = DetectionPage {
        items: Vec::new(),
        total: 0,
        page: 1,
        page_size: 50,
        total_pages: 1,
    };
    let html = drawn_safely(&DetectionSettingsPage {
        layout: layout(),
        view: detection_view(&DetectionFilter::default(), empty, types(), false),
    });
    assert!(
        !html.contains(r#"method="post" action="/admin/detection"#),
        "{html}"
    );
    assert!(html.contains("No matching detections"));
    assert!(html.contains("No detections found."));
    assert!(!html.contains("First"), "one page has no pager");

    // with no ruleset built the page says so, and nothing of an export shows
    assert!(html.contains("No ruleset has been built"), "{html}");

    // the YARA export of the detections (PLAN.md 7.16): the ruleset, each type's counts, and what was left
    // out with why, the compiler's error and the value as text
    let at_time = chrono::DateTime::parse_from_rfc3339("2030-01-02T03:04:05Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let mut view = detection_view(&DetectionFilter::default(), page(), types(), false);
    view.export = ace_gui::detection::export_view(ace_service::DetectionExport {
        ruleset: Some(ace_service::DetectionExportRuleset {
            key: "0123456789abcdef0123456789abcdef".to_owned(),
            commit: "c0ffee00c0ffee00c0ffee00".to_owned(),
            built_at: at_time,
        }),
        exported: 3,
        types: vec![ace_service::DetectionExportType {
            observable_type: "fqdn".to_owned(),
            detections: 3,
            strings: 6,
        }],
        skipped: vec![
            ace_service::DetectionExportSkipped {
                id: 9,
                observable_type: "url".to_owned(),
                value: Some(HOSTILE.to_owned()),
                error: HOSTILE.to_owned(),
            },
            ace_service::DetectionExportSkipped {
                id: 10,
                observable_type: "url".to_owned(),
                value: None,
                error: "the value is over 4096 bytes".to_owned(),
            },
        ],
        error: Some(HOSTILE.to_owned()),
    });
    let html = drawn_safely(&DetectionSettingsPage {
        layout: layout(),
        view,
    });
    for part in [
        "<h2>YARA export</h2>",
        "Ruleset <code>0123456789ab</code> of commit <code>c0ffee00c0ff</code>, built 2030-01-02 03:04:05 UTC, holds 3 detections as rules.",
        "<tr><td>fqdn</td><td>3</td><td>6</td></tr>",
        &format!(
            "<tr><td>url</td><td><code>{HOSTILE_ESCAPED}</code></td><td>{HOSTILE_ESCAPED}</td></tr>"
        ),
        r#"<tr><td>url</td><td><span class="muted">removed since</span></td><td>the value is over 4096 bytes</td></tr>"#,
        &format!(r#"<p class="error" role="alert">Nothing was exported: {HOSTILE_ESCAPED}</p>"#),
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    assert!(!html.contains("No ruleset has been built"));

    let at = |s| parse_expiry(s).map(|t| t.to_rfc3339());
    assert_eq!(
        at("2030-01-02 03:04:05"),
        Some("2030-01-02T03:04:05+00:00".to_owned())
    );
    assert_eq!(
        at("2030-01-02T03:04"),
        Some("2030-01-02T03:04:00+00:00".to_owned())
    );
    assert_eq!(
        at(" 2030-01-02 03:04:05 UTC "),
        Some("2030-01-02T03:04:05+00:00".to_owned())
    );
    assert_eq!(
        at("2030-01-02"),
        Some("2030-01-02T00:00:00+00:00".to_owned())
    );
    assert_eq!(at("tomorrow"), None);
}

/// PLAN.md 7.12: the Monitoring page's view, called directly: the scheduled tasks, each a link to its
/// runs, with a failed last run and one that's behind marked; the runs; and the checks' records. A run's
/// error and summary and a record's identifier and value are text other code wrote, drawn as text.
#[test]
fn the_monitoring_page_draws_runs_and_records_as_text() {
    use ace_gui::monitoring::{MAX_RECORDS_SHOWN, MonitoringPage, monitoring_view};
    use ace_service::{MonitorRecord, MonitoringState, ScheduledRun, ScheduledTask};
    use serde_json::json;
    let at = chrono::DateTime::parse_from_rfc3339("2030-01-02T03:04:05Z")
        .expect("a time")
        .to_utc();
    let task = |name: &str, outcome: Option<&str>, overdue: i64, running: bool| ScheduledTask {
        name: name.to_owned(),
        schedule: "*/5 * * * *".to_owned(),
        due_at: at,
        running,
        overdue_seconds: overdue,
        last_outcome: outcome.map(str::to_owned),
        last_started_at: Some(at),
        last_ended_at: outcome.map(|_| at),
        last_error: (outcome == Some("failed")).then(|| HOSTILE.to_owned()),
        last_node: Some("host/1".to_owned()),
        failures_since_success: if outcome == Some("failed") { 3 } else { 0 },
    };
    let run = |outcome: Option<&str>| ScheduledRun {
        id: 1,
        task: "bucket_gc".to_owned(),
        scheduled_for: at,
        node: HOSTILE.to_owned(),
        started_at: at,
        ended_at: outcome.map(|_| at),
        outcome: outcome.map(str::to_owned),
        error: (outcome == Some("failed")).then(|| HOSTILE.to_owned()),
        summary: Some(json!({"pool": HOSTILE, "deleted": 2})),
    };
    let record = |identifier: &str| MonitorRecord {
        task: "monitor_queue".to_owned(),
        path: "workload.queue".to_owned(),
        identifier: Some(identifier.to_owned()),
        value: json!({"module": identifier, "queued": 3}),
        emitted_at: at,
    };
    let state = MonitoringState {
        tasks: vec![
            task("bucket_gc", Some("failed"), 11_520, false),
            task("monitor_queue", Some("succeeded"), 30, true),
            task("never_ran", None, 0, false),
        ],
        runs: vec![run(Some("failed")), run(Some("succeeded")), run(None)],
        records: vec![record(HOSTILE)],
    };
    let layout = || {
        Layout::new(
            "n0nce",
            Theme::Dark,
            Some("alice".to_owned()),
            "/admin/monitoring",
        )
    };
    let html = drawn_safely(&MonitoringPage {
        layout: layout(),
        view: monitoring_view(state, Some("bucket_gc")),
    });
    // the value as JSON text, escaped: serde_json's own escaping of the quote, then the template's
    let value = json!({"module": HOSTILE, "queued": 3}).to_string();
    let escaped = |text: &str| {
        text.replace('&', "&#38;")
            .replace('<', "&#60;")
            .replace('>', "&#62;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;")
    };
    for part in [
        "<h1>Monitoring</h1>",
        r#"<td><a href="/admin/monitoring?task=bucket_gc">bucket_gc</a></td>"#,
        "<td><code>*/5 * * * *</code></td>",
        r#"<span class="nowrap">2030-01-02 03:04:05 UTC</span> <span class="badge">overdue 3h 12m</span>"#,
        r#"<td><span class="badge">failed</span></td>"#,
        "<td>3</td>",
        &format!("<td>{HOSTILE_ESCAPED}</td>"),
        // a task that is running and not a minute behind
        r#"<span class="nowrap">2030-01-02 03:04:05 UTC</span> <span class="badge">running</span></td>"#,
        "<td>succeeded</td>",
        "<h2>Runs of bucket_gc</h2>",
        r#"<p><a href="/admin/monitoring">Every task's runs</a></p>"#,
        "<td>running</td>",
        &format!(
            "<td><code>{}</code></td>",
            escaped(&json!({"pool": HOSTILE, "deleted": 2}).to_string())
        ),
        "<td><code>workload.queue</code></td>",
        &format!("<td><code>{}</code></td>", escaped(&value)),
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    assert!(!html.contains("aren't shown"));

    // nothing scheduled and nothing found says so; more records than the page draws are counted
    let html = drawn_safely(&MonitoringPage {
        layout: layout(),
        view: monitoring_view(MonitoringState::default(), None),
    });
    for part in [
        "No task has been scheduled yet.",
        "No runs.",
        "No check has run yet.",
        "<h2>Runs</h2>",
    ] {
        assert!(html.contains(part), "{part}: {html}");
    }
    let many = MonitoringState {
        records: (0..MAX_RECORDS_SHOWN + 7)
            .map(|n| record(&format!("m{n}")))
            .collect(),
        ..MonitoringState::default()
    };
    let view = monitoring_view(many, None);
    assert_eq!(
        (view.records.len(), view.records_left_out),
        (MAX_RECORDS_SHOWN, 7)
    );
    let html = drawn_safely(&MonitoringPage {
        layout: layout(),
        view,
    });
    assert!(html.contains("7 more aren't shown."), "{html}");

    // the page is where an operator learns of the per-root metrics events: their target, their
    // messages and every field the core emits in each, by the name it emits it under
    let module = ace_core::metrics::ModuleMetrics {
        event_type: ace_core::metrics::EVENT_TYPE_MODULE,
        timestamp: chrono::Utc::now(),
        root_uuid: uuid::Uuid::from_u128(7),
        pass: 1,
        module: "file_type".to_owned(),
        analysis_time_seconds: 0.5,
        percentage: 100.0,
        exec_count: 1,
        analyze_seconds: Some(0.25),
        cpu_seconds: Some(0.25),
        cache: Some(ace_core::metrics::CacheMetrics {
            cache_hit_count: 1,
            cache_miss_count: 1,
            cache_write_count_insert: 1,
            cache_write_bytes_compressed_sum: 100,
            cache_lookup_ms_sum: 1.0,
            cache_lookup_ms_max: 1.0,
        }),
    };
    let event = ace_core::metrics::RootMetrics {
        event_type: ace_core::metrics::EVENT_TYPE_ROOT,
        timestamp: chrono::Utc::now(),
        root_uuid: uuid::Uuid::from_u128(7),
        pass: 1,
        total_analysis_time_seconds: 0.5,
        pass_open_seconds: Some(1.5),
        alert_type: None,
        is_alert: false,
        queue: "default".to_owned(),
        observable_count: 0,
        observable_type_counts: std::collections::BTreeMap::new(),
        task_count: 0,
        failed_task_count: 0,
        outcome: ace_core::metrics::OUTCOME_COMPLETED,
        modules: vec![module.clone()],
    };
    let (root_table, module_table) = html
        .split_once(r#"<table class="keys metrics-module-fields">"#)
        .expect("a table of the module event's fields");
    let root_table = root_table
        .split_once(r#"<table class="keys metrics-fields">"#)
        .expect("a table of the root event's fields")
        .1;
    for (json, table, count) in [
        (event.to_json(), root_table, 14),
        (module.to_json(), module_table, 16),
    ] {
        let fields: serde_json::Value = serde_json::from_str(&json).expect("JSON");
        let fields = fields.as_object().expect("an object");
        assert_eq!(fields.len(), count, "{json}");
        for field in fields.keys() {
            assert!(
                table.contains(&format!("<tr><td><code>{field}</code></td><td>")),
                "the page doesn't describe the event's {field}"
            );
        }
        assert_eq!(
            table.matches("<tr><td><code>").count(),
            fields.len(),
            "the page describes a field the event doesn't have"
        );
    }
    contains_all(
        &html,
        &[
            &format!("<code>{}</code>", ace_core::metrics::TARGET),
            &format!("<code>{}</code>", ace_core::metrics::MESSAGE_PREFIX),
            &format!("<code>{}</code>", ace_core::metrics::MODULE_MESSAGE_PREFIX),
            "<code>ace_monitor</code>",
        ],
    );
}

/// PLAN.md 7.12: the Monitoring page through the server. It needs `admin:read` and `monitoring:read`, and
/// the hub offers it to whoever holds `monitoring:read`. It lists the scheduled tasks, their runs and the
/// checks' records, a task's runs alone when asked, and a query it can't read takes its default.
#[tokio::test]
async fn monitoring_is_read_through_the_admin_area() {
    let stack = detection_stack().await;
    let page = stack
        .get("/admin/monitoring")
        .send()
        .await
        .expect("answered");
    assert_eq!(page.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&page), "/login?next=%2Fadmin%2Fmonitoring");

    let watcher = user(&stack, "watcher").await;
    grant_to(&stack, &watcher, "admin", "read").await;
    grant_to(&stack, &watcher, "monitoring", "read").await;
    let admin_only = user(&stack, "admin-only").await;
    grant_to(&stack, &admin_only, "admin", "read").await;
    // monitoring:read alone doesn't enter the area
    let outsider = user(&stack, "outsider").await;
    grant_to(&stack, &outsider, "monitoring", "read").await;
    let (wt, adm, out) = (
        session_of(&stack, "watcher").await,
        session_of(&stack, "admin-only").await,
        session_of(&stack, "outsider").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    let refused = get(&out, "/admin/monitoring").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("admin:read"));
    let refused = get(&adm, "/admin/monitoring").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("monitoring:read"));
    let hub = text(get(&adm, "/admin").await.expect("answered")).await;
    assert!(!hub.contains(r#"href="/admin/monitoring""#), "{hub}");
    let hub = text(get(&wt, "/admin").await.expect("answered")).await;
    assert!(
        hub.contains(r#"<a href="/admin/monitoring"><b>Monitoring</b>"#),
        "{hub}"
    );

    let empty = get(&wt, "/admin/monitoring").await.expect("answered");
    assert_eq!(empty.status(), StatusCode::OK);
    let empty = text(empty).await;
    assert!(
        empty.contains("No task has been scheduled yet.")
            && empty.contains("No check has run yet.")
    );

    let pool = stack.test_db.db().pool();
    sqlx::query(
        "INSERT INTO scheduler.tasks (name, schedule, due_at)
         VALUES ('bucket_gc', '0 * * * *', now() + interval '1 hour'),
                ('monitor_queue', '* * * * *', now() - interval '2 hours')",
    )
    .execute(pool)
    .await
    .expect("tasks");
    for (task, outcome, error) in [
        ("bucket_gc", "succeeded", None),
        ("monitor_queue", "succeeded", None),
        ("bucket_gc", "failed", Some(HOSTILE)),
    ] {
        sqlx::query(
            "INSERT INTO scheduler.runs (task, scheduled_for, node, ended_at, outcome, error, summary)
             VALUES ($1, now(), 'host/1', now(), $2, $3, $4)",
        )
        .bind(task)
        .bind(outcome)
        .bind(error)
        .bind(serde_json::json!({"records": 1}))
        .execute(pool)
        .await
        .expect("a run");
    }
    sqlx::query(
        "INSERT INTO monitoring.records (task, path, identifier, value)
         VALUES ('monitor_queue', 'workload.queue', $1, $2)",
    )
    .bind(HOSTILE)
    .bind(serde_json::json!({"queued": 3}))
    .execute(pool)
    .await
    .expect("a record");

    let rows = stack.audit_count().await;
    let all = text(get(&wt, "/admin/monitoring").await.expect("answered")).await;
    for part in [
        r#"<td><a href="/admin/monitoring?task=bucket_gc">bucket_gc</a></td>"#,
        r#"<td><span class="badge">failed</span></td>"#,
        r#"<span class="badge">overdue 2h 0m</span>"#,
        &format!("<td>{HOSTILE_ESCAPED}</td>"),
        "<h2>Runs</h2>",
        "<td><code>workload.queue</code></td>",
        "<td><code>{&#34;queued&#34;:3}</code></td>",
    ] {
        assert!(all.contains(part), "{part}: {all}");
    }
    assert_eq!(
        all.matches("<td>host/1</td>").count(),
        3,
        "every task's runs"
    );
    let one = text(
        get(&wt, "/admin/monitoring?task=monitor_queue&runs=1")
            .await
            .expect("answered"),
    )
    .await;
    assert!(one.contains("<h2>Runs of monitor_queue</h2>"), "{one}");
    assert_eq!(one.matches("<td>host/1</td>").count(), 1);
    // a query that doesn't read takes its default: every task's runs
    let odd = get(&wt, "/admin/monitoring?task=%3Cscript%3E&runs=many")
        .await
        .expect("answered");
    assert_eq!(odd.status(), StatusCode::OK);
    let odd = text(odd).await;
    assert!(
        odd.contains("<h2>Runs</h2>") && !odd.contains("<script>alert"),
        "{odd}"
    );
    assert_eq!(odd.matches("<td>host/1</td>").count(), 3);
    assert_eq!(stack.audit_count().await, rows, "the page writes nothing");
}

/// Issue #77: operators with `monitoring:write` see Run now controls on `/admin/monitoring`,
/// can trigger idle tasks via same-origin POST (redirecting with a status notice and enabling
/// live Datastar polling via `/admin/monitoring/live`), and get 409 on running tasks while
/// read-only viewers see no buttons and are refused on POST.
#[tokio::test]
async fn monitoring_triggers_scheduled_tasks_and_refreshes_live() {
    let stack = detection_stack().await;
    let pool = stack.test_db.db().pool();

    let reader = user(&stack, "mon-reader").await;
    grant_to(&stack, &reader, "admin", "read").await;
    grant_to(&stack, &reader, "monitoring", "read").await;
    let operator = user(&stack, "mon-operator").await;
    grant_to(&stack, &operator, "admin", "read").await;
    grant_to(&stack, &operator, "monitoring", "read").await;
    grant_to(&stack, &operator, "monitoring", "write").await;
    let admin_only = user(&stack, "mon-admin-only").await;
    grant_to(&stack, &admin_only, "admin", "read").await;
    let no_admin = user(&stack, "mon-no-admin").await;
    grant_to(&stack, &no_admin, "monitoring", "read").await;
    grant_to(&stack, &no_admin, "monitoring", "write").await;
    let (rd, op, adm, outsider) = (
        session_of(&stack, "mon-reader").await,
        session_of(&stack, "mon-operator").await,
        session_of(&stack, "mon-admin-only").await,
        session_of(&stack, "mon-no-admin").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let post_same_origin = |session: &str, path: &str, form: &[(&str, &str)]| {
        stack
            .post(path, form)
            .header("cookie", cookie(session))
            .send()
    };
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(stack.test_db.db(), "nrd_refresh", "*/30 * * * *", &future)
        .await
        .expect("ensures nrd_refresh");
    ace_core::scheduler::ensure(stack.test_db.db(), "bucket_gc", "0 * * * *", &future)
        .await
        .expect("ensures bucket_gc");

    // Users without admin:read (even with monitoring:read + monitoring:write) are refused on both
    // the live fragment and the trigger POST, without changing due_at or writing an audit row.
    let due_before_outsider: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT due_at FROM scheduler.tasks WHERE name = 'nrd_refresh'")
            .fetch_one(pool)
            .await
            .expect("due_at");
    let audit_before_outsider = stack.audit_count().await;
    let outsider_live = get(&outsider, "/admin/monitoring/live")
        .await
        .expect("answered");
    assert_eq!(outsider_live.status(), StatusCode::FORBIDDEN);
    let outsider_run = post_same_origin(&outsider, "/admin/monitoring/tasks/nrd_refresh/run", &[])
        .await
        .expect("answered");
    assert_eq!(outsider_run.status(), StatusCode::FORBIDDEN);
    let due_after_outsider: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT due_at FROM scheduler.tasks WHERE name = 'nrd_refresh'")
            .fetch_one(pool)
            .await
            .expect("due_at");
    assert_eq!(due_after_outsider, due_before_outsider);
    assert_eq!(stack.audit_count().await, audit_before_outsider);

    // Reader sees no Action column or Run now button and is refused on POST.
    let reader_html = text(get(&rd, "/admin/monitoring").await.expect("answered")).await;
    assert!(!reader_html.contains("Run now"), "{reader_html}");
    assert!(
        !reader_html.contains("data-on-interval"),
        "idle tasks should not poll: {reader_html}"
    );
    let refused = post_same_origin(&rd, "/admin/monitoring/tasks/nrd_refresh/run", &[])
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("monitoring:write"));

    // Cross-site POST is refused even for operator.
    let cross_site = stack
        .http
        .post(format!(
            "{}/admin/monitoring/tasks/nrd_refresh/run",
            stack.url
        ))
        .header("cookie", cookie(&op))
        .header("origin", "https://evil.example")
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // Operator sees Run now buttons.
    let op_html = text(get(&op, "/admin/monitoring").await.expect("answered")).await;
    assert!(
        op_html.contains(r#"action="/admin/monitoring/tasks/nrd_refresh/run""#)
            && op_html.contains(">Run now</button>"),
        "{op_html}"
    );

    // Unknown task -> 404; invalid name -> 400.
    let missing = post_same_origin(&op, "/admin/monitoring/tasks/no_such_task/run", &[])
        .await
        .expect("answered");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let invalid = post_same_origin(&op, "/admin/monitoring/tasks/Bad-Name/run", &[])
        .await
        .expect("answered");
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    // Triggering nrd_refresh redirects with done=triggered, preserves query params, and audits.
    let audit_before = stack.audit_count().await;
    let triggered = post_same_origin(
        &op,
        "/admin/monitoring/tasks/nrd_refresh/run",
        &[("task", "nrd_refresh"), ("runs", "25")],
    )
    .await
    .expect("answered");
    assert_eq!(triggered.status(), StatusCode::SEE_OTHER);
    let loc = location(&triggered);
    assert_eq!(
        loc, "/admin/monitoring?task=nrd_refresh&runs=25&done=triggered",
        "{loc}"
    );
    assert_eq!(stack.audit_count().await, audit_before + 1);

    // Following redirect shows status notice and activates Datastar live polling.
    let after_html = text(get(&op, loc).await.expect("answered")).await;
    assert!(
        after_html.contains("Scheduled task marked due; the next scheduler tick will run it.")
            && after_html.contains(r#"id="monitoring-live""#)
            && after_html
                .contains(r#"data-refresh="/admin/monitoring/live?task=nrd_refresh&#38;runs=25""#)
            && after_html.contains("data-on-interval__duration.5s"),
        "{after_html}"
    );

    // Repeating while already due redirects with done=already_due and writes no extra audit row.
    let again = post_same_origin(&op, "/admin/monitoring/tasks/nrd_refresh/run", &[])
        .await
        .expect("answered");
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&again), "/admin/monitoring?done=already_due");
    assert_eq!(stack.audit_count().await, audit_before + 1);

    // While nrd_refresh is overdue (not yet claimed), /admin/monitoring/live keeps polling active
    // even without done=triggered.
    sqlx::query(
        "UPDATE scheduler.tasks SET due_at = now() - interval '5 seconds' WHERE name = 'nrd_refresh'",
    )
    .execute(pool)
    .await
    .expect("moves due_at into the past");
    let overdue_live = get(&op, "/admin/monitoring/live?task=nrd_refresh&runs=25")
        .await
        .expect("answered");
    assert_eq!(overdue_live.status(), StatusCode::OK);
    let overdue_html = text(overdue_live).await;
    assert!(
        overdue_html.contains("data-on-interval__duration.5s")
            && overdue_html.contains(r#"action="/admin/monitoring/tasks/nrd_refresh/run""#)
            && !overdue_html.contains(">Running</button>"),
        "{overdue_html}"
    );

    // Claim nrd_refresh so it is actively running.
    let claimed = ace_core::scheduler::claim(
        stack.test_db.db(),
        "nrd_refresh",
        "node/1",
        std::time::Duration::from_secs(300),
        &future,
    )
    .await
    .expect("claim")
    .expect("claimed");

    // Live fragment requires monitoring:read (admin-only gets 403) and shows disabled Running button.
    let live_denied = get(&adm, "/admin/monitoring/live").await.expect("answered");
    assert_eq!(live_denied.status(), StatusCode::FORBIDDEN);
    let live_ok = get(&op, "/admin/monitoring/live?task=nrd_refresh&runs=25")
        .await
        .expect("answered");
    assert_eq!(live_ok.status(), StatusCode::OK);
    let live_html = text(live_ok).await;
    assert!(
        live_html.contains(r#"id="monitoring-live""#)
            && live_html.contains("data-on-interval__duration.5s")
            && live_html.contains(r#"<button type="button" disabled>Running</button>"#)
            && live_html.contains(r#"action="/admin/monitoring/tasks/bucket_gc/run""#),
        "{live_html}"
    );

    // POST on a running task returns 409 Conflict with an alert banner and does not overwrite due_at.
    let due_while_running: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT due_at FROM scheduler.tasks WHERE name = 'nrd_refresh'")
            .fetch_one(pool)
            .await
            .expect("due_at");
    let conflict = post_same_origin(&op, "/admin/monitoring/tasks/nrd_refresh/run", &[])
        .await
        .expect("answered");
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict_html = text(conflict).await;
    assert!(
        conflict_html.contains(r#"class="error" role="alert""#)
            && conflict_html.contains("already running"),
        "{conflict_html}"
    );
    let due_after: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT due_at FROM scheduler.tasks WHERE name = 'nrd_refresh'")
            .fetch_one(pool)
            .await
            .expect("due_at");
    assert_eq!(due_after, due_while_running);

    // Finishing the run makes every task idle again, so /admin/monitoring/live drops polling and
    // restores the Run now button for nrd_refresh.
    assert!(
        ace_core::scheduler::finish(
            stack.test_db.db(),
            "nrd_refresh",
            claimed.run,
            ace_core::scheduler::Outcome::Succeeded,
            None,
            None,
        )
        .await
        .expect("finish")
    );
    let idle_live = get(&op, "/admin/monitoring/live?task=nrd_refresh&runs=25")
        .await
        .expect("answered");
    assert_eq!(idle_live.status(), StatusCode::OK);
    let idle_html = text(idle_live).await;
    assert!(
        !idle_html.contains("data-on-interval")
            && !idle_html.contains(">Running</button>")
            && idle_html.contains(r#"action="/admin/monitoring/tasks/nrd_refresh/run""#)
            && idle_html.contains(">Run now</button>"),
        "{idle_html}"
    );

    // /admin/monitoring/live must not query monitoring.records (R116-2), while the full page does.
    sqlx::query("ALTER TABLE monitoring.records RENAME TO records_gone")
        .execute(pool)
        .await
        .expect("renames monitoring.records");
    let live_without_records = get(&op, "/admin/monitoring/live?task=nrd_refresh&runs=25")
        .await
        .expect("answered");
    assert_eq!(live_without_records.status(), StatusCode::OK);
    let page_without_records = get(&op, "/admin/monitoring").await.expect("answered");
    assert_eq!(
        page_without_records.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

/// Issue #79: `/admin/cache` lists per-module stats, probe versions, and keyset-paged active
/// entries under `admin:read` + `cache:read`, escapes observable values, and gates entry and
/// confirmed module invalidations on `cache:write`.
#[tokio::test]
async fn admin_cache_inspects_filters_pages_and_invalidates_with_permissions() {
    let stack = detection_stack().await;
    let db = stack.test_db.db();

    let reader = user(&stack, "cache-reader").await;
    grant_to(&stack, &reader, "admin", "read").await;
    grant_to(&stack, &reader, "cache", "read").await;
    let operator = user(&stack, "cache-operator").await;
    grant_to(&stack, &operator, "admin", "read").await;
    grant_to(&stack, &operator, "cache", "read").await;
    grant_to(&stack, &operator, "cache", "write").await;
    let admin_only = user(&stack, "cache-admin-only").await;
    grant_to(&stack, &admin_only, "admin", "read").await;
    let no_admin = user(&stack, "cache-no-admin").await;
    grant_to(&stack, &no_admin, "cache", "read").await;
    grant_to(&stack, &no_admin, "cache", "write").await;
    let write_only = user(&stack, "cache-write-only").await;
    grant_to(&stack, &write_only, "admin", "read").await;
    grant_to(&stack, &write_only, "cache", "write").await;

    let (rd, op, adm, outsider, wo) = (
        session_of(&stack, "cache-reader").await,
        session_of(&stack, "cache-operator").await,
        session_of(&stack, "cache-admin-only").await,
        session_of(&stack, "cache-no-admin").await,
        session_of(&stack, "cache-write-only").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let post = |session: &str, path: &str, form: &[(&str, &str)]| {
        stack
            .post(path, form)
            .header("cookie", cookie(session))
            .send()
    };
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    // Hub tile visibility and admin:read / cache:read gates.
    let adm_hub = text(get(&adm, "/admin").await.expect("answered")).await;
    assert!(!adm_hub.contains(r#"href="/admin/cache""#), "{adm_hub}");
    let rd_hub = text(get(&rd, "/admin").await.expect("answered")).await;
    assert!(
        rd_hub.contains(r#"<a href="/admin/cache"><b>Analysis Cache</b>"#),
        "{rd_hub}"
    );
    assert_eq!(
        get(&adm, "/admin/cache").await.expect("answered").status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&outsider, "/admin/cache")
            .await
            .expect("answered")
            .status(),
        StatusCode::FORBIDDEN
    );

    // Seed active entries (one with HTML-hostile value) and probes.
    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("cached")
        .to_raw()
        .expect("raw");
    let keep = |byte: u8, module: &'static str, kind: &'static str, value: &'static str| {
        let res = res.clone();
        async move {
            let mut tx = db.begin().await.expect("begin");
            let id = ace_core::cache::keep(
                &mut tx,
                &ace_core::cache::Keep {
                    key: [byte; 32],
                    module,
                    observable_type: kind,
                    observable_value: value,
                    result: &res,
                    file_paths: Vec::new(),
                    ttl: std::time::Duration::from_secs(3600),
                },
            )
            .await
            .expect("keep");
            tx.commit().await.expect("commit");
            id
        }
    };
    let e1 = keep(
        0x71,
        "rdap_analyzer",
        "fqdn",
        "<script>xss</script>.example",
    )
    .await;
    let _e2 = keep(0x72, "rdap_analyzer", "fqdn", "second.example").await;
    let _e3 = keep(0x73, "nrd_analyzer", "fqdn", "third.example").await;
    {
        let mut tx = db.begin().await.expect("begin");
        let probes =
            std::collections::BTreeMap::from([("tool:tesseract".to_owned(), "5.4.1".to_owned())]);
        ace_core::cache::record_probes(&mut tx, "rdap_analyzer", &probes)
            .await
            .expect("probes");
        tx.commit().await.expect("commit");
    }

    // Read-only viewer sees summary, probes, escaped value, Next page, and NO write controls.
    let rd_html = text(get(&rd, "/admin/cache?limit=2").await.expect("answered")).await;
    assert!(rd_html.contains("rdap_analyzer"), "{rd_html}");
    assert!(rd_html.contains("5.4.1"), "{rd_html}");
    assert!(rd_html.contains("Next page"), "{rd_html}");
    assert!(!rd_html.contains("<script>xss</script>"), "{rd_html}");
    assert!(!rd_html.contains("/invalidate"), "{rd_html}");

    // Read-only viewer and outsider (cache:read + cache:write without admin:read) are refused on
    // confirm GET and both invalidate POSTs (R1-16).
    let audits_before = stack.audit_count().await;
    for refused_sess in [&rd, &outsider] {
        assert_eq!(
            get(
                refused_sess,
                "/admin/cache/modules/rdap_analyzer/invalidate"
            )
            .await
            .expect("answered")
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(
                refused_sess,
                &format!("/admin/cache/entries/{e1}/invalidate"),
                &[]
            )
            .await
            .expect("answered")
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(
                refused_sess,
                "/admin/cache/modules/rdap_analyzer/invalidate",
                &[]
            )
            .await
            .expect("answered")
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(
                refused_sess,
                "/admin/cache/modules/rdap_analyzer/invalidate",
                &[("confirm", "yes")]
            )
            .await
            .expect("answered")
            .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(stack.audit_count().await, audits_before);
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            ace_core::cache::find(&mut tx, &[0x71; 32])
                .await
                .expect("find")
                .is_some(),
            "refused invalidation must leave entries active"
        );
        assert!(
            ace_core::cache::find(&mut tx, &[0x72; 32])
                .await
                .expect("find")
                .is_some()
        );
    }

    // R1-20: invalid query renders inline error banner; invalid module/entry paths return 400;
    // admin:read + cache:write without cache:read sees the count-less confirmation page.
    let bad_cursor_resp = get(&rd, "/admin/cache?after=not-a-cursor")
        .await
        .expect("answered");
    assert_eq!(bad_cursor_resp.status(), StatusCode::OK);
    let bad_cursor_html = text(bad_cursor_resp).await;
    assert!(
        bad_cursor_html.contains(r#"class="error" role="alert""#)
            && bad_cursor_html.contains("not-a-cursor"),
        "{bad_cursor_html}"
    );
    assert_eq!(
        get(&op, "/admin/cache/modules/bad!mod/invalidate")
            .await
            .expect("answered")
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(
            &op,
            "/admin/cache/modules/bad!mod/invalidate",
            &[("confirm", "yes")]
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::BAD_REQUEST
    );
    for bad_id in ["0", "abc"] {
        assert_eq!(
            post(
                &op,
                &format!("/admin/cache/entries/{bad_id}/invalidate"),
                &[]
            )
            .await
            .expect("answered")
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let wo_confirm_resp = get(&wo, "/admin/cache/modules/rdap_analyzer/invalidate")
        .await
        .expect("answered");
    assert_eq!(wo_confirm_resp.status(), StatusCode::OK);
    let wo_confirm_html = text(wo_confirm_resp).await;
    assert!(
        wo_confirm_html
            .contains("This will expire every active cached entry for <code>rdap_analyzer</code>."),
        "{wo_confirm_html}"
    );

    // Operator sees escaped hostile entry and write controls.
    let op_html = text(
        get(&op, "/admin/cache?module=rdap_analyzer")
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        op_html.contains("&#60;script&#62;xss&#60;/script&#62;.example"),
        "{op_html}"
    );
    assert!(
        op_html.contains(r#"href="/admin/cache/modules/rdap_analyzer/invalidate""#),
        "{op_html}"
    );
    assert!(
        op_html.contains(&format!(r#"action="/admin/cache/entries/{e1}/invalidate""#)),
        "{op_html}"
    );

    // Per-entry invalidation expires e1, redirects preserving filter, and shows status notice.
    let entry_resp = post(
        &op,
        &format!("/admin/cache/entries/{e1}/invalidate"),
        &[("module", "rdap_analyzer")],
    )
    .await
    .expect("answered");
    assert_eq!(entry_resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&entry_resp);
    assert!(
        loc.contains("module=rdap_analyzer")
            && loc.contains("done=entry")
            && loc.contains("invalidated=1"),
        "{loc}"
    );
    let after_entry = text(get(&op, loc).await.expect("answered")).await;
    assert!(
        after_entry.contains("Invalidated 1 active cached entry."),
        "{after_entry}"
    );
    assert!(
        !after_entry.contains("xss&#60;/script&#62;"),
        "{after_entry}"
    );
    assert_eq!(stack.audit_count().await, audits_before + 1);

    // Per-module invalidation requires confirmation.
    let unconfirmed = post(&op, "/admin/cache/modules/rdap_analyzer/invalidate", &[])
        .await
        .expect("answered");
    assert_eq!(unconfirmed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&unconfirmed),
        "/admin/cache/modules/rdap_analyzer/invalidate"
    );
    let confirm_html = text(
        get(&op, "/admin/cache/modules/rdap_analyzer/invalidate")
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        confirm_html.contains("Invalidate cached results for <code>rdap_analyzer</code>?")
            && confirm_html.contains("<b>1</b> active cached entry"),
        "{confirm_html}"
    );

    let confirmed = post(
        &op,
        "/admin/cache/modules/rdap_analyzer/invalidate",
        &[("confirm", "yes")],
    )
    .await
    .expect("answered");
    assert_eq!(confirmed.status(), StatusCode::SEE_OTHER);
    let after_mod = text(get(&op, location(&confirmed)).await.expect("answered")).await;
    assert!(
        after_mod.contains("Invalidated 1 active cached entry.")
            && after_mod.contains("third.example")
            && !after_mod.contains("second.example"),
        "{after_mod}"
    );
    assert_eq!(stack.audit_count().await, audits_before + 2);
}

/// R2-2: when Postgres cancels a cache stats query (`ServiceError::Unavailable`), `/admin/cache`
/// returns HTTP 503 with the timeout message (never 500 "internal error"), and
/// `/admin/cache/modules/{module}/invalidate` still renders the count-less confirmation form so an
/// operator can invalidate a bloated module.
#[tokio::test]
async fn admin_cache_maps_unavailable_to_503_and_confirm_module_degrades() {
    async fn cancel_blocked_cache_query(pool: &sqlx::PgPool, lock_pid: i32) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND pid <> $1
                   AND wait_event_type = 'Lock'
                   AND query LIKE '%cache.results%'
                 LIMIT 1",
            )
            .bind(lock_pid)
            .fetch_optional(pool)
            .await
            .expect("query pg_stat_activity");
            if let Some(pid) = pid {
                let cancelled: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
                    .bind(pid)
                    .fetch_one(pool)
                    .await
                    .expect("pg_cancel_backend");
                assert!(cancelled, "pg_cancel_backend({pid}) returned false");
                return;
            }
            // hang guard: the concurrent HTTP request hits the table lock immediately; this only
            // stops a missing query from hanging the test
            assert!(
                std::time::Instant::now() < deadline,
                "blocked cache.results query never appeared in pg_stat_activity"
            );
            tokio::task::yield_now().await;
        }
    }

    let stack = detection_stack().await;
    let db = stack.test_db.db();
    let operator = user(&stack, "cache-timeout-operator").await;
    grant_to(&stack, &operator, "admin", "read").await;
    grant_to(&stack, &operator, "cache", "read").await;
    grant_to(&stack, &operator, "cache", "write").await;
    let op = session_of(&stack, "cache-timeout-operator").await;
    let get = |path: &str| stack.get(path).header("cookie", cookie(&op)).send();

    let mut lock_tx = db.begin().await.expect("begin lock tx");
    let lock_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(lock_tx.conn())
        .await
        .expect("lock pid");
    sqlx::query("LOCK TABLE cache.results IN ACCESS EXCLUSIVE MODE")
        .execute(lock_tx.conn())
        .await
        .expect("lock cache.results");

    let (page_resp, ()) = tokio::join!(
        get("/admin/cache"),
        cancel_blocked_cache_query(db.pool(), lock_pid),
    );
    let page_resp = page_resp.expect("answered");
    assert_eq!(page_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page_body = page_resp.text().await.expect("body");
    assert!(
        page_body.contains("reading the analysis cache summary took longer than")
            && !page_body.contains("internal error"),
        "{page_body}"
    );

    let (confirm_resp, ()) = tokio::join!(
        get("/admin/cache/modules/rdap_analyzer/invalidate"),
        cancel_blocked_cache_query(db.pool(), lock_pid),
    );
    let confirm_resp = confirm_resp.expect("answered");
    assert_eq!(confirm_resp.status(), StatusCode::OK);
    let confirm_body = confirm_resp.text().await.expect("confirm body");
    assert!(
        confirm_body
            .contains("This will expire every active cached entry for <code>rdap_analyzer</code>.")
            && confirm_body.contains(r#"name="confirm" value="yes""#),
        "{confirm_body}"
    );

    drop(lock_tx);
}

/// Issue #79: alert pages and result pages show an inline "Invalidate cache" control beside the
/// `cached` badge only when the viewer holds `cache:write`, and posting it expires the matching
/// `(module, observable_type, observable_value)` cache entry and audits the write.
#[tokio::test]
async fn alert_and_result_pages_expose_inline_cache_invalidation_for_cache_write() {
    let stack = detection_stack().await;
    let db = stack.test_db.db();
    let pool = db.pool();

    let viewer = user(&stack, "alert-cache-viewer").await;
    grant_to(&stack, &viewer, "alert", "read").await;
    let operator = user(&stack, "alert-cache-operator").await;
    grant_to(&stack, &operator, "alert", "read").await;
    grant_to(&stack, &operator, "cache", "write").await;
    let cache_only = user(&stack, "alert-cache-write-only").await;
    grant_to(&stack, &cache_only, "cache", "write").await;

    let (v_sess, op_sess, co_sess) = (
        session_of(&stack, "alert-cache-viewer").await,
        session_of(&stack, "alert-cache-operator").await,
        session_of(&stack, "alert-cache-write-only").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let post = |session: &str, path: &str, form: &[(&str, &str)]| {
        stack
            .post(path, form)
            .header("cookie", cookie(session))
            .send()
    };
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    // Create an alert with one fqdn observable, one cached rdap_analyzer result, and one live
    // nrd_analyzer result, plus a matching active cache.results row.
    let alert_id = uuid::Uuid::from_u128(0x7901);
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, description, alerted_at, event_time, event_time_source)
         VALUES ($1, 'correlation', 'Cached alert', now(), now(), 'now')",
    )
    .bind(alert_id)
    .execute(pool)
    .await
    .expect("root");
    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("RDAP cached")
        .to_raw()
        .expect("raw");
    let cached = async |alert_id: uuid::Uuid, value: &str, summary: &str, key: u8| {
        let obs_id: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value)
             VALUES ($1, 'fqdn', $2)
             RETURNING id",
        )
        .bind(alert_id)
        .bind(value)
        .fetch_one(pool)
        .await
        .expect("obs");
        let cached_result_id: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.results
                 (root_id, observable_id, module, analysis_type, schema_version, summary, details, cached_at)
             VALUES ($1, $2, 'rdap_analyzer', 'rdap', 1, $3, '{}'::jsonb, now() - interval '5 minutes')
             RETURNING id",
        )
        .bind(alert_id)
        .bind(obs_id)
        .bind(summary)
        .fetch_one(pool)
        .await
        .expect("cached result");
        let mut tx = db.begin().await.expect("begin");
        ace_core::cache::keep(
            &mut tx,
            &ace_core::cache::Keep {
                key: [key; 32],
                module: "rdap_analyzer",
                observable_type: "fqdn",
                observable_value: value,
                result: &res,
                file_paths: Vec::new(),
                ttl: std::time::Duration::from_secs(3600),
            },
        )
        .await
        .expect("keep");
        tx.commit().await.expect("commit");
        (obs_id, cached_result_id)
    };
    let (obs_id, cached_result_id) =
        cached(alert_id, "inline-cache.example", "RDAP cached", 0x79).await;
    let live_result_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details, cached_at)
         VALUES ($1, $2, 'nrd_analyzer', 'nrd', 1, 'NRD live', '{}'::jsonb, NULL)
         RETURNING id",
    )
    .bind(alert_id)
    .bind(obs_id)
    .fetch_one(pool)
    .await
    .expect("live result");

    let alert_path = format!("/alerts/{alert_id}?tree=full");
    let result_path = format!("/alerts/{alert_id}/results/{cached_result_id}");
    let invalidate_path = format!("/alerts/{alert_id}/results/{cached_result_id}/invalidate-cache");

    // Viewer without cache:write sees the cached badge but no invalidation form, and gets 403 on POST.
    let v_alert = text(get(&v_sess, &alert_path).await.expect("answered")).await;
    assert!(v_alert.contains(r#"class="cached""#), "{v_alert}");
    assert!(!v_alert.contains("Invalidate cache"), "{v_alert}");
    let v_res = text(get(&v_sess, &result_path).await.expect("answered")).await;
    assert!(v_res.contains(r#"class="cached""#), "{v_res}");
    assert!(!v_res.contains("Invalidate cache"), "{v_res}");
    assert_eq!(
        post(&v_sess, &invalidate_path, &[])
            .await
            .expect("answered")
            .status(),
        StatusCode::FORBIDDEN
    );

    // R1-16: user with cache:write alone (no alert:read) gets 403 without expiring or auditing.
    let audits_before_co = stack.audit_count().await;
    assert_eq!(
        post(&co_sess, &invalidate_path, &[])
            .await
            .expect("answered")
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(stack.audit_count().await, audits_before_co);
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            ace_core::cache::find(&mut tx, &[0x79; 32])
                .await
                .expect("find")
                .is_some(),
            "cache:write without alert:read must not expire cache entry"
        );
    }

    // R1-17: live alert stream includes inline invalidation only for cache:write viewers.
    let within = std::time::Duration::from_secs(10);
    let mut op_stream = stack
        .open_stream(
            &format!("/alerts/{alert_id}/live?v=none&o=&t=full"),
            &op_sess,
        )
        .await;
    assert_eq!(op_stream.status(), StatusCode::OK);
    let (op_patch, _) = read_stream(&mut op_stream, within, |text| text.contains("\n\n")).await;
    assert!(
        op_patch.contains(&invalidate_path),
        "live stream must render inline invalidation for cache:write: {op_patch}"
    );
    drop(op_stream);
    let mut v_stream = stack
        .open_stream(
            &format!("/alerts/{alert_id}/live?v=none&o=&t=full"),
            &v_sess,
        )
        .await;
    assert_eq!(v_stream.status(), StatusCode::OK);
    let (v_patch, _) = read_stream(&mut v_stream, within, |text| text.contains("\n\n")).await;
    assert!(
        !v_patch.contains("Invalidate cache"),
        "live stream must omit inline invalidation without cache:write: {v_patch}"
    );
    drop(v_stream);

    // Operator with alert:read + cache:write (no admin:read) sees the inline button only on the cached result.
    let op_alert = text(get(&op_sess, &alert_path).await.expect("answered")).await;
    assert!(op_alert.contains(&invalidate_path), "{op_alert}");
    assert!(
        !op_alert.contains(&format!(
            "/alerts/{alert_id}/results/{live_result_id}/invalidate-cache"
        )),
        "non-cached result must not render an invalidation button"
    );
    let op_res = text(get(&op_sess, &result_path).await.expect("answered")).await;
    assert!(op_res.contains(&invalidate_path), "{op_res}");

    // Missing result id returns 404.
    assert_eq!(
        post(
            &op_sess,
            &format!("/alerts/{alert_id}/results/999999/invalidate-cache"),
            &[]
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::NOT_FOUND
    );

    // Posting from the alert tree expires the cache row, audits the write, and redirects with notice.
    let audits_before = stack.audit_count().await;
    let resp = post(&op_sess, &invalidate_path, &[])
        .await
        .expect("answered");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&resp);
    assert_eq!(
        loc,
        format!("/alerts/{alert_id}?cache_invalidated=1#r{cached_result_id}")
    );
    assert_eq!(stack.audit_count().await, audits_before + 1);
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            ace_core::cache::find(&mut tx, &[0x79; 32])
                .await
                .expect("find")
                .is_none(),
            "cache entry must miss after inline invalidation"
        );
    }
    let notice_page = text(
        get(&op_sess, &format!("/alerts/{alert_id}?cache_invalidated=1"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        notice_page.contains("Invalidated 1 cached entry;"),
        "{notice_page}"
    );

    // Repeating from the result page returns 0 invalidated and writes no duplicate audit row.
    let res_post = post(&op_sess, &invalidate_path, &[("return_to", "result")])
        .await
        .expect("answered");
    assert_eq!(res_post.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&res_post),
        format!("/alerts/{alert_id}/results/{cached_result_id}?cache_invalidated=0")
    );
    assert_eq!(stack.audit_count().await, audits_before + 1);
    let res_notice = text(get(&op_sess, location(&res_post)).await.expect("answered")).await;
    assert!(
        res_notice.contains("No active cached entry remained"),
        "{res_notice}"
    );

    // A result reached through the preview can lie past the full tree's limit.
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'filler' || i || '.example' FROM generate_series(1, $2) i",
    )
    .bind(alert_id)
    .bind(ace_service::MAX_TREE_OBSERVABLES)
    .execute(pool)
    .await
    .expect("oversized tree");
    let (tail, result) = cached(alert_id, "tail.example", "Cached tail", 0x7b).await;
    sqlx::query(
        "INSERT INTO analysis.detections(root_id, observable_id, description)
         VALUES ($1, $2, 'Tail finding')",
    )
    .bind(alert_id)
    .bind(tail)
    .execute(pool)
    .await
    .expect("detection");
    let base = format!("/alerts/{alert_id}");
    let branch = format!("{base}/observables/{tail}");
    let selected = format!("{base}/results/{result}?observable={tail}");
    let action = format!("{base}/results/{result}/invalidate-cache");
    let preview = text(
        get(&op_sess, &format!("{base}/preview"))
            .await
            .expect("preview"),
    )
    .await;
    assert!(preview.contains(&branch));
    assert!(
        text(get(&op_sess, &branch).await.expect("branch"))
            .await
            .contains(&selected)
    );
    let page = text(get(&op_sess, &selected).await.expect("result")).await;
    let form = page
        .split(&action)
        .nth(1)
        .expect("invalidation form")
        .split("</form>")
        .next()
        .expect("form");
    let before = stack.audit_count().await;
    for wrong in [obs_id.to_string(), format!("{tail}&other=1")] {
        let refused = post(
            &op_sess,
            &action,
            &[("return_to", "result"), ("observable", &wrong)],
        )
        .await
        .expect("answered");
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "{wrong}");
    }
    assert_eq!(stack.audit_count().await, before);
    assert!(form.contains(r#"name="return_to" value="result""#));
    let value = form
        .split("<input")
        .find(|input| input.contains(r#"name="observable""#))
        .and_then(|input| attribute(input, "value"))
        .expect("selected observable");
    assert_eq!(value, tail.to_string());
    let response = post(
        &op_sess,
        &format!("{action}?workspace=classic"),
        &[("return_to", "result"), ("observable", &value)],
    )
    .await
    .expect("invalidated");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let next = location(&response);
    assert!(next.contains("cache_invalidated=1"));
    assert!(next.contains("&workspace=classic"));
    let after = get(&op_sess, next).await.expect("redirect");
    assert_eq!(after.status(), StatusCode::OK, "redirect to {next}");
    let notice = text(after).await;
    assert!(notice.contains("Cached tail"));
    assert!(notice.contains("Invalidated 1 cached entry;"));

    // R1-12: on a prunable alert viewed with ?tree=full, inline invalidation of a cached result
    // outside a detection branch preserves tree=full so #r{id} remains in the rendered tree.
    let prunable_id = uuid::Uuid::from_u128(0x7902);
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, description, alerted_at, event_time, event_time_source)
         VALUES ($1, 'correlation', 'Prunable cached alert', now(), now(), 'now')",
    )
    .bind(prunable_id)
    .execute(pool)
    .await
    .expect("prunable root");
    let det_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'detected.example') RETURNING id",
    )
    .bind(prunable_id)
    .fetch_one(pool)
    .await
    .expect("det obs");
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, description)
         VALUES ($1, $2, 'known malicious')",
    )
    .bind(prunable_id)
    .bind(det_obs)
    .execute(pool)
    .await
    .expect("detection");
    let (_, benign_cached_id) =
        cached(prunable_id, "benign-cached.example", "RDAP benign", 0x7a).await;

    let prunable_full_html = text(
        get(&op_sess, &format!("/alerts/{prunable_id}?tree=full"))
            .await
            .expect("answered"),
    )
    .await;
    assert!(
        prunable_full_html.contains(r#"<input type="hidden" name="tree" value="full">"#),
        "prunable full tree inline invalidation form must carry tree=full: {prunable_full_html}"
    );
    let prunable_inv_resp = post(
        &op_sess,
        &format!("/alerts/{prunable_id}/results/{benign_cached_id}/invalidate-cache"),
        &[("tree", "full")],
    )
    .await
    .expect("answered");
    assert_eq!(prunable_inv_resp.status(), StatusCode::SEE_OTHER);
    let prunable_loc = location(&prunable_inv_resp);
    assert_eq!(
        prunable_loc,
        format!("/alerts/{prunable_id}?tree=full&cache_invalidated=1#r{benign_cached_id}")
    );
    let prunable_after = text(
        get(
            &op_sess,
            prunable_loc
                .split('#')
                .next()
                .expect("path before fragment"),
        )
        .await
        .expect("answered"),
    )
    .await;
    assert!(
        prunable_after.contains(&format!(r#"id="r{benign_cached_id}""#)),
        "redirect target must keep the full tree with #r{benign_cached_id}: {prunable_after}"
    );
}

/// PLAN.md 7.6: the Observables page through the server. It needs `admin:read` and `detection:read`,
/// and the hub offers it to whoever holds `detection:read`; adding, setting an expiry and removing are
/// this site's posts under `detection:write`, each one audited write that goes back to the page with its
/// filters; a refusal draws the page again with the service's reason and what was typed, or says why,
/// and writes nothing.
#[tokio::test]
async fn detections_are_added_expired_and_removed_through_the_admin_area() {
    let stack = detection_stack().await;
    let page = stack
        .get("/admin/detection")
        .send()
        .await
        .expect("answered");
    assert_eq!(page.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&page), "/login?next=%2Fadmin%2Fdetection");

    let editor = user(&stack, "editor").await;
    grant_to(&stack, &editor, "admin", "read").await;
    grant_to(&stack, &editor, "detection", "read").await;
    grant_to(&stack, &editor, "detection", "write").await;
    let reader = user(&stack, "reader").await;
    grant_to(&stack, &reader, "admin", "read").await;
    grant_to(&stack, &reader, "detection", "read").await;
    let admin_only = user(&stack, "admin-only").await;
    grant_to(&stack, &admin_only, "admin", "read").await;
    user(&stack, "nobody").await;
    let (ed, rd, adm, none) = (
        session_of(&stack, "editor").await,
        session_of(&stack, "reader").await,
        session_of(&stack, "admin-only").await,
        session_of(&stack, "nobody").await,
    );
    let get = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let text = |response: reqwest::Response| async move { response.text().await.expect("a page") };

    // who sees what
    let refused = get(&none, "/admin/detection").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("admin:read"));
    let refused = get(&adm, "/admin/detection").await.expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("detection:read"));
    let hub = text(get(&adm, "/admin").await.expect("answered")).await;
    assert!(!hub.contains(r#"href="/admin/detection""#), "{hub}");
    let hub = text(get(&rd, "/admin").await.expect("answered")).await;
    assert!(
        hub.contains(r#"<a href="/admin/detection"><b>Observables</b>"#),
        "{hub}"
    );
    let read = get(&rd, "/admin/detection").await.expect("answered");
    assert_eq!(read.status(), StatusCode::OK);
    let read = text(read).await;
    assert!(read.contains("No detections found."));
    assert!(
        !read.contains(r#"method="post" action="/admin/detection"#),
        "a reader has no forms"
    );

    // a post the reader, a cross-site page or an outsider makes writes nothing
    let rows = stack.audit_count().await;
    let add_form = [
        ("observable_type", "fqdn"),
        ("value", HOSTILE),
        ("expires", ""),
        ("context", ""),
        ("q", "evil"),
        ("status", "all"),
        ("page_size", "25"),
        ("page", "1"),
    ];
    let refused = stack
        .post("/admin/detection", &add_form)
        .header("cookie", cookie(&rd))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text(refused).await.contains("detection:write"));
    let cross_site = stack
        .http
        .post(format!("{}/admin/detection", stack.url))
        .header("cookie", cookie(&ed))
        .header("origin", "https://evil.example")
        .form(&add_form)
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let refused = stack
        .post("/admin/detection", &add_form)
        .header("cookie", cookie(&none))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, rows, "nothing refused has a row");

    // an add goes back to the page with its filters
    let post = |path: String, form: Vec<(&'static str, String)>| {
        let stack = &stack;
        let ed = ed.clone();
        async move {
            let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            stack
                .post(&path, &form)
                .header("cookie", cookie(&ed))
                .send()
                .await
                .expect("answered")
        }
    };
    let owned = |form: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
        form.iter().map(|(k, v)| (*k, (*v).to_owned())).collect()
    };
    let added = post("/admin/detection".to_owned(), owned(&add_form)).await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&added),
        "/admin/detection?q=evil&status=all&page_size=25&page=1&done=added"
    );
    assert_eq!(stack.audit_count().await, rows + 1);
    assert_eq!(last_action(&stack).await, "create_detection");
    let shown = text(
        get(&ed, "/admin/detection?done=added")
            .await
            .expect("answered"),
    )
    .await;
    assert!(shown.contains("The detection is added."), "{shown}");
    assert!(shown.contains(&format!("<code>{HOSTILE_ESCAPED}</code>")));
    assert!(shown.contains("manually added by editor"), "{shown}");
    let id: i64 = sqlx::query_scalar(
        "SELECT id FROM lists.entries WHERE list = 'observable_detection' AND value = $1",
    )
    .bind(HOSTILE)
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("the entry");

    // the YARA export (PLAN.md 7.16): no ruleset yet, then one whose export left this detection out
    assert!(shown.contains("<h2>YARA export</h2>"), "{shown}");
    assert!(shown.contains("No ruleset has been built"), "{shown}");
    sqlx::query(
        "INSERT INTO yara.rulesets
             (key, commit, tree, sources_sha256, yara_x_version, files, left_out, qa_rules,
              signatures, detection_export)
         VALUES (repeat('b', 64), 'c0ffee', 'tree', 'sources', $1, '[]', '[]', '[]', '[]', $2)",
    )
    .bind(ace_core::rulesets::YARA_X_VERSION)
    .bind(serde_json::json!({
        "types": [{"type": "ipv4", "detections": 2, "strings": 4}],
        "skipped": [{"id": id, "type": "fqdn", "error": HOSTILE}],
        "error": null,
    }))
    .execute(stack.test_db.db().pool())
    .await
    .expect("a ruleset");
    let shown = text(get(&ed, "/admin/detection").await.expect("answered")).await;
    for part in [
        "Ruleset <code>bbbbbbbbbbbb</code> of commit <code>c0ffee</code>",
        "holds 2 detections as rules",
        "<tr><td>ipv4</td><td>2</td><td>4</td></tr>",
        &format!(
            "<tr><td>fqdn</td><td><code>{HOSTILE_ESCAPED}</code></td><td>{HOSTILE_ESCAPED}</td></tr>"
        ),
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    sqlx::query("DELETE FROM yara.rulesets")
        .execute(stack.test_db.db().pool())
        .await
        .expect("removes it");

    // refusals draw the page again with the reason and what was typed
    for (form, status, says) in [
        (
            vec![
                ("observable_type", "no_such_type"),
                ("value", "typed.example"),
            ],
            StatusCode::BAD_REQUEST,
            "no observable type",
        ),
        (
            vec![("observable_type", "file"), ("value", "typed.example")],
            StatusCode::BAD_REQUEST,
            "not a file value",
        ),
        (
            vec![
                ("observable_type", "fqdn"),
                ("value", "typed.example"),
                ("expires", "soon"),
            ],
            StatusCode::BAD_REQUEST,
            "An expiry is a UTC time",
        ),
        (
            vec![("observable_type", "fqdn"), ("value", HOSTILE)],
            StatusCode::CONFLICT,
            "a detection already exists",
        ),
    ] {
        let refused = post("/admin/detection".to_owned(), owned(&form)).await;
        assert_eq!(refused.status(), status, "{says}");
        let page = text(refused).await;
        assert!(page.contains(says), "{says}: {page}");
        assert!(
            page.contains(r#"value="typed.example""#) || says.starts_with("a detection"),
            "{page}"
        );
    }
    assert_eq!(stack.audit_count().await, rows + 1);

    // an expiry, never, the same again, one that passed and one that isn't a time
    let expiration = format!("/admin/detection/{id}/expiration");
    let set = post(
        expiration.clone(),
        owned(&[("expires", "2999-01-02 03:04:05"), ("action", "set")]),
    )
    .await;
    assert_eq!(set.status(), StatusCode::SEE_OTHER);
    assert!(
        location(&set).ends_with("done=expiration"),
        "{}",
        location(&set)
    );
    assert_eq!(last_action(&stack).await, "set_detection_expiration");
    let never = post(expiration.clone(), owned(&[("action", "never")])).await;
    assert!(location(&never).ends_with("done=expiration"));
    let again = post(expiration.clone(), owned(&[("action", "never")])).await;
    assert!(location(&again).ends_with("done=unchanged"));
    assert_eq!(stack.audit_count().await, rows + 3);
    let passed = post(
        expiration.clone(),
        owned(&[("expires", "2001-01-01"), ("action", "set")]),
    )
    .await;
    assert_eq!(passed.status(), StatusCode::BAD_REQUEST);
    assert!(text(passed).await.contains("in the future"));
    let garbled = post(
        expiration.clone(),
        owned(&[("expires", ""), ("action", "set")]),
    )
    .await;
    assert_eq!(garbled.status(), StatusCode::BAD_REQUEST);
    for (path, status) in [
        (
            "/admin/detection/abc/expiration".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/admin/detection/{}/expiration", i64::MAX),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let refused = post(path.clone(), owned(&[("action", "never")])).await;
        assert_eq!(refused.status(), status, "{path}");
    }
    assert_eq!(stack.audit_count().await, rows + 3);

    // and a delete
    let delete = format!("/admin/detection/{id}/delete");
    let deleted = post(delete.clone(), owned(&[("status", "expired")])).await;
    assert_eq!(deleted.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&deleted),
        "/admin/detection?status=expired&page_size=50&page=1&done=deleted"
    );
    assert_eq!(last_action(&stack).await, "delete_detection");
    let gone = post(delete, Vec::new()).await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let bad = post("/admin/detection/abc/delete".to_owned(), Vec::new()).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(stack.audit_count().await, rows + 4);
}
