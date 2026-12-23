use ace_service::DispositionTarget;

use crate::common::*;

#[tokio::test]
async fn every_kind_of_actor_writes_through_the_same_function() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = UserId(Uuid::from_u128(1));
    let key = ApiKeyId(Uuid::from_u128(2));
    let alice_id = "00000000-0000-0000-0000-000000000001";
    let key_id = "00000000-0000-0000-0000-000000000002";

    let cases = [
        (
            user(alice),
            json!({"kind": "user", "id": alice_id, "name": "alice"}),
            format!("user:{alice_id}"),
        ),
        (
            Actor::ApiKey {
                id: key,
                name: "triage".to_owned(),
                owner: Some(alice),
            },
            json!({"kind": "api_key", "id": key_id, "name": "triage", "owner": alice_id}),
            format!("api_key:{key_id}"),
        ),
        (
            Actor::ApiKey {
                id: key,
                name: "triage".to_owned(),
                owner: None,
            },
            json!({"kind": "api_key", "id": key_id, "name": "triage", "owner": null}),
            format!("api_key:{key_id}"),
        ),
        (
            component("svs:maintenance"),
            json!({"kind": "internal", "id": "svs:maintenance"}),
            "internal:svs:maintenance".to_owned(),
        ),
    ];

    may_disposition(
        db,
        &[
            Holder::User(alice),
            Holder::ApiKey(key),
            Holder::Component(Component::new("svs:maintenance").expect("valid")),
        ],
    )
    .await;

    for (actor, recorded, identity) in cases {
        let root = alert(db).await;
        assert_eq!(row(db, root).await.by, None);

        let dispositioned = service
            .disposition(&actor, root, "FALSE_POSITIVE", None, None)
            .await
            .expect("dispositions");

        // what differs: who is recorded
        assert_eq!(actor.to_string(), identity);
        assert_eq!(
            row(db, root).await,
            Row {
                mode: "dispositioned".to_owned(),
                disposition: Some("FALSE_POSITIVE".to_owned()),
                dispositioned_at_set: true,
                by: Some(recorded),
            },
            "{actor}"
        );
        // what doesn't: what it does to the analysis
        assert_eq!(dispositioned.cancelled.cancelled.len(), 1, "{actor}");
        assert_eq!(dispositioned.queued.len(), 1, "{actor}");
        assert_eq!(
            tasks(db, root).await,
            [
                ("alert_added_to_event".to_owned(), "queued".to_owned()),
                ("rdap_analyzer".to_owned(), "cancelled".to_owned()),
            ],
            "{actor}"
        );
    }
}

#[tokio::test]
async fn a_later_disposition_replaces_the_earlier_one_and_its_actor() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let root = alert(db).await;
    may_disposition(
        db,
        &[
            Holder::Component(Component::new("svs:maintenance").expect("valid")),
            Holder::User(UserId(Uuid::from_u128(1))),
        ],
    )
    .await;

    service
        .disposition(&component("svs:maintenance"), root, "IGNORE", None, None)
        .await
        .expect("dispositions");
    let alice = user(UserId(Uuid::from_u128(1)));
    service
        .disposition(&alice, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions again");

    let stored = row(db, root).await;
    assert_eq!(stored.disposition.as_deref(), Some("FALSE_POSITIVE"));
    assert_eq!(stored.by.expect("an actor")["kind"], "user");
}

#[test]
fn a_rename_changes_a_name_and_not_an_identity() {
    let alice = UserId(Uuid::from_u128(1));
    let renamed = Actor::User {
        id: alice,
        name: "alice.smith".to_owned(),
    };
    assert_eq!(renamed.to_string(), user(alice).to_string());
}

#[tokio::test]
async fn an_actor_that_can_t_be_stored_leaves_the_alert_as_it_was() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let root = alert(db).await;
    let before = row(db, root).await;
    let before_tasks = tasks(db, root).await;
    may_disposition(db, &[Holder::User(UserId(Uuid::from_u128(1)))]).await;

    // jsonb can't hold a NUL, so the write fails after the analysis was stopped in its transaction
    let actor = Actor::User {
        id: UserId(Uuid::from_u128(1)),
        name: "al\0ice".to_owned(),
    };
    service
        .disposition(&actor, root, "FALSE_POSITIVE", None, None)
        .await
        .expect_err("refused");

    assert_eq!(row(db, root).await, before);
    assert_eq!(tasks(db, root).await, before_tasks);
    assert_eq!(
        queue::completions(db, root).await.expect("reads"),
        [],
        "nothing ended the pass"
    );
}

#[tokio::test]
async fn a_missing_root_is_an_error() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let missing = Uuid::from_u128(9);
    may_disposition(
        db,
        &[Holder::Component(
            Component::new("scheduler").expect("valid"),
        )],
    )
    .await;
    let error = service(db)
        .disposition(&component("scheduler"), missing, "IGNORE", None, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(
            error,
            ServiceError::Orchestrator(OrchestratorError::NoRoot(root)) if root == missing
        ),
        "{error}"
    );
}

/// A write that goes around the service layer's function can't leave a disposition with no actor,
/// or an actor that has no identity.
#[tokio::test]
async fn the_database_refuses_a_disposition_without_a_whole_actor() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let root = alert(db).await;

    let without = sqlx::query("UPDATE analysis.roots SET disposition = 'IGNORE' WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect_err("refused");
    assert!(
        without
            .to_string()
            .contains("roots_disposition_has_an_actor"),
        "{without}"
    );

    for malformed in [
        json!({}),
        json!({"kind": "user"}),
        json!({"id": "x"}),
        json!({"kind": "user", "id": ""}),
        json!({"kind": "root", "id": "x"}),
    ] {
        let refused = sqlx::query(
            "UPDATE analysis.roots SET disposition = 'IGNORE', dispositioned_by = $2::jsonb
             WHERE id = $1",
        )
        .bind(root)
        .bind(&malformed)
        .execute(db.pool())
        .await
        .expect_err("refused");
        assert!(
            refused.to_string().contains("actor"),
            "{malformed}: {refused}"
        );
    }
}

#[test]
fn a_component_name_is_checked() {
    for name in ["scheduler", "collector:journal", "pool:parsers", "a-b_c.d1"] {
        assert_eq!(Component::new(name).expect("valid").as_str(), name);
    }
    for name in ["", "Scheduler", "two words", "user\n"] {
        assert!(Component::new(name).is_err(), "{name:?}");
    }
}

/// The Done check of PLAN.md 5.2: what a row does doesn't depend on the case it was stored in or the
/// case it's checked in. Every row of this table runs for each kind of actor, in each pair of cases.
#[tokio::test]
async fn a_permission_behaves_the_same_in_any_case_for_every_actor() {
    use Effect::{Allow, Deny};

    type Row = (&'static str, &'static str, Effect);
    type Checked = (&'static str, &'static str);
    #[rustfmt::skip]
    let table: &[(&str, &[Row], Checked, bool)] = &[
        // no grants fails closed, even for a name that looks like everything
        ("no rows",            &[],                                       ("alert", "write"), false),
        ("allow",              &[("alert", "write", Allow)],              ("alert", "write"), true),
        ("another minor",      &[("alert", "write", Allow)],              ("alert", "read"),  false),
        ("another major",      &[("alert", "write", Allow)],              ("event", "write"), false),
        ("deny",               &[("alert", "write", Deny)],               ("alert", "write"), false),
        ("deny beats allow",   &[("alert", "write", Allow), ("alert", "write", Deny)], ("alert", "write"), false),
        ("all",                &[("*", "*", Allow)],                      ("alert", "write"), true),
        ("any minor",          &[("alert", "*", Allow)],                  ("alert", "write"), true),
        ("any minor, not major", &[("alert", "*", Allow)],                ("event", "write"), false),
        ("any major",          &[("*", "write", Allow)],                  ("alert", "write"), true),
        ("any major, not minor", &[("*", "write", Allow)],                ("alert", "read"),  false),
        ("partial wildcards",  &[("al*", "w?ite", Allow)],                ("alert", "write"), true),
        ("a class",            &[("[a-c]lert", "write", Allow)],          ("alert", "write"), true),
        ("a negated class",    &[("[!a-c]lert", "write", Allow)],         ("alert", "write"), false),
        ("deny beats all",     &[("*", "*", Allow), ("alert", "write", Deny)], ("alert", "write"), false),
        ("a deny stays narrow", &[("*", "*", Allow), ("alert", "write", Deny)], ("alert", "read"), true),
        ("a wide deny",        &[("alert", "write", Allow), ("alert", "*", Deny)], ("alert", "write"), false),
    ];
    type Case = fn(&str) -> String;
    let cases: [(&str, Case); 3] = [("lower", lower), ("upper", upper), ("mixed", mixed)];

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let admin = admin(db).await;
    let mut serial = 0x1000;

    for (label, rows, checked, expected) in table {
        for (stored_case, store) in cases {
            for (checked_case, check) in cases {
                for who in everyone(db, &mut serial).await {
                    for holder in &who.holders {
                        exists(db, holder).await;
                        for (major, minor, effect) in *rows {
                            service
                                .grant(
                                    &admin,
                                    holder,
                                    &pattern(&store(major), &store(minor)),
                                    *effect,
                                )
                                .await
                                .expect("grants");
                        }
                    }
                    let name = name(&check(checked.0), &check(checked.1));
                    assert_eq!(
                        service.allowed(&who.actor, &name).await.expect("checks"),
                        *expected,
                        "{label}: stored {stored_case}, checked {checked_case}, as {:?}",
                        who.actor,
                    );
                }
            }
        }
    }
}

/// What ace3's `check_permission` does for a key: its scope and its owner's permissions both have to
/// allow, and a deny on either refuses. A key with an allow on `*:*` is ace3's `inherit_user_scope`.
#[tokio::test]
async fn a_key_with_an_owner_holds_what_it_and_its_owner_both_allow() {
    use Effect::{Allow, Deny};

    type Row = (&'static str, &'static str, Effect);
    #[rustfmt::skip]
    let table: &[(&str, &[Row], &[Row], bool)] = &[
        ("neither",          &[],                          &[],                          false),
        ("only its scope",   &[("alert", "write", Allow)], &[],                          false),
        ("only its owner",   &[],                          &[("alert", "write", Allow)], false),
        ("both",             &[("alert", "write", Allow)], &[("alert", "write", Allow)], true),
        ("inherits",         &[("*", "*", Allow)],         &[("alert", "write", Allow)], true),
        ("a wider owner",    &[("alert", "read", Allow)],  &[("*", "*", Allow)],         false),
        ("its owner denied", &[("*", "*", Allow)],         &[("*", "*", Allow), ("alert", "write", Deny)], false),
        ("its own deny",     &[("*", "*", Allow), ("alert", "write", Deny)], &[("*", "*", Allow)], false),
    ];

    let test_db = TestDb::new().await;
    let db = test_db.db();
    for (i, (label, scope, owners, expected)) in table.iter().enumerate() {
        let key_id = ApiKeyId(Uuid::from_u128(0x100 + i as u128));
        let owner = UserId(Uuid::from_u128(0x200 + i as u128));
        for (major, minor, effect) in *scope {
            grant(db, &Holder::ApiKey(key_id), major, minor, *effect).await;
        }
        for (major, minor, effect) in *owners {
            grant(db, &Holder::User(owner), major, minor, *effect).await;
        }
        assert_eq!(
            service(db)
                .allowed(&key(key_id, Some(owner)), &ALERT_WRITE)
                .await
                .expect("checks"),
            *expected,
            "{label}"
        );
    }

    // the owner's group counts as the owner
    let key_id = ApiKeyId(Uuid::from_u128(0x300));
    let owner = UserId(Uuid::from_u128(0x301));
    let group = group_of(db, Uuid::from_u128(0x302), owner).await;
    grant(db, &Holder::ApiKey(key_id), "*", "*", Allow).await;
    grant(db, &group, "alert", "write", Allow).await;
    let actor = key(key_id, Some(owner));
    assert!(
        service(db)
            .allowed(&actor, &ALERT_WRITE)
            .await
            .expect("checks")
    );
    grant(db, &group, "alert", "write", Deny).await;
    assert!(
        !service(db)
            .allowed(&actor, &ALERT_WRITE)
            .await
            .expect("checks")
    );
}

#[tokio::test]
async fn a_row_reaches_only_its_holder() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let check = async |actor: &Actor| service.allowed(actor, &ALERT_WRITE).await.expect("checks");

    // a key's row isn't its owner's
    let alice = UserId(Uuid::from_u128(1));
    let key_id = ApiKeyId(Uuid::from_u128(2));
    grant(db, &Holder::ApiKey(key_id), "alert", "write", Effect::Allow).await;
    assert!(!check(&user(alice)).await);
    assert!(check(&key(key_id, None)).await);

    // nor is a user's the same id as a key's
    assert!(!check(&key(ApiKeyId(Uuid::from_u128(1)), None)).await);
    grant(db, &Holder::User(alice), "alert", "write", Effect::Allow).await;
    assert!(!check(&key(ApiKeyId(alice.0), None)).await);

    // a user's row isn't another user's, nor a key's without that owner
    let bob = UserId(Uuid::from_u128(3));
    assert!(!check(&user(bob)).await);
    assert!(check(&key(key_id, Some(alice))).await);
    assert!(!check(&key(key_id, Some(bob))).await);

    // a group's row is its members'
    let carol = UserId(Uuid::from_u128(4));
    let group = group_of(db, Uuid::from_u128(5), carol).await;
    grant(db, &group, "alert", "write", Effect::Allow).await;
    assert!(check(&user(carol)).await);
    assert!(!check(&user(bob)).await);

    // a component's row is that component's
    let scheduler = Holder::Component(Component::new("scheduler").expect("valid"));
    grant(db, &scheduler, "alert", "write", Effect::Allow).await;
    assert!(check(&component("scheduler")).await);
    assert!(!check(&component("collector:journal")).await);
}

/// ace3's tests for a deny on one side and an allow on the other.
#[tokio::test]
async fn a_deny_wins_between_a_user_and_their_groups() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let check = async |actor: &Actor| {
        service(db)
            .allowed(actor, &ALERT_WRITE)
            .await
            .expect("checks")
    };

    let alice = UserId(Uuid::from_u128(1));
    let group = group_of(db, Uuid::from_u128(2), alice).await;
    grant(db, &Holder::User(alice), "alert", "write", Effect::Allow).await;
    grant(db, &group, "alert", "write", Effect::Deny).await;
    assert!(!check(&user(alice)).await);

    let bob = UserId(Uuid::from_u128(3));
    let group = group_of(db, Uuid::from_u128(4), bob).await;
    grant(db, &group, "alert", "write", Effect::Allow).await;
    grant(db, &Holder::User(bob), "alert", "write", Effect::Deny).await;
    assert!(!check(&user(bob)).await);
}

#[tokio::test]
async fn only_a_user_can_hold_user_self() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice = UserId(Uuid::from_u128(1));
    let key_id = ApiKeyId(Uuid::from_u128(2));
    let other = ApiKeyId(Uuid::from_u128(3));
    let scheduler = Component::new("scheduler").expect("valid");
    for holder in [
        Holder::User(alice),
        Holder::ApiKey(key_id),
        Holder::ApiKey(other),
        Holder::Component(scheduler.clone()),
    ] {
        grant(db, &holder, "user", "self", Effect::Allow).await;
        grant(db, &holder, "*", "*", Effect::Allow).await;
    }
    let service = service(db);

    for (actor, expected) in [
        (user(alice), true),
        (key(key_id, Some(alice)), false),
        (key(other, None), false),
        (Actor::Internal { id: scheduler }, false),
    ] {
        assert_eq!(
            service.allowed(&actor, &USER_SELF).await.expect("checks"),
            expected,
            "{actor}"
        );
        assert!(
            service.allowed(&actor, &USER_WRITE).await.expect("checks"),
            "{actor} holds the rest of *:*"
        );
    }
}

/// An actor with no grants can't do any write, and the alert stays as it was. A refusal also comes
/// before the write looks, so it says nothing about whether the alert exists.
#[tokio::test]
async fn an_actor_with_no_grants_is_refused_every_write() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let root = alert(db).await;
    let before = row(db, root).await;
    let before_tasks = tasks(db, root).await;
    let alice = UserId(Uuid::from_u128(1));
    let target = Holder::User(UserId(Uuid::from_u128(2)));
    let every = pattern("*", "*");

    for actor in [
        user(alice),
        key(ApiKeyId(Uuid::from_u128(3)), Some(alice)),
        key(ApiKeyId(Uuid::from_u128(4)), None),
        component("scheduler"),
    ] {
        assert!(
            !service.allowed(&actor, &ALERT_WRITE).await.expect("checks"),
            "{actor}"
        );
        for missing_or_not in [root, Uuid::from_u128(9)] {
            let error = service
                .disposition(&actor, missing_or_not, "IGNORE", None, None)
                .await
                .expect_err("refused");
            assert!(
                matches!(
                    &error,
                    ServiceError::PermissionDenied { actor: who, permission }
                        if *who == actor.to_string() && *permission == ALERT_WRITE
                ),
                "{error}"
            );
            // and a change of owner (PLAN.md 7.17), before it looks at the alert or at who is asking
            let error = service
                .change_alert_owner(
                    &actor,
                    &[missing_or_not],
                    None,
                    &std::collections::BTreeMap::new(),
                )
                .await
                .expect_err("refused");
            assert!(
                matches!(
                    &error,
                    ServiceError::PermissionDenied { permission, .. } if *permission == ALERT_WRITE
                ),
                "{error}"
            );
        }
        for error in [
            service
                .grant(&actor, &target, &every, Effect::Allow)
                .await
                .expect_err("refused"),
            service
                .revoke(&actor, &target, &every, Effect::Allow)
                .await
                .expect_err("refused"),
        ] {
            assert!(
                matches!(
                    &error,
                    ServiceError::PermissionDenied { permission, .. } if *permission == USER_WRITE
                ),
                "{error}"
            );
        }
    }

    assert_eq!(row(db, root).await, before);
    assert_eq!(tasks(db, root).await, before_tasks);
    let (rows,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM service.permissions
         WHERE component IS NULL
            OR (component NOT IN ('bootstrap', 'hunter', 'alert_routing', 'search_indexer', 'ai_api',
                                  'collector', 'export', 'data_health')
                AND component NOT LIKE 'scheduler:%')",
    )
    .fetch_one(db.pool())
    .await
    .expect("counts");
    // the migrations' grants are the bootstrap's, the hunter's, the scheduler's tasks', alert
    // routing's, the search indexer's, the AI API's reads, every collector's, every detection
    // export's and data health's (0022, 0034, 0036, 0050, 0061, 0062, 0074, 0085, 0086, 0122)
    assert_eq!(rows, 0, "nothing was granted, and no admin was seeded");
}

#[tokio::test]
async fn a_disposition_follows_its_actor_s_grants() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = UserId(Uuid::from_u128(1));
    let actor = user(alice);
    let root = alert(db).await;

    // a permission for something else doesn't do
    grant(db, &Holder::User(alice), "alert", "read", Effect::Allow).await;
    service
        .disposition(&actor, root, "IGNORE", None, None)
        .await
        .expect_err("refused");

    // a mixed-case wildcard does
    grant(db, &Holder::User(alice), "ALERT", "*", Effect::Allow).await;
    service
        .disposition(&actor, root, "IGNORE", None, None)
        .await
        .expect("dispositions");
    assert_eq!(row(db, root).await.disposition.as_deref(), Some("IGNORE"));

    // and a deny takes it back at the next write
    grant(db, &Holder::User(alice), "Alert", "Write", Effect::Deny).await;
    let error = service
        .disposition(&actor, root, "FALSE_POSITIVE", None, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(error, ServiceError::PermissionDenied { .. }),
        "{error}"
    );
    assert_eq!(row(db, root).await.disposition.as_deref(), Some("IGNORE"));
}

/// ace3's #831: two case variants of a grant failed on the unique index, with a 500.
#[tokio::test]
async fn case_variants_of_a_grant_are_one_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let admin = admin(db).await;
    let alice = Holder::User(UserId(Uuid::from_u128(1)));
    exists(db, &alice).await;
    let actor = user(UserId(Uuid::from_u128(1)));
    let added = async |major: &str, minor: &str, effect: Effect| {
        service
            .grant(&admin, &alice, &pattern(major, minor), effect)
            .await
            .expect("grants")
    };
    let rows = async || -> Vec<(String, String, String, Value)> {
        sqlx::query_as(
            "SELECT major::text, minor::text, effect::text, created_by::jsonb
             FROM service.permissions WHERE user_id = $1 ORDER BY id",
        )
        .bind(Uuid::from_u128(1))
        .fetch_all(db.pool())
        .await
        .expect("reads")
    };

    assert!(added("SIGNATURE", "Read", Effect::Allow).await);
    assert!(!added("signature", "read", Effect::Allow).await);
    assert!(!added("Signature", "READ", Effect::Allow).await);
    assert_eq!(
        rows().await,
        [(
            "signature".to_owned(),
            "read".to_owned(),
            "allow".to_owned(),
            json!({"kind": "user", "id": "00000000-0000-0000-0000-0000000000ad", "name": "alice"}),
        )],
        "stored once, lowercase, with who granted it"
    );

    // as in ace3, an allow and a deny of one pattern are two rows
    assert!(added("signature", "READ", Effect::Deny).await);
    assert_eq!(rows().await.len(), 2);
    assert!(
        !service
            .allowed(&actor, &name("signature", "read"))
            .await
            .expect("checks")
    );

    // revoking goes by pattern and effect, in any case
    let revoke = async |major: &str, minor: &str, effect: Effect| {
        service
            .revoke(&admin, &alice, &pattern(major, minor), effect)
            .await
            .expect("revokes")
    };
    assert!(revoke("SIGNATURE", "read", Effect::Deny).await);
    assert!(
        !revoke("signature", "READ", Effect::Deny).await,
        "already gone"
    );
    assert!(
        service
            .allowed(&actor, &name("SIGNATURE", "READ"))
            .await
            .expect("checks")
    );
    assert!(revoke("Signature", "Read", Effect::Allow).await);
    assert_eq!(rows().await, []);
    assert!(
        !service
            .allowed(&actor, &name("signature", "read"))
            .await
            .expect("checks")
    );
}

#[tokio::test]
async fn a_grant_to_a_group_that_doesn_t_exist_is_an_error() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let error = service(db)
        .grant(
            &admin(db).await,
            &Holder::Group(GroupId(Uuid::from_u128(1))),
            &pattern("*", "*"),
            Effect::Allow,
        )
        .await
        .expect_err("refused");
    let missing = "00000000-0000-0000-0000-000000000001";
    assert!(
        matches!(error, ServiceError::NotFound(ref what) if *what == format!("no group:{missing}")),
        "{error}"
    );
    // the same for the holders 5.4 gave a foreign key
    for (holder, kind) in [
        (Holder::User(UserId(Uuid::from_u128(1))), "user"),
        (Holder::ApiKey(ApiKeyId(Uuid::from_u128(1))), "api_key"),
    ] {
        let error = service(db)
            .grant(&admin(db).await, &holder, &pattern("*", "*"), Effect::Allow)
            .await
            .expect_err("refused");
        assert_eq!(error.to_string(), format!("no {kind}:{missing}"));
    }
}

/// A row written outside the type can't break the rule. This is the database's half of it.
#[tokio::test]
async fn the_database_refuses_a_row_that_breaks_the_rule() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let by = json!({"kind": "internal", "id": "test"});
    let user_id = Uuid::from_u128(1);
    exists(db, &Holder::User(UserId(user_id))).await;
    let insert = async |major: &str, minor: &str| {
        sqlx::query(
            "INSERT INTO service.permissions (user_id, major, minor, effect, created_by)
             VALUES ($1, $2, $3, 'allow', $4)",
        )
        .bind(user_id)
        .bind(major)
        .bind(minor)
        .bind(&by)
        .execute(db.pool())
        .await
    };

    let long = "a".repeat(513);
    for (major, minor) in [
        ("Alert", "write"),
        ("alert", "WRITE"),
        ("", "write"),
        ("alert", ""),
        (" alert", "write"),
        ("alert\n", "write"),
        ("alert:x", "write"),
        ("\u{212A}ey", "write"),
        (long.as_str(), "write"),
    ] {
        let refused = insert(major, minor).await.expect_err("refused");
        assert!(
            refused.to_string().contains("permission_part"),
            "{major:?}:{minor:?}: {refused}"
        );
    }

    // what the type makes is what the database takes
    for (major, minor) in [
        ("alert", "write"),
        ("*", "*"),
        ("[!a-c]?", "x_y.z-1"),
        ("[]]", "["),
    ] {
        insert(major, minor).await.expect("stored");
    }
    let longest = "a".repeat(512);
    insert(&longest, "write").await.expect("stored");

    // one holder, always
    for sql in [
        "INSERT INTO service.permissions (major, minor, effect, created_by)
         VALUES ('alert', 'write', 'allow', $1)",
        "INSERT INTO service.permissions (user_id, api_key_id, major, minor, effect, created_by)
         VALUES ('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002',
                 'alert', 'write', 'allow', $1)",
    ] {
        let refused = sqlx::query(sql)
            .bind(&by)
            .execute(db.pool())
            .await
            .expect_err("refused");
        assert!(
            refused.to_string().contains("permissions_have_one_holder"),
            "{refused}"
        );
    }

    // a component's name has a case rule too, or its rows would never reach it
    let refused = sqlx::query(
        "INSERT INTO service.permissions (component, major, minor, effect, created_by)
         VALUES ('Scheduler', 'alert', 'write', 'allow', $1)",
    )
    .bind(&by)
    .execute(db.pool())
    .await
    .expect_err("refused");
    assert!(refused.to_string().contains("check"), "{refused}");

    // and a row says who made it
    let refused = sqlx::query(
        "INSERT INTO service.permissions (user_id, major, minor, effect)
         VALUES ($1, 'alert', 'write', 'allow')",
    )
    .bind(user_id)
    .execute(db.pool())
    .await
    .expect_err("refused");
    assert!(refused.to_string().contains("created_by"), "{refused}");
}

/// A row that gets past the database anyway is an error, not a row to skip: it could be a deny.
#[tokio::test]
async fn a_row_the_type_can_t_read_fails_the_check() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice = UserId(Uuid::from_u128(1));
    grant(db, &Holder::User(alice), "*", "*", Effect::Allow).await;

    sqlx::raw_sql(
        "ALTER TABLE service.permissions ALTER COLUMN major TYPE text;
         INSERT INTO service.permissions (user_id, major, minor, effect, created_by)
         VALUES ('00000000-0000-0000-0000-000000000001', 'a b', '*', 'deny',
                 '{\"kind\": \"internal\", \"id\": \"test\"}')",
    )
    .execute(db.pool())
    .await
    .expect("breaks the rule");

    let error = service(db)
        .disposition(&user(alice), alert(db).await, "IGNORE", None, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(error, ServiceError::InvalidPermission(_)),
        "{error}"
    );
}

#[test]
fn a_name_is_one_value_in_any_case() {
    for (major, minor) in [("alert", "write"), ("ALERT", "WRITE"), ("Alert", "wRiTe")] {
        let parsed = name(major, minor);
        assert_eq!(parsed, ALERT_WRITE);
        assert_eq!(parsed.major(), "alert");
        assert_eq!(parsed.minor(), "write");
        assert_eq!(parsed.to_string(), "alert:write");

        let stored = pattern(major, minor);
        assert_eq!(stored, pattern("alert", "write"));
        assert_eq!(stored.major(), "alert");
        assert_eq!(stored.minor(), "write");
        assert_eq!(stored.to_string(), "alert:write");
        assert!(stored.matches(&parsed));
    }
    assert_eq!(pattern("[A-Z]*", "*"), pattern("[a-z]*", "*"));
}

#[test]
fn a_part_that_isn_t_ascii_or_is_badly_formed_is_refused() {
    let long = "a".repeat(513);
    for part in [
        "",
        " alert",
        "alert ",
        "al ert",
        "alert\n",
        "a:b",
        // U+212A lowercases to k in Unicode, and U+0130 to i with a mark
        "\u{212A}ey",
        "\u{0130}d",
        "é",
        long.as_str(),
    ] {
        assert!(PermissionName::new(part, "x").is_err(), "{part:?}");
        assert!(PermissionName::new("x", part).is_err(), "{part:?}");
        assert!(PermissionPattern::new(part, "x").is_err(), "{part:?}");
        assert!(PermissionPattern::new("x", part).is_err(), "{part:?}");
    }
    // a name is what code asks for, so it can't hold a wildcard
    for part in ["*", "a?", "[a]", "!a"] {
        assert!(PermissionName::new(part, "x").is_err(), "{part:?}");
        assert!(PermissionPattern::new(part, "x").is_ok(), "{part:?}");
    }
    assert!(PermissionName::new(&"a".repeat(512), "x").is_ok());
}

/// What Python 3.14's `fnmatch.fnmatchcase` says for each, run in ace3's dev container. ace3 matches
/// with it. Those whose value can't be a name, such as `[`, aren't here.
#[test]
fn a_pattern_matches_as_ace3_s_fnmatch_does() {
    #[rustfmt::skip]
    let table = [
        ("*", "alert", true), ("alert", "alert", true), ("alert", "alerts", false),
        ("a*", "alert", true), ("*t", "alert", true), ("a*t", "alert", true),
        ("a*x", "alert", false), ("**", "alert", true), ("a**t", "alert", true),
        ("?", "a", true), ("?", "ab", false), ("a?ert", "alert", true),
        ("test?", "test1", true), ("test?", "test", false),
        ("[abc]", "a", true), ("[abc]", "d", false), ("[!abc]", "a", false), ("[!abc]", "d", true),
        ("[a-c]lert", "blert", true), ("[a-c]lert", "dlert", false), ("[!a-c]lert", "blert", false),
        ("[c-a]", "b", false), ("[!c-a]", "b", true),
        ("[a", "a", false), ("[]a]", "a", true), ("[!]]", "a", true), ("[!]", "a", false),
        ("[a-]", "-", true), ("[-a]", "-", true), ("[a-]", "a", true), ("[a--]", "a", false),
        ("[--a]", ".", true), ("[a-c-e]", "-", true), ("[a-c-e]", "d", false), ("[a-c-e]", "e", true),
        ("a*b*c", "axxbyyc", true), ("a*b*c", "axxbyy", false),
        ("*a*a*a*", "aaa", true), ("*a*a*a*", "aa", false), ("[ab]*[cd]", "a_d", true),
        ("a.c", "abc", false), ("a.c", "a.c", true),
        ("user_*", "user_read", true), ("*_read", "run_read", true),
        ("?*", "a", true), ("*?", "a", true),
    ];
    for (stored, value, expected) in table {
        assert_eq!(
            pattern(stored, "*").matches(&name(value, "x")),
            expected,
            "{stored} against {value}"
        );
        assert_eq!(
            pattern("*", stored).matches(&name("x", value)),
            expected,
            "{stored} against {value}, as a minor"
        );
    }
}

/// Python deletes a set's reversed ranges before it reads a leading `!`, so a `!` with only reversed
/// ranges before it negates the set. ace-service's own matcher read that `!` as a member, so `[z-a!y]`
/// granted `y` alone, where ace3 grants all but `y`. Each answer is Python 3.14.9's `fnmatchcase`, run
/// in ace3's dev container.
#[test]
fn a_bang_after_a_reversed_range_negates_the_set_as_in_ace3() {
    #[rustfmt::skip]
    let table = [
        ("[z-a!y]", "y", false), ("[z-a!y]", "x", true), ("[[-!!]", "a", true),
        ("[z-a!-x]", "-", false), ("[z-a!-x]", "x", false), ("[z-a!-x]", "y", true),
        ("[z-a!-x]", "b", true),
    ];
    for (stored, value, expected) in table {
        assert_eq!(
            pattern(stored, "*").matches(&name(value, "x")),
            expected,
            "{stored} against {value}"
        );
    }
}

#[tokio::test]
async fn bulk_disposition_checks_permission_once_and_preserves_audits_and_source_ip() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let alice_id = UserId(Uuid::from_u128(0xB1));
    let alice = user(alice_id);
    may_disposition(db, &[Holder::User(alice_id)]).await;

    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(alert(db).await);
    }
    let targets: Vec<DispositionTarget<'_>> = ids.iter().copied().map(Into::into).collect();
    let src: std::net::IpAddr = "198.51.100.42".parse().expect("ip");

    let captured = ace_testkit::LogCapture::this_thread();
    let outcomes = ace_service::with_source_ip(
        Some(src),
        svc.bulk_disposition(
            &alice,
            &targets,
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            Some("batch review"),
        ),
    )
    .await
    .expect("bulk dispositions");

    assert_eq!(outcomes.len(), 5);
    for (expected, outcome) in ids.iter().zip(&outcomes) {
        assert_eq!(outcome.alert, *expected);
        assert!(outcome.result.is_ok(), "{outcome:?}");
        assert_eq!(
            row(db, *expected).await.disposition.as_deref(),
            Some("FALSE_POSITIVE")
        );
    }

    let perm_queries = captured
        .text()
        .lines()
        .filter(|line| line.contains("FROM service.permissions"))
        .count();
    assert_eq!(
        perm_queries, 1,
        "expected 1 permission query for bulk_disposition, saw {perm_queries}"
    );

    let src_ips: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT host(src_ip) FROM service.audit WHERE action = 'disposition' ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads audit src_ips");
    assert_eq!(src_ips.len(), 5);
    assert!(
        src_ips
            .iter()
            .all(|ip| ip.as_deref() == Some("198.51.100.42")),
        "expected src_ip on every audit row: {src_ips:?}"
    );
}

#[tokio::test]
async fn bulk_disposition_denial_leaves_alerts_unchanged_and_revocation_stops_next_request() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let alice_id = UserId(Uuid::from_u128(0xB2));
    let alice = user(alice_id);
    exists(db, &Holder::User(alice_id)).await;

    let first = alert(db).await;
    let second = alert(db).await;
    let third = alert(db).await;
    let fourth = alert(db).await;
    let batch1 = [
        DispositionTarget::from(first),
        DispositionTarget::from(second),
    ];
    let batch2 = [
        DispositionTarget::from(third),
        DispositionTarget::from(fourth),
    ];

    // Without alert:write, the whole request is refused with 1 permission lookup and 0 writes.
    let audit_before = audit_rows(db).await.len();
    let captured = ace_testkit::LogCapture::this_thread();
    let err = svc
        .bulk_disposition(&alice, &batch1, "FALSE_POSITIVE", &BTreeMap::new(), None)
        .await
        .expect_err("denied");
    assert!(matches!(
        err,
        ServiceError::PermissionDenied { ref permission, .. }
            if permission.to_string() == "alert:write"
    ));
    let logs = captured.text();
    let perm_queries = logs
        .lines()
        .filter(|line| line.contains("FROM service.permissions"))
        .count();
    assert_eq!(perm_queries, 1, "expected 1 permission query on denial");
    let denied_lines = logs
        .lines()
        .filter(|line| line.contains("permission denied") && line.contains("bulk_disposition"))
        .count();
    assert_eq!(denied_lines, 1, "expected 1 permission denied log: {logs}");
    assert_eq!(audit_rows(db).await.len(), audit_before);
    for id in [first, second] {
        assert_eq!(row(db, id).await.disposition, None);
    }

    // Grant alert:write: first request succeeds.
    grant(db, &Holder::User(alice_id), "alert", "write", Effect::Allow).await;
    let outcomes = svc
        .bulk_disposition(&alice, &batch1, "FALSE_POSITIVE", &BTreeMap::new(), None)
        .await
        .expect("allowed");
    assert!(outcomes.iter().all(|o| o.result.is_ok()));
    for id in [first, second] {
        assert_eq!(
            row(db, id).await.disposition.as_deref(),
            Some("FALSE_POSITIVE")
        );
    }

    // Revoke alert:write between requests: authorization expired, so the next request fails.
    grant(db, &Holder::User(alice_id), "alert", "write", Effect::Deny).await;
    let audit_after_revoke = audit_rows(db).await.len();
    let err = svc
        .bulk_disposition(&alice, &batch2, "IGNORE", &BTreeMap::new(), None)
        .await
        .expect_err("revoked");
    assert!(matches!(
        err,
        ServiceError::PermissionDenied { ref permission, .. }
            if permission.to_string() == "alert:write"
    ));
    assert_eq!(audit_rows(db).await.len(), audit_after_revoke);
    for id in [third, fourth] {
        assert_eq!(row(db, id).await.disposition, None);
    }
}

#[tokio::test]
async fn bulk_disposition_commits_and_audits_mixed_outcomes_independently() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let alice_id = UserId(Uuid::from_u128(0xB3));
    let bob_id = UserId(Uuid::from_u128(0xB4));
    let alice = user(alice_id);
    may_disposition(db, &[Holder::User(alice_id)]).await;
    exists(db, &Holder::User(bob_id)).await;

    let open = alert(db).await;
    let owned_skip = alert(db).await;
    let owned_take = alert(db).await;
    let frozen = alert(db).await;
    let reviewed_ok = alert(db).await;
    let reviewed_stale = alert(db).await;
    let missing = Uuid::new_v4();

    for owned in [owned_skip, owned_take] {
        sqlx::query("UPDATE analysis.roots SET owner_id = $2, owned_at = now() WHERE id = $1")
            .bind(owned)
            .bind(bob_id.0)
            .execute(db.pool())
            .await
            .expect("sets owner");
    }
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
         WHERE id = $1",
    )
    .bind(frozen)
    .execute(db.pool())
    .await
    .expect("freezes alert");

    for reviewed in [reviewed_ok, reviewed_stale] {
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(reviewed)
            .execute(db.pool())
            .await
            .expect("marks alerted");
    }

    let ok_version = ace_service::disposition_version(reviewed_ok, None, None);
    let stale_version = ace_service::disposition_version(reviewed_stale, Some("DAMAGE"), None);
    let missing_version = format!("{missing}:missing");

    let mut takes = BTreeMap::new();
    takes.insert(owned_take, bob_id);

    let targets = [
        DispositionTarget::from(open),
        DispositionTarget::from(owned_skip),
        DispositionTarget::from(owned_take),
        DispositionTarget::from(frozen),
        DispositionTarget::reviewed(missing, &missing_version),
        DispositionTarget::reviewed(reviewed_ok, &ok_version),
        DispositionTarget::reviewed(reviewed_stale, &stale_version),
        DispositionTarget::from(open), // duplicate
    ];

    let audit_before = audit_rows(db).await.len();
    let captured = ace_testkit::LogCapture::this_thread();
    let outcomes = svc
        .bulk_disposition(
            &alice,
            &targets,
            "FALSE_POSITIVE",
            &takes,
            Some("mixed batch"),
        )
        .await
        .expect("runs batch");

    let perm_queries = captured
        .text()
        .lines()
        .filter(|line| line.contains("FROM service.permissions"))
        .count();
    assert_eq!(perm_queries, 1, "expected 1 permission lookup");

    assert_eq!(outcomes.len(), 7, "duplicate alert must be deduplicated");
    assert_eq!(outcomes[0].alert, open);
    assert!(outcomes[0].result.is_ok());

    assert_eq!(outcomes[1].alert, owned_skip);
    assert!(matches!(
        outcomes[1].result,
        Err(ServiceError::AlertOwned { alert, owner, .. }) if alert == owned_skip && owner == bob_id.0
    ));

    assert_eq!(outcomes[2].alert, owned_take);
    assert!(outcomes[2].result.is_ok());

    assert_eq!(outcomes[3].alert, frozen);
    assert!(matches!(outcomes[3].result, Err(ServiceError::Conflict(_))));

    assert_eq!(outcomes[4].alert, missing);
    assert!(matches!(outcomes[4].result, Err(ServiceError::NotFound(_))));

    assert_eq!(outcomes[5].alert, reviewed_ok);
    assert!(outcomes[5].result.is_ok());

    assert_eq!(outcomes[6].alert, reviewed_stale);
    assert!(matches!(outcomes[6].result, Err(ServiceError::Conflict(_))));

    // Only the 3 successes wrote audit rows and changed disposition.
    assert_eq!(audit_rows(db).await.len(), audit_before + 3);
    for id in [open, owned_take, reviewed_ok] {
        assert_eq!(
            row(db, id).await.disposition.as_deref(),
            Some("FALSE_POSITIVE")
        );
    }
    assert_eq!(row(db, owned_skip).await.disposition, None);
    assert_eq!(
        row(db, frozen).await.disposition.as_deref(),
        Some("SIMULATED")
    );
    assert_eq!(row(db, reviewed_stale).await.disposition, None);
}

#[tokio::test]
async fn bulk_disposition_validates_request_inputs_after_permission_check() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let alice_id = UserId(Uuid::from_u128(0xB5));
    let alice = user(alice_id);
    exists(db, &Holder::User(alice_id)).await;
    let root = alert(db).await;

    // Permission check runs first so an unauthorized caller cannot probe config or limits.
    assert!(matches!(
        svc.bulk_disposition(&alice, &[], "NOT_A_DISPOSITION", &BTreeMap::new(), None)
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:write"
    ));

    grant(db, &Holder::User(alice_id), "alert", "write", Effect::Allow).await;
    let key_id = ApiKeyId(Uuid::from_u128(0xB6));
    exists(db, &Holder::ApiKey(key_id)).await;
    grant(db, &Holder::ApiKey(key_id), "alert", "write", Effect::Allow).await;
    let audit_before = audit_rows(db).await.len();

    assert!(matches!(
        svc.bulk_disposition(&alice, &[], "FALSE_POSITIVE", &BTreeMap::new(), None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let too_many: Vec<DispositionTarget<'_>> = (0..=ace_service::MAX_BULK_DISPOSITION_ALERTS)
        .map(|_| DispositionTarget::from(Uuid::new_v4()))
        .collect();
    assert!(matches!(
        svc.bulk_disposition(&alice, &too_many, "FALSE_POSITIVE", &BTreeMap::new(), None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    for bad_disp in ["bad name", "NOT_ONE", "SIMULATED"] {
        assert!(matches!(
            svc.bulk_disposition(
                &alice,
                &[DispositionTarget::from(root)],
                bad_disp,
                &BTreeMap::new(),
                None
            )
            .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let long_comment = "x".repeat(ace_service::MAX_COMMENT_CHARS + 1);
    assert!(matches!(
        svc.bulk_disposition(
            &alice,
            &[DispositionTarget::from(root)],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            Some(&long_comment),
        )
        .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        svc.bulk_disposition(
            &key(key_id, None),
            &[DispositionTarget::from(root)],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            Some("comment from ownerless key"),
        )
        .await,
        Err(ServiceError::Forbidden(_))
    ));

    assert_eq!(row(db, root).await.disposition, None);
    assert_eq!(audit_rows(db).await.len(), audit_before);
}

#[tokio::test]
async fn bulk_disposition_keeps_preview_check_under_each_alerts_row_lock() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let svc = service(db);
    let alice_id = UserId(Uuid::from_u128(0xB7));
    let alice = user(alice_id);
    may_disposition(db, &[Holder::User(alice_id)]).await;

    let keep = alert(db).await;
    let reject = alert(db).await;
    for id in [keep, reject] {
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(id)
            .execute(db.pool())
            .await
            .expect("marks alerted");
    }
    let keep_ver = ace_service::disposition_version(keep, None, None);
    let reject_ver = ace_service::disposition_version(reject, None, None);

    let accept_check = |_: &ace_service::alert_preview::AlertPreview, _| Ok(true);
    let reject_check = |_: &ace_service::alert_preview::AlertPreview, _| Ok(false);

    // Without alert:read, preview check inside disposition_in still refuses each alert.
    let denied = svc
        .bulk_disposition(
            &alice,
            &[DispositionTarget::reviewed(keep, &keep_ver).with_preview_check(&accept_check)],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            None,
        )
        .await
        .expect("runs batch");
    assert!(matches!(
        denied[0].result,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:read"
    ));
    assert_eq!(row(db, keep).await.disposition, None);

    grant(db, &Holder::User(alice_id), "alert", "read", Effect::Allow).await;
    let outcomes = svc
        .bulk_disposition(
            &alice,
            &[
                DispositionTarget::reviewed(keep, &keep_ver).with_preview_check(&accept_check),
                DispositionTarget::reviewed(reject, &reject_ver).with_preview_check(&reject_check),
            ],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            None,
        )
        .await
        .expect("runs batch");
    assert!(outcomes[0].result.is_ok());
    assert!(matches!(outcomes[1].result, Err(ServiceError::Conflict(_))));
    assert_eq!(
        row(db, keep).await.disposition.as_deref(),
        Some("FALSE_POSITIVE")
    );
    assert_eq!(row(db, reject).await.disposition, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_disposition_stops_on_pool_failure_but_continues_on_per_alert_db_error() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice_id = UserId(Uuid::from_u128(0xB8));
    let alice = user(alice_id);
    may_disposition(db, &[Holder::User(alice_id)]).await;
    grant(db, &Holder::User(alice_id), "alert", "read", Effect::Allow).await;

    // A per-alert sqlx::Error::Database(_) (check constraint on one alert's root update) fails
    // only that alert; subsequent alerts in the same batch still execute and commit.
    let broken = alert(db).await;
    let healthy = alert(db).await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE analysis.roots
             ADD CONSTRAINT reject_broken_alert CHECK (id <> '{broken}' OR disposition IS NULL) NOT VALID"
    )))
    .execute(db.pool())
    .await
    .expect("adds per-alert constraint");

    let svc = service(db);
    let outcomes = svc
        .bulk_disposition(
            &alice,
            &[
                DispositionTarget::from(broken),
                DispositionTarget::from(healthy),
            ],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            Some("comment"),
        )
        .await
        .expect("runs batch");
    assert_eq!(outcomes.len(), 2);
    assert!(
        matches!(
            outcomes[0].result,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(
                ace_core::db::DbError::Sqlx(sqlx::Error::Database(_))
            )))
        ),
        "{:?}",
        outcomes[0].result
    );
    assert!(outcomes[1].result.is_ok(), "{:?}", outcomes[1].result);
    assert_eq!(row(db, broken).await.disposition, None);
    assert_eq!(
        row(db, healthy).await.disposition.as_deref(),
        Some("FALSE_POSITIVE")
    );

    // A pool/connection failure mid-batch stops opening further transactions and returns
    // ServiceError::Unavailable for the unattempted alerts while preserving committed outcomes.
    let first = alert(db).await;
    let second = alert(db).await;
    let third = alert(db).await;
    let fourth = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("marks alerted");
    let first_ver = ace_service::disposition_version(first, None, None);

    let dedicated = ace_core::db::Db::connect(test_db.config())
        .await
        .expect("connects dedicated pool");
    let dedicated_svc = service(&dedicated);
    let close_pool = dedicated.pool().clone();
    let close_task = std::sync::Mutex::new(None);
    let close_on_first = |_: &ace_service::alert_preview::AlertPreview, _| {
        let pool = close_pool.clone();
        // `PgPool::close` marks the pool closed as soon as the close future is created, while
        // awaiting `first`'s active transaction connection to return on commit, so `second` hits
        // `PoolClosed`.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let handle = tokio::spawn(async move {
            let fut = pool.close();
            tx.send(pool.is_closed()).expect("sends pool closed status");
            fut.await;
        });
        let is_closed = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("pool close starts");
        assert!(is_closed, "pool closes before returning from preview check");
        *close_task.lock().expect("lock") = Some(handle);
        Ok(true)
    };
    let outcomes = dedicated_svc
        .bulk_disposition(
            &alice,
            &[
                DispositionTarget::reviewed(first, &first_ver).with_preview_check(&close_on_first),
                DispositionTarget::from(second),
                DispositionTarget::from(third),
                DispositionTarget::from(fourth),
            ],
            "FALSE_POSITIVE",
            &BTreeMap::new(),
            None,
        )
        .await
        .expect("returns partial outcomes");

    let close_handle = close_task.lock().expect("lock").take();
    if let Some(handle) = close_handle {
        tokio::time::timeout(std::time::Duration::from_secs(10), handle)
            .await
            .expect("pool close finishes")
            .expect("pool close task did not panic");
    }

    assert_eq!(outcomes.len(), 4);
    assert_eq!(outcomes[0].alert, first);
    assert!(outcomes[0].result.is_ok(), "{:?}", outcomes[0].result);

    assert_eq!(outcomes[1].alert, second);
    assert!(
        matches!(
            outcomes[1].result,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(
                ace_core::db::DbError::Sqlx(sqlx::Error::PoolClosed)
            )))
        ),
        "expected PoolClosed on second alert, got {:?}",
        outcomes[1].result
    );

    for (idx, expected) in [(2, third), (3, fourth)] {
        assert_eq!(outcomes[idx].alert, expected);
        assert!(
            matches!(outcomes[idx].result, Err(ServiceError::Unavailable(_))),
            "expected Unavailable for unattempted alert {expected}, got {:?}",
            outcomes[idx].result
        );
    }

    assert_eq!(
        row(db, first).await.disposition.as_deref(),
        Some("FALSE_POSITIVE")
    );
    for unattempted in [second, third, fourth] {
        assert_eq!(row(db, unattempted).await.disposition, None);
    }
}
