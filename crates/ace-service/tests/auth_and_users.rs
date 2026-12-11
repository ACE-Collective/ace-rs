use crate::common::*;

async fn sessions_of(db: &Db, user: UserId) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM service.sessions WHERE user_id = $1")
        .bind(user.0)
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

fn is_not_authenticated<T: std::fmt::Debug>(result: Result<T, ServiceError>) -> bool {
    matches!(result, Err(ServiceError::NotAuthenticated))
}

/// The Done check. A session and a key each become their actor, and that actor reaches
/// `Service::disposition`: 5.2's check refuses it until a grant allows it, and 5.3's row names it.
#[tokio::test]
async fn a_session_and_an_api_key_reach_the_service_layer_as_their_actors() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "Alice").await;

    let session = service
        .login("ALICE", Password::new(PASSWORD), None)
        .await
        .expect("logs in, in any case");
    let from_session = service
        .authenticate_session(session.token.expose())
        .await
        .expect("authenticates");
    let expected_user = Actor::User {
        id: alice,
        name: "alice".to_owned(),
    };
    assert_eq!(from_session, expected_user);
    assert_eq!(session.actor, expected_user);

    let owned = service
        .create_api_key(&boss, "triage", Some(alice), &[])
        .await
        .expect("makes a key");
    let from_owned = service
        .authenticate_api_key(owned.token.expose())
        .await
        .expect("authenticates");
    assert_eq!(
        from_owned,
        Actor::ApiKey {
            id: owned.id,
            name: "triage".to_owned(),
            owner: Some(alice),
        }
    );
    let unowned = service
        .create_api_key(&boss, "collector", None, &[])
        .await
        .expect("makes a key");
    let from_unowned = service
        .authenticate_api_key(unowned.token.expose())
        .await
        .expect("authenticates");
    assert_eq!(
        from_unowned,
        Actor::ApiKey {
            id: unowned.id,
            name: "collector".to_owned(),
            owner: None,
        }
    );

    // 5.2: nobody holds anything yet.
    let root = alert(db).await;
    for actor in [&from_session, &from_owned, &from_unowned] {
        assert!(
            matches!(
                service.disposition(actor, root, "IGNORE", None, None).await,
                Err(ServiceError::PermissionDenied { .. })
            ),
            "{actor}"
        );
    }

    // Alice's grant reaches her session and not yet her key, which needs its own as well.
    grant(db, &Holder::User(alice), "alert", "write", Effect::Allow).await;
    service
        .disposition(&from_session, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("a session dispositions");
    let by_session = last_audit(db).await;
    assert_eq!(by_session.action, "disposition");
    assert_eq!(
        by_session.actor,
        json!({"kind": "user", "id": alice.0, "name": "alice"})
    );
    assert!(matches!(
        service
            .disposition(&from_owned, root, "IGNORE", None, None)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    grant(db, &Holder::ApiKey(owned.id), "alert", "*", Effect::Allow).await;
    service
        .disposition(&from_owned, root, "IGNORE", None, None)
        .await
        .expect("a key dispositions");
    let by_key = last_audit(db).await;
    assert_eq!(
        by_key.actor,
        json!({"kind": "api_key", "id": owned.id.0, "name": "triage", "owner": alice.0})
    );
    assert_eq!(
        row(db, root).await.by,
        Some(json!({"kind": "api_key", "id": owned.id.0, "name": "triage", "owner": alice.0}))
    );

    // And the owner losing the grant stops the key at once, with the same token.
    service
        .revoke(
            &boss,
            &Holder::User(alice),
            &pattern("alert", "write"),
            Effect::Allow,
        )
        .await
        .expect("revokes");
    let still = service
        .authenticate_api_key(owned.token.expose())
        .await
        .expect("still authenticates");
    assert!(matches!(
        service
            .disposition(&still, root, "IGNORE", None, None)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

/// The same answer, in every word, whichever check failed.
#[tokio::test]
async fn every_failed_login_gets_the_same_answer() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let off = new_user(&service, &boss, "off").await;
    service
        .set_user_enabled(&boss, off, false)
        .await
        .expect("disables");

    let too_long = format!("{PASSWORD}{}", "x".repeat(2000));
    let attempts = [
        ("alice", "wrong password wrong password"),
        ("alice", ""),
        ("alice", &too_long),
        ("nobody", PASSWORD),
        ("not a valid username!", PASSWORD),
        ("", PASSWORD),
        ("off", PASSWORD),
    ];
    for (name, password) in attempts {
        let error = service
            .login(name, Password::new(password), None)
            .await
            .expect_err("refused");
        assert!(
            matches!(error, ServiceError::NotAuthenticated),
            "{name}: {error}"
        );
        assert_eq!(error.to_string(), "not authenticated", "{name}");
    }
    assert_eq!(sessions_of(db, alice).await, 0);
    assert_eq!(sessions_of(db, off).await, 0);
    assert_eq!(
        audit_rows(db)
            .await
            .iter()
            .filter(|row| row.action == "login")
            .count(),
        0,
        "a failed login has no row, so nobody can fill the table from outside"
    );
}

/// An unknown user costs what a wrong password costs: the median over interleaved attempts, within a
/// factor far wider than noise and far narrower than what leaving out the dummy hash does, which
/// is about a hundred times.
#[tokio::test]
async fn an_unknown_user_takes_as_long_as_a_wrong_password() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    new_user(&service, &boss, "alice").await;
    let off = new_user(&service, &boss, "off").await;
    service
        .set_user_enabled(&boss, off, false)
        .await
        .expect("disables");

    async fn time(service: &Service, name: &str) -> Duration {
        let started = Instant::now();
        assert!(is_not_authenticated(
            service
                .login(name, Password::new("not this one, surely"), None)
                .await
        ));
        started.elapsed()
    }
    // The dummy is made on first use.
    time(&service, "nobody").await;

    let names = ["alice", "nobody", "off", "not a valid username!"];
    let mut timings = vec![Vec::new(); names.len()];
    for _ in 0..15 {
        for (name, times) in names.iter().zip(&mut timings) {
            times.push(time(&service, name).await);
        }
    }
    let medians: Vec<Duration> = timings
        .iter_mut()
        .map(|times| {
            times.sort();
            times[times.len() / 2]
        })
        .collect();
    for (name, median) in names.iter().zip(&medians).skip(1) {
        assert!(
            *median < medians[0] * 4 && medians[0] < *median * 4,
            "{name} took {median:?} and a wrong password {:?}",
            medians[0]
        );
    }
}

/// Stored only as hashes: a token, a secret and a password appear nowhere, and the stored value is what
/// the docs say it is.
#[tokio::test]
async fn credentials_are_stored_only_as_hashes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let key = service
        .create_api_key(&boss, "triage", Some(alice), &[])
        .await
        .expect("makes a key");

    let rows = credential_rows(db).await.join("\n");
    let audit: String =
        sqlx::query_scalar("SELECT string_agg(row_to_json(a)::text, ' ') FROM service.audit a")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    for token in [session.token.expose(), key.token.expose()] {
        let secret = token.rsplit('_').next().expect("a secret");
        assert_eq!(secret.len(), 64, "256 bits as hex");
        assert!(!rows.contains(secret));
        assert!(!audit.contains(secret));
    }
    assert!(!rows.contains(PASSWORD));
    assert!(!audit.contains(PASSWORD));
    assert!(!audit.contains("argon2"), "not even a password's hash");

    let (hash, stored_session, stored_key): (String, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT u.password_hash,
                (SELECT secret_hash FROM service.sessions),
                (SELECT secret_hash FROM service.api_keys WHERE name = 'triage')
         FROM service.users u WHERE u.username = 'alice'",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );
    assert_eq!(
        stored_session,
        Sha256::digest(session.token.expose()).to_vec()
    );
    assert_eq!(stored_key, Sha256::digest(key.token.expose()).to_vec());

    // Two users with one password share no hash.
    let bob = new_user(&service, &boss, "bob").await;
    let bobs: String = sqlx::query_scalar("SELECT password_hash FROM service.users WHERE id = $1")
        .bind(bob.0)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_ne!(hash, bobs);

    // The database refuses a password that isn't a hash, whatever writes it.
    let plaintext = sqlx::query("UPDATE service.users SET password_hash = $1 WHERE id = $2")
        .bind(PASSWORD)
        .bind(alice.0)
        .execute(db.pool())
        .await
        .expect_err("refused");
    assert!(
        plaintext.to_string().contains("password_hash"),
        "{plaintext}"
    );

    // Neither is printable by accident.
    assert_eq!(
        format!("{:?}", Password::new(PASSWORD)),
        "Password([hidden])"
    );
    assert!(!format!("{session:?}").contains(session.token.expose()));
    assert!(!format!("{key:?}").contains(key.token.expose()));
}

/// A wrong secret fails wherever it's wrong, and the right secret under another kind or id does too.
#[tokio::test]
async fn a_token_must_match_in_every_byte() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let key = service
        .create_api_key(&boss, "triage", None, &[])
        .await
        .expect("makes a key");
    let other = service
        .create_api_key(&boss, "other", None, &[])
        .await
        .expect("makes a key");

    fn flip(token: &str, index: usize) -> String {
        let mut bytes = token.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).expect("ASCII")
    }
    let secret_at = key.token.expose().rfind('_').expect("a secret") + 1;
    let length = key.token.expose().len();
    for index in [
        secret_at,
        secret_at + 1,
        secret_at + 31,
        length - 2,
        length - 1,
    ] {
        assert!(
            is_not_authenticated(
                service
                    .authenticate_api_key(&flip(key.token.expose(), index))
                    .await
            ),
            "byte {index} of a key"
        );
        assert!(
            is_not_authenticated(
                service
                    .authenticate_session(&flip(session.token.expose(), index))
                    .await
            ),
            "byte {index} of a session"
        );
    }

    let (key_kind, session_kind) = (key.token.expose(), session.token.expose());
    let as_session = key_kind.replacen("ace-rs-k", "ace-rs-s", 1);
    let as_key = session_kind.replacen("ace-rs-s", "ace-rs-k", 1);
    let other_id = format!(
        "ace-rs-k_{}_{}",
        other.id.0.simple(),
        key_kind.rsplit('_').next().expect("a secret")
    );
    for (what, presented) in [
        ("a key as a session", key_kind),
        ("a key's kind changed", as_session.as_str()),
        ("empty", ""),
        ("no secret", "ace-rs-s_0_"),
        ("cut short", &session_kind[..session_kind.len() - 1]),
    ] {
        assert!(
            is_not_authenticated(service.authenticate_session(presented).await),
            "{what}"
        );
    }
    for (what, presented) in [
        ("a session as a key", session_kind),
        ("a session's kind changed", as_key.as_str()),
        ("another key's id", other_id.as_str()),
        ("empty", ""),
    ] {
        assert!(
            is_not_authenticated(service.authenticate_api_key(presented).await),
            "{what}"
        );
    }
    // A secret whose hash starts, or ends, with the same two bytes as the real one's. Comparing only
    // part of the hash would let one through, and changing a byte above wouldn't show that.
    let stored = Sha256::digest(key_kind.as_bytes());
    let prefix = &key_kind[..key_kind.len() - 64];
    let near_miss = |same: &dyn Fn(&[u8]) -> bool| {
        (0_u64..)
            .map(|n| format!("{prefix}{n:064x}"))
            .find(|candidate| {
                candidate != key_kind && same(Sha256::digest(candidate.as_bytes()).as_slice())
            })
            .expect("one exists")
    };
    let starts = near_miss(&|hash| hash[..2] == stored[..2]);
    let ends = near_miss(&|hash| hash[30..] == stored[30..]);
    for (what, presented) in [("starts", &starts), ("ends", &ends)] {
        assert!(
            is_not_authenticated(service.authenticate_api_key(presented).await),
            "a hash that {what} the same"
        );
    }

    // The originals still work, so the refusals above weren't for some other reason.
    service
        .authenticate_api_key(key_kind)
        .await
        .expect("authenticates");
    service
        .authenticate_session(session_kind)
        .await
        .expect("authenticates");
}

/// A session ends at its time, as the database's clock has it, and a login clears out the dead ones.
#[tokio::test]
async fn a_session_expires() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    // the login's transaction began between these two reads, and its now() is when the lifetime
    // starts; `clocks` allows for the database's clock against the test's
    let before = chrono::Utc::now();
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let after = chrono::Utc::now();
    let lifetime = chrono::Duration::seconds(i64::from(SESSION_LIFETIME_SECONDS));
    let clocks = chrono::Duration::seconds(1);
    assert!(
        session.expires_at >= before + lifetime - clocks
            && session.expires_at <= after + lifetime + clocks,
        "expires at {}, logged in between {before} and {after}",
        session.expires_at
    );
    service
        .authenticate_session(session.token.expose())
        .await
        .expect("authenticates");

    sqlx::query("UPDATE service.sessions SET expires_at = now() - interval '1 second'")
        .execute(db.pool())
        .await
        .expect("ages it");
    assert!(is_not_authenticated(
        service.authenticate_session(session.token.expose()).await
    ));
    assert!(
        !service
            .logout(session.token.expose())
            .await
            .expect("logs out"),
        "an expired session has nothing to end"
    );
    assert_eq!(sessions_of(db, alice).await, 1, "the row is still there");

    service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    assert_eq!(sessions_of(db, alice).await, 1, "the dead one went");
}

/// A login always ends in a new id, and stops the one it came with. Sessions don't otherwise affect
/// each other, as with two browsers.
#[tokio::test]
async fn a_login_rotates_and_a_logout_revokes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let login = |previous: Option<String>| {
        let service = service.clone();
        async move {
            service
                .login("alice", Password::new(PASSWORD), previous.as_deref())
                .await
                .expect("logs in")
        }
    };

    let first = login(None).await;
    let other_browser = login(None).await;
    let second = login(Some(first.token.expose().to_owned())).await;
    assert_ne!(first.token.expose(), second.token.expose());
    assert!(is_not_authenticated(
        service.authenticate_session(first.token.expose()).await
    ));
    service
        .authenticate_session(other_browser.token.expose())
        .await
        .expect("still live");

    // A cookie with the right id and a wrong secret ends nothing.
    let forged = format!(
        "{}{}",
        &second.token.expose()[..second.token.expose().len() - 1],
        if second.token.expose().ends_with('0') {
            '1'
        } else {
            '0'
        }
    );
    login(Some(forged)).await;
    service
        .authenticate_session(second.token.expose())
        .await
        .expect("still live");

    assert!(
        service
            .logout(second.token.expose())
            .await
            .expect("logs out")
    );
    assert!(is_not_authenticated(
        service.authenticate_session(second.token.expose()).await
    ));
    assert!(
        !service
            .logout(second.token.expose())
            .await
            .expect("no error"),
        "a second logout is nothing"
    );
    assert!(!service.logout("rubbish").await.expect("no error"));
    assert_eq!(sessions_of(db, alice).await, 2);
}

/// A disabled user gets no actor from anything, their live sessions die and stay dead, and their keys
/// come back only with them. A key with no owner doesn't care.
#[tokio::test]
async fn a_disabled_user_has_no_actor_and_a_revoked_key_has_none() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let owned = service
        .create_api_key(&boss, "owned", Some(alice), &[])
        .await
        .expect("makes a key");
    let unowned = service
        .create_api_key(&boss, "unowned", None, &[])
        .await
        .expect("makes a key");

    assert!(
        service
            .set_user_enabled(&boss, alice, false)
            .await
            .expect("disables")
    );
    assert!(
        !service
            .set_user_enabled(&boss, alice, false)
            .await
            .expect("no-op"),
        "already off"
    );
    assert_eq!(sessions_of(db, alice).await, 0);
    assert!(is_not_authenticated(
        service.authenticate_session(session.token.expose()).await
    ));
    assert!(is_not_authenticated(
        service.authenticate_api_key(owned.token.expose()).await
    ));
    assert!(is_not_authenticated(
        service.login("alice", Password::new(PASSWORD), None).await
    ));
    service
        .authenticate_api_key(unowned.token.expose())
        .await
        .expect("no owner to be disabled");

    assert!(
        service
            .set_user_enabled(&boss, alice, true)
            .await
            .expect("enables")
    );
    assert!(
        is_not_authenticated(service.authenticate_session(session.token.expose()).await),
        "enabling doesn't bring a session back"
    );
    service
        .authenticate_api_key(owned.token.expose())
        .await
        .expect("the key is back with its owner");
    service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in again");

    // `enabled` is what's checked at each request, whatever turned it off.
    let live = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    sqlx::query("UPDATE service.users SET enabled = false WHERE id = $1")
        .bind(alice.0)
        .execute(db.pool())
        .await
        .expect("disables around the service");
    assert!(is_not_authenticated(
        service.authenticate_session(live.token.expose()).await
    ));
    sqlx::query("UPDATE service.users SET enabled = true WHERE id = $1")
        .bind(alice.0)
        .execute(db.pool())
        .await
        .expect("enables around the service");

    // Revoked: the token is dead, and so are its grants.
    grant(
        db,
        &Holder::ApiKey(owned.id),
        "alert",
        "write",
        Effect::Allow,
    )
    .await;
    assert!(
        service
            .revoke_api_key(&boss, owned.id)
            .await
            .expect("revokes")
    );
    assert!(
        !service
            .revoke_api_key(&boss, owned.id)
            .await
            .expect("no-op"),
        "already gone"
    );
    assert!(is_not_authenticated(
        service.authenticate_api_key(owned.token.expose()).await
    ));
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM service.permissions WHERE api_key_id = $1")
            .bind(owned.id.0)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(grants, 0);
}

/// A login racing a disable, many times: however they fall, no session outlives the disable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_session_survives_a_disable_it_raced() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    for _ in 0..10 {
        let login = {
            let service = service.clone();
            tokio::spawn(async move { service.login("alice", Password::new(PASSWORD), None).await })
        };
        let disable = {
            let (service, boss) = (service.clone(), boss.clone());
            tokio::spawn(async move { service.set_user_enabled(&boss, alice, false).await })
        };
        let login = login.await.expect("joins");
        disable.await.expect("joins").expect("disables");
        if let Ok(session) = &login {
            assert!(is_not_authenticated(
                service.authenticate_session(session.token.expose()).await
            ));
        }
        assert_eq!(sessions_of(db, alice).await, 0);
        service
            .set_user_enabled(&boss, alice, true)
            .await
            .expect("enables");
    }
}

#[tokio::test]
async fn a_user_changes_their_own_password_and_only_their_own() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let owned = service
        .create_api_key(&boss, "owned", Some(alice), &[])
        .await
        .expect("makes a key");
    let key_actor = service
        .authenticate_api_key(owned.token.expose())
        .await
        .expect("authenticates");

    // No grants are needed. A key can't, whatever it holds: a leak mustn't become an account.
    grant(db, &Holder::ApiKey(owned.id), "*", "*", Effect::Allow).await;
    let refused = service
        .change_own_password(
            &key_actor,
            Password::new(PASSWORD),
            Password::new(OTHER_PASSWORD),
        )
        .await
        .expect_err("refused");
    assert!(
        matches!(&refused, ServiceError::PermissionDenied { permission, .. } if *permission == USER_SELF),
        "{refused}"
    );

    assert!(is_not_authenticated(
        service
            .change_own_password(
                &session.actor,
                Password::new("not the right one"),
                Password::new(OTHER_PASSWORD),
            )
            .await
    ));
    assert!(matches!(
        service
            .change_own_password(
                &session.actor,
                Password::new(PASSWORD),
                Password::new("short"),
            )
            .await,
        Err(ServiceError::WeakPassword)
    ));
    service
        .authenticate_session(session.token.expose())
        .await
        .expect("nothing changed yet");

    service
        .change_own_password(
            &session.actor,
            Password::new(PASSWORD),
            Password::new(OTHER_PASSWORD),
        )
        .await
        .expect("changes");
    assert!(is_not_authenticated(
        service.authenticate_session(session.token.expose()).await
    ));
    assert!(is_not_authenticated(
        service.login("alice", Password::new(PASSWORD), None).await
    ));
    service
        .login("alice", Password::new(OTHER_PASSWORD), None)
        .await
        .expect("the new one works");
    service
        .authenticate_api_key(owned.token.expose())
        .await
        .expect("a key survives its owner's password change, as in ace3");

    // An admin's reset needs no old password and needs user:write, and ends sessions.
    assert!(matches!(
        service
            .reset_password(&session.actor, alice, Password::new(PASSWORD))
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    service
        .reset_password(&boss, alice, Password::new(PASSWORD))
        .await
        .expect("resets");
    assert_eq!(sessions_of(db, alice).await, 0);
    service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    assert!(matches!(
        service
            .reset_password(&boss, UserId(Uuid::from_u128(77)), Password::new(PASSWORD))
            .await,
        Err(ServiceError::NoUser(_))
    ));
}

/// Writes on users and keys need `user:write`, and refuse bad values before anything is stored.
#[tokio::test]
async fn account_writes_check_their_permission_and_their_values() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let nobody = session.actor.clone();
    let before = credential_rows(db).await;
    let audit_before = audit_rows(db).await;

    let refusals = [
        service
            .create_user(
                &nobody,
                &username("bob"),
                Password::new(PASSWORD),
                &Profile::default(),
            )
            .await
            .map(|_| ()),
        service
            .set_user_enabled(&nobody, alice, false)
            .await
            .map(|_| ()),
        service
            .create_api_key(&nobody, "mine", None, &[])
            .await
            .map(|_| ()),
        service
            .revoke_api_key(&nobody, ApiKeyId(Uuid::from_u128(5)))
            .await
            .map(|_| ()),
    ];
    for refusal in refusals {
        assert!(
            matches!(
                &refusal,
                Err(ServiceError::PermissionDenied { permission, .. }) if *permission == USER_WRITE
            ),
            "{refusal:?}"
        );
    }

    assert!(matches!(
        service
            .create_user(
                &boss,
                &username("ALICE"),
                Password::new(PASSWORD),
                &Profile::default()
            )
            .await,
        Err(ServiceError::UsernameTaken)
    ));
    for weak in [
        "",
        "short",
        &"x".repeat(MIN_PASSWORD_CHARS - 1),
        &"x".repeat(1025),
    ] {
        assert!(
            matches!(
                service
                    .create_user(
                        &boss,
                        &username("carol"),
                        Password::new(weak),
                        &Profile::default()
                    )
                    .await,
                Err(ServiceError::WeakPassword)
            ),
            "{} bytes",
            weak.len()
        );
    }
    for name in ["", "   ", &"x".repeat(256)] {
        assert!(matches!(
            service.create_api_key(&boss, name, None, &[]).await,
            Err(ServiceError::InvalidKeyName)
        ));
    }
    assert!(matches!(
        service
            .create_api_key(&boss, "orphan", Some(UserId(Uuid::from_u128(77))), &[])
            .await,
        Err(ServiceError::NoUser(_))
    ));
    assert!(matches!(
        service
            .set_user_enabled(&boss, UserId(Uuid::from_u128(77)), false)
            .await,
        Err(ServiceError::NoUser(_))
    ));
    // As in ace3, nobody disables themselves, or through their own key.
    let boss_id = match &boss {
        Actor::User { id, .. } => *id,
        _ => unreachable!("an admin is a user"),
    };
    assert!(matches!(
        service.set_user_enabled(&boss, boss_id, false).await,
        Err(ServiceError::CantDisableYourself)
    ));
    let own_key = Actor::ApiKey {
        id: ApiKeyId(Uuid::from_u128(0xAE)),
        name: "boss's".to_owned(),
        owner: Some(boss_id),
    };
    grant(
        db,
        &Holder::ApiKey(ApiKeyId(Uuid::from_u128(0xAE))),
        "*",
        "*",
        Effect::Allow,
    )
    .await;
    assert!(matches!(
        service.set_user_enabled(&own_key, boss_id, false).await,
        Err(ServiceError::CantDisableYourself)
    ));

    assert_eq!(
        credential_rows(db)
            .await
            .iter()
            .filter(|row| !row.contains("triage"))
            .cloned()
            .collect::<Vec<_>>(),
        before
    );
    assert_eq!(
        audit_rows(db)
            .await
            .into_iter()
            .filter(|row| row.action != "grant")
            .count(),
        audit_before.len()
            - audit_before
                .iter()
                .filter(|row| row.action == "grant")
                .count()
    );
}

/// A change to grants or groups that would leave its actor without `user:write` is refused and changes
/// nothing, whichever way it would go; one that leaves them holding it some other way goes ahead, and
/// someone else may still take it from them.
#[tokio::test]
async fn nobody_takes_their_own_user_write() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice_id = new_user(&service, &boss, "alice").await;
    let alice = user(alice_id);
    let admins = service.create_group(&boss, "admins").await.expect("makes");
    service
        .add_group_member(&boss, admins, alice_id)
        .await
        .expect("adds");
    service
        .grant(
            &boss,
            &Holder::Group(admins),
            &pattern("user", "*"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let audit = audit_rows(db).await.len();
    let refusals = [
        service
            .remove_group_member(&alice, admins, alice_id)
            .await
            .map(|_| ()),
        service.delete_group(&alice, admins).await.map(|_| ()),
        service
            .grant(
                &alice,
                &Holder::User(alice_id),
                &pattern("user", "write"),
                Effect::Deny,
            )
            .await
            .map(|_| ()),
        service
            .revoke(
                &alice,
                &Holder::Group(admins),
                &pattern("user", "*"),
                Effect::Allow,
            )
            .await
            .map(|_| ()),
    ];
    for refusal in refusals {
        assert!(
            matches!(refusal, Err(ServiceError::CantDropYourOwnUserWrite)),
            "{refusal:?}"
        );
    }
    assert_eq!(audit_rows(db).await.len(), audit, "nothing changed");
    assert!(service.allowed(&alice, &USER_WRITE).await.expect("checks"));

    // a change that leaves her holding it goes ahead
    service
        .grant(
            &alice,
            &Holder::User(alice_id),
            &pattern("user", "write"),
            Effect::Allow,
        )
        .await
        .expect("grants herself what she holds");
    assert!(
        service
            .remove_group_member(&alice, admins, alice_id)
            .await
            .expect("leaves")
    );
    // and someone else may take it from her
    assert!(
        service
            .revoke(
                &boss,
                &Holder::User(alice_id),
                &pattern("user", "write"),
                Effect::Allow
            )
            .await
            .expect("revokes")
    );
    assert!(!service.allowed(&alice, &USER_WRITE).await.expect("checks"));
}

#[test]
fn a_username_is_one_value_in_any_case() {
    assert_eq!(
        Username::new("Alice.B+1@Example.COM")
            .expect("valid")
            .as_str(),
        "alice.b+1@example.com"
    );
    let too_long = "x".repeat(65);
    for bad in ["", " ", "a b", "al\u{212A}ce", "a\nb", &too_long, "a:b"] {
        let error = Username::new(bad).expect_err("refused");
        assert!(
            bad.trim().is_empty() || !error.to_string().contains(bad),
            "an error doesn't repeat what was typed"
        );
    }
}

/// A grant goes with its holder. What records an actor stays: a row's `created_by`, a root's
/// `dispositioned_by` and the audit table, none of which has a foreign key.
#[tokio::test]
async fn deleting_a_user_removes_what_they_could_do_and_not_what_they_did() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let alice = new_user(&service, &boss, "alice").await;
    let bob = new_user(&service, &boss, "bob").await;
    let key = service
        .create_api_key(&boss, "alices", Some(alice), &[])
        .await
        .expect("makes a key");
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let member_of = group_of(db, Uuid::from_u128(40), alice).await;
    for holder in [
        Holder::User(alice),
        Holder::ApiKey(key.id),
        member_of.clone(),
    ] {
        grant(db, &holder, "*", "*", Effect::Allow).await;
    }
    let root = alert(db).await;
    service
        .disposition(&session.actor, root, "IGNORE", None, None)
        .await
        .expect("dispositions");
    // Alice grants something to Bob, so a row of someone else's names her as its maker.
    service
        .grant(
            &session.actor,
            &Holder::User(bob),
            &pattern("alert", "read"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let audit_before = audit_rows(db).await;

    sqlx::query("DELETE FROM service.users WHERE id = $1")
        .bind(alice.0)
        .execute(db.pool())
        .await
        .expect("deletes");

    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM service.permissions WHERE user_id = $1 OR api_key_id = $2),
                (SELECT count(*) FROM service.group_members WHERE user_id = $1),
                (SELECT count(*) FROM service.api_keys WHERE id = $2),
                (SELECT count(*) FROM service.sessions WHERE user_id = $1)",
    )
    .bind(alice.0)
    .bind(key.id.0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(counts, (0, 0, 0, 0));

    let by = json!({"kind": "user", "id": alice.0, "name": "alice"});
    assert_eq!(row(db, root).await.by, Some(by.clone()));
    let created_by: Value =
        sqlx::query_scalar("SELECT created_by::jsonb FROM service.permissions WHERE user_id = $1")
            .bind(bob.0)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(created_by, by);
    assert_eq!(audit_rows(db).await, audit_before);

    // The group's own grant stays: only the membership was hers.
    assert!(matches!(member_of, Holder::Group(_)));
    let group_grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM service.permissions WHERE group_id = $1")
            .bind(Uuid::from_u128(40))
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(group_grants, 1);

    // An actor kept past that point holds nothing.
    assert!(
        !service
            .allowed(&session.actor, &ALERT_WRITE)
            .await
            .expect("checks")
    );
}

/// The first admin: no account exists until an operator makes one, it holds everything, and a second
/// needs forcing. The command itself is in `ace-site-example`'s test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_user_is_an_admin_and_a_second_needs_forcing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);

    assert_eq!(
        credential_rows(db).await,
        Vec::<String>::new(),
        "no default account"
    );
    let bootstrap = component("bootstrap");
    assert!(
        service
            .allowed(&bootstrap, &USER_WRITE)
            .await
            .expect("checks")
    );
    assert!(
        !service
            .allowed(&bootstrap, &ALERT_WRITE)
            .await
            .expect("checks"),
        "it can make accounts and nothing else"
    );

    // Two at once: one wins.
    let attempts: Vec<_> = ["one", "two", "three", "four"]
        .into_iter()
        .map(|name| {
            let service = service.clone();
            tokio::spawn(async move {
                service
                    .create_first_user(&username(name), Password::new(PASSWORD), false)
                    .await
            })
        })
        .collect();
    let mut winners = Vec::new();
    for attempt in attempts {
        match attempt.await.expect("joins") {
            Ok(id) => winners.push(id),
            Err(ServiceError::UsersExist) => {}
            Err(error) => panic!("{error}"),
        }
    }
    assert_eq!(winners.len(), 1);
    let users_before = credential_rows(db).await;

    assert!(matches!(
        service
            .create_first_user(&username("another"), Password::new(PASSWORD), false)
            .await,
        Err(ServiceError::UsersExist)
    ));
    assert_eq!(credential_rows(db).await, users_before);

    let first = sqlx::query_scalar::<_, String>("SELECT username::text FROM service.users")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    let session = service
        .login(&first, Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    for permission in [&ALERT_WRITE, &USER_WRITE, &name("anything", "at-all")] {
        assert!(
            service
                .allowed(&session.actor, permission)
                .await
                .expect("checks"),
            "{permission}"
        );
    }
    let created_by: Value =
        sqlx::query_scalar("SELECT created_by::jsonb FROM service.permissions WHERE user_id = $1")
            .bind(winners[0].0)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(created_by, json!({"kind": "internal", "id": "bootstrap"}));

    let forced = service
        .create_first_user(&username("rescue"), Password::new(PASSWORD), true)
        .await
        .expect("forced");
    assert_ne!(forced, winners[0]);
    assert!(matches!(
        service
            .create_first_user(&username("rescue"), Password::new(PASSWORD), true)
            .await,
        Err(ServiceError::UsernameTaken)
    ));
}

/// What a browser gets told to keep.
#[tokio::test]
async fn the_session_cookie_has_its_attributes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    new_user(&service, &admin(db).await, "alice").await;
    let session: NewSession = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let token = session.token.expose();

    let tls = SessionCookie::new(Transport::Tls);
    assert_eq!(
        tls.set(&session),
        format!(
            "__Host-ace_rs_session={token}; Max-Age={SESSION_LIFETIME_SECONDS}; \
             Path=/; HttpOnly; SameSite=Lax; Secure"
        )
    );
    assert_eq!(
        tls.clear(),
        "__Host-ace_rs_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax; Secure"
    );
    let plain = SessionCookie::new(Transport::Plain);
    assert_eq!(
        plain.set(&session),
        format!(
            "ace_rs_session={token}; Max-Age={SESSION_LIFETIME_SECONDS}; Path=/; HttpOnly; SameSite=Lax"
        )
    );
    assert_eq!(
        plain.clear(),
        "ace_rs_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
    );

    let header = format!("session=ace3-flask-cookie; ace_rs_session={token}; other=1");
    assert_eq!(plain.read(&header), Some(token));
    assert_eq!(tls.read(&header), None, "not the name a TLS site uses");
    assert_eq!(plain.read("session=ace3-flask-cookie"), None);
}

/// ace3's `_reject_cross_site_cookie_write`, plus the port, plus the extractor that applies it.
#[tokio::test]
async fn a_request_authenticates_by_its_key_or_its_same_origin_session() {
    let safe = request("GET", None);
    assert!(safe.same_origin());
    assert!(
        RequestParts {
            method: "head",
            ..safe
        }
        .same_origin()
    );
    assert!(
        RequestParts {
            method: "OPTIONS",
            ..safe
        }
        .same_origin()
    );

    let write = request("POST", None);
    assert!(!write.same_origin(), "says nothing: not a browser");
    for (site, passes) in [
        ("same-origin", true),
        ("none", true),
        ("same-site", false),
        ("cross-site", false),
        ("nonsense", false),
    ] {
        assert_eq!(
            RequestParts {
                sec_fetch_site: Some(site),
                ..write
            }
            .same_origin(),
            passes,
            "{site}"
        );
    }
    assert!(
        !RequestParts {
            sec_fetch_site: Some("cross-site"),
            origin: Some("https://ace.example.com:7443"),
            ..write
        }
        .same_origin(),
        "Sec-Fetch-Site is what's believed when it's there"
    );
    for (origin, passes) in [
        ("https://ace.example.com:7443", true),
        ("https://ACE.example.com:7443", true),
        ("https://ace.example.com:5000", false),
        ("https://ace.example.com", false),
        ("https://evil.example.com:7443", false),
        ("https://ace.example.com:7443.evil.example", false),
        ("null", false),
    ] {
        assert_eq!(
            RequestParts {
                origin: Some(origin),
                ..write
            }
            .same_origin(),
            passes,
            "{origin}"
        );
    }
    assert!(
        !RequestParts {
            origin: Some("https://x"),
            host: None,
            ..write
        }
        .same_origin()
    );

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    new_user(&service, &boss, "alice").await;
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let key = service
        .create_api_key(&boss, "triage", None, &[])
        .await
        .expect("makes a key");
    let key_actor = service
        .authenticate_api_key(key.token.expose())
        .await
        .expect("authenticates");
    let cookie = format!("ace_rs_session={}", session.token.expose());

    let good_read = request("GET", Some(&cookie));
    assert_eq!(
        service
            .authenticate_request(&good_read)
            .await
            .expect("a read"),
        session.actor
    );
    let good_write = RequestParts {
        sec_fetch_site: Some("same-origin"),
        ..request("POST", Some(&cookie))
    };
    assert_eq!(
        service
            .authenticate_request(&good_write)
            .await
            .expect("a write"),
        session.actor
    );
    let cross_site = RequestParts {
        sec_fetch_site: Some("cross-site"),
        ..good_write
    };
    assert!(matches!(
        service.authenticate_request(&cross_site).await,
        Err(ServiceError::CrossSiteRequest)
    ));
    let bare = request("POST", Some(&cookie));
    assert!(matches!(
        service.authenticate_request(&bare).await,
        Err(ServiceError::CrossSiteRequest)
    ));
    assert!(is_not_authenticated(
        service.authenticate_request(&request("GET", None)).await
    ));

    // A bearer token needs no CSRF check: no other site's page can make a browser send one.
    let header = format!("bearer {}", key.token.expose());
    let by_key = RequestParts {
        authorization: Some(&header),
        ..request("POST", None)
    };
    assert_eq!(
        service.authenticate_request(&by_key).await.expect("a key"),
        key_actor
    );
    // A bad key isn't rescued by a good cookie.
    for authorization in ["Bearer rubbish", "Basic abc", "Bearer", "rubbish"] {
        let bad = RequestParts {
            authorization: Some(authorization),
            sec_fetch_site: Some("same-origin"),
            ..request("POST", Some(&cookie))
        };
        assert!(
            is_not_authenticated(service.authenticate_request(&bad).await),
            "{authorization}"
        );
    }
}

/// Everything at TRACE, including sqlx's statements, through every path a credential takes, with no
/// credential in it. The capture hears every thread, so it also hears whichever other tests are
/// running, which use the same password.
#[tokio::test]
async fn no_credential_reaches_the_log() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;

    let captured = ace_testkit::LogCapture::all_threads();

    let alice = new_user(&service, &boss, "alice").await;
    let in_the_wrong_box = "my-password-in-the-username-box";
    let wrong = "a-wrong-password-for-alice";
    assert!(is_not_authenticated(
        service.login("alice", Password::new(wrong), None).await
    ));
    assert!(is_not_authenticated(
        service
            .login(in_the_wrong_box, Password::new(wrong), None)
            .await
    ));
    let session = service
        .login("alice", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let actor = service
        .authenticate_session(session.token.expose())
        .await
        .expect("authenticates");
    let key = service
        .create_api_key(&boss, "triage", Some(alice), &[])
        .await
        .expect("makes a key");
    service
        .authenticate_api_key(key.token.expose())
        .await
        .expect("authenticates");
    assert!(is_not_authenticated(
        service
            .authenticate_api_key(&format!("{}x", key.token.expose()))
            .await
    ));
    let second = service
        .login(
            "alice",
            Password::new(PASSWORD),
            Some(session.token.expose()),
        )
        .await
        .expect("logs in");
    service
        .logout(second.token.expose())
        .await
        .expect("logs out");
    service
        .change_own_password(
            &actor,
            Password::new(PASSWORD),
            Password::new(OTHER_PASSWORD),
        )
        .await
        .expect("changes");
    service
        .reset_password(&boss, alice, Password::new("a third long passphrase"))
        .await
        .expect("resets");
    let first = service
        .create_first_user(
            &username("rescue"),
            Password::new("a fourth long passphrase"),
            true,
        )
        .await
        .expect("forced");
    let cookie = format!("ace_rs_session={}", session.token.expose());
    assert!(is_not_authenticated(
        service
            .authenticate_request(&request("POST", Some(&cookie)))
            .await
    ));

    let log = captured.text();

    // It really was listening.
    assert!(log.contains("a login failed"), "{log}");
    assert!(
        log.contains("a login failed for a name that isn't a user's"),
        "{log}"
    );
    assert!(log.contains(&alice.0.to_string()), "{log}");
    assert!(log.contains(&first.0.to_string()), "{log}");
    assert!(log.contains("AUDIT"), "{log}");
    assert!(log.contains("service.sessions"), "sqlx's statements: {log}");

    let (session_secret, key_secret) = (
        session.token.expose().rsplit('_').next().expect("a secret"),
        key.token.expose().rsplit('_').next().expect("a secret"),
    );
    let (second_secret, stored) = (
        second.token.expose().rsplit('_').next().expect("a secret"),
        hex::encode(Sha256::digest(key.token.expose())),
    );
    for secret in [
        PASSWORD,
        OTHER_PASSWORD,
        "a third long passphrase",
        "a fourth long passphrase",
        wrong,
        in_the_wrong_box,
        session_secret,
        key_secret,
        second_secret,
        &stored,
        // a real hash: this test binary's seeded users have '$argon2id$none'
        "$argon2id$v=",
    ] {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
}

pub(crate) async fn create_first_user_records_its_row() -> String {
    // Its own database, since it needs to find no users.
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let id = service(db)
        .create_first_user(&username("root"), Password::new(PASSWORD), false)
        .await
        .expect("makes it");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "internal", "id": "bootstrap"}),
            action: "create_first_user".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: None,
            after: Some(
                json!({"username": "root", "enabled": true, "timezone": "UTC", "queue": "default"})
            ),
            details: json!({"grants": "*:*", "forced": false}),
        }
    );
    row.action
}

pub(crate) async fn create_user_records_its_row(db: &Db) -> String {
    let service = service(db);
    let profile = Profile {
        display_name: Some(" Audited User ".to_owned()),
        email: Some("audited@example.com".to_owned()),
        timezone: Some("Europe/London".to_owned()),
        queue: Some(" triage ".to_owned()),
    };
    let id = service
        .create_user(
            &admin(db).await,
            &username("audited-user"),
            Password::new(PASSWORD),
            &profile,
        )
        .await
        .expect("makes a user");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_user".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: None,
            after: Some(json!({
                "username": "audited-user",
                "enabled": true,
                "display_name": "Audited User",
                "email": "audited@example.com",
                "timezone": "Europe/London",
                "queue": "triage",
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn set_user_enabled_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let id = new_user(&service, &boss, "audited-disable").await;
    service
        .login("audited-disable", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    service
        .set_user_enabled(&boss, id, false)
        .await
        .expect("disables");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_user_enabled".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: Some(json!({"enabled": true})),
            after: Some(json!({"enabled": false})),
            details: json!({"sessions_ended": 1}),
        }
    );
    let count = audit_rows(db).await.len();
    service
        .set_user_enabled(&boss, id, false)
        .await
        .expect("no-op");
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn reset_password_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let id = new_user(&service, &boss, "audited-reset").await;
    service
        .reset_password(&boss, id, Password::new(OTHER_PASSWORD))
        .await
        .expect("resets");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "reset_password".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: None,
            after: Some(json!({"password_changed": true})),
            details: json!({"sessions_ended": 0}),
        }
    );
    row.action
}

pub(crate) async fn change_own_password_records_its_row(db: &Db) -> String {
    let service = service(db);
    let id = new_user(&service, &admin(db).await, "audited-change").await;
    let session = service
        .login("audited-change", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    service
        .change_own_password(
            &session.actor,
            Password::new(PASSWORD),
            Password::new(OTHER_PASSWORD),
        )
        .await
        .expect("changes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "user", "id": id.0, "name": "audited-change"}),
            action: "change_own_password".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: None,
            after: Some(json!({"password_changed": true})),
            details: json!({"sessions_ended": 1}),
        }
    );
    row.action
}

pub(crate) async fn create_api_key_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let owner = new_user(&service, &boss, "audited-owner").await;
    let key = service
        .create_api_key(
            &boss,
            "  audited key  ",
            Some(owner),
            &[
                pattern("alert", "read"),
                pattern("Alert", "READ"),
                pattern("observable", "*"),
            ],
        )
        .await
        .expect("makes a key");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_api_key".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: None,
            after: Some(json!({
                "name": "audited key",
                "owner": owner.0,
                "scope": ["alert:read", "observable:*"],
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn revoke_api_key_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let key = service
        .create_api_key(&boss, "audited revoke", None, &[pattern("alert", "read")])
        .await
        .expect("makes a key");
    service
        .revoke_api_key(&boss, key.id)
        .await
        .expect("revokes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "revoke_api_key".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: Some(json!({"name": "audited revoke", "owner": null, "scope": ["alert:read"]})),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// The session's id out of its token: it's what a row names, and it can't authenticate alone.
fn session_id(session: &NewSession) -> String {
    let id = session.token.expose().split('_').nth(1).expect("an id");
    Uuid::try_parse(id).expect("a uuid").to_string()
}

pub(crate) async fn login_records_its_row(db: &Db) -> String {
    let service = service(db);
    let id = new_user(&service, &admin(db).await, "audited-login").await;
    let first = service
        .login("audited-login", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let second = service
        .login(
            "audited-login",
            Password::new(PASSWORD),
            Some(first.token.expose()),
        )
        .await
        .expect("logs in");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "user", "id": id.0, "name": "audited-login"}),
            action: "login".to_owned(),
            target: ("session".to_owned(), session_id(&second)),
            before: None,
            after: Some(json!({
                "user": id.0,
                "expires_at": second.expires_at,
            })),
            details: json!({"replaced_session": session_id(&first)}),
        }
    );
    row.action
}

pub(crate) async fn logout_records_its_row(db: &Db) -> String {
    let service = service(db);
    let id = new_user(&service, &admin(db).await, "audited-logout").await;
    let session = service
        .login("audited-logout", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    service
        .logout(session.token.expose())
        .await
        .expect("logs out");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "user", "id": id.0, "name": "audited-logout"}),
            action: "logout".to_owned(),
            target: ("session".to_owned(), session_id(&session)),
            before: Some(json!({
                "user": id.0,
                "expires_at": session.expires_at,
            })),
            after: None,
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    service.logout(session.token.expose()).await.expect("no-op");
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

/// `write_own` skips the permission check, so its callers are a short list, on purpose.
#[test]
fn only_a_person_s_own_writes_skip_the_permission_check() {
    let source = |file: &str| {
        std::fs::read_to_string(ace_testkit::manifest_dir().join("src").join(file))
            .expect("reads the source")
    };
    let calls = regex::Regex::new(r#"\.write_own\(\s*&?\w+\s*,\s*"(\w+)""#).expect("a pattern");
    let (auth, users, preferences) = (
        source("auth.rs"),
        source("users.rs"),
        source("preferences.rs"),
    );
    let found: BTreeSet<&str> = calls
        .captures_iter(&auth)
        .chain(calls.captures_iter(&users))
        .chain(calls.captures_iter(&preferences))
        .map(|call| call.get(1).expect("a name").as_str())
        .collect();
    assert_eq!(
        found,
        BTreeSet::from([
            "change_own_password",
            "login",
            "logout",
            "reset_preference",
            "set_preference",
            "update_own_profile"
        ])
    );
    assert!(!source("lib.rs").contains(".write_own("));
    assert!(!source("permission.rs").contains(".write_own("));
}

pub(crate) async fn update_user_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let id = new_user(&service, &boss, "audited-profile").await;
    let profile = Profile {
        display_name: Some("Audited".to_owned()),
        email: Some("a@example.com".to_owned()),
        timezone: Some("Asia/Tokyo".to_owned()),
        queue: Some("tier2".to_owned()),
    };
    assert!(
        service
            .update_user(&boss, id, &profile)
            .await
            .expect("updates")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "update_user".to_owned(),
            target: ("user".to_owned(), id.0.to_string()),
            before: Some(
                json!({"display_name": null, "email": null, "timezone": "UTC", "queue": "default"})
            ),
            after: Some(json!({
                "display_name": "Audited",
                "email": "a@example.com",
                "timezone": "Asia/Tokyo",
                "queue": "tier2",
            })),
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(
        !service
            .update_user(&boss, id, &profile)
            .await
            .expect("a no-op")
    );
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn update_own_profile_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(&service, db, "audited-own-profile", &[]).await;
    let profile = Profile {
        display_name: Some("Me".to_owned()),
        timezone: Some("America/New_York".to_owned()),
        queue: Some("my_queue".to_owned()),
        ..Profile::default()
    };
    assert!(
        service
            .update_own_profile(&me, &profile)
            .await
            .expect("needs no grant")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "update_own_profile".to_owned(),
            target: ("user".to_owned(), actor_id(&me).0.to_string()),
            before: Some(
                json!({"display_name": null, "email": null, "timezone": "UTC", "queue": "default"})
            ),
            after: Some(json!({
                "display_name": "Me",
                "email": null,
                "timezone": "America/New_York",
                "queue": "my_queue",
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn create_group_records_its_row(db: &Db) -> String {
    let service = service(db);
    let group = service
        .create_group(&admin(db).await, " audited group ")
        .await
        .expect("makes a group");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_group".to_owned(),
            target: ("group".to_owned(), group.0.to_string()),
            before: None,
            after: Some(json!({"name": "audited group"})),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn delete_group_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let group = service
        .create_group(&boss, "audited deletion")
        .await
        .expect("makes a group");
    let member = new_user(&service, &boss, "audited-member").await;
    service
        .add_group_member(&boss, group, member)
        .await
        .expect("adds");
    service
        .grant(
            &boss,
            &Holder::Group(group),
            &pattern("alert", "read"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    assert!(service.delete_group(&boss, group).await.expect("deletes"));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_group".to_owned(),
            target: ("group".to_owned(), group.0.to_string()),
            before: Some(json!({"name": "audited deletion"})),
            after: None,
            details: json!({"members": 1, "grants": 1}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(!service.delete_group(&boss, group).await.expect("a no-op"));
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn add_group_member_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let group = service
        .create_group(&boss, "audited joining")
        .await
        .expect("makes a group");
    let member = new_user(&service, &boss, "audited-joiner").await;
    assert!(
        service
            .add_group_member(&boss, group, member)
            .await
            .expect("adds")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_group_member".to_owned(),
            target: ("group".to_owned(), group.0.to_string()),
            before: None,
            after: Some(json!({"member": member.0})),
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(
        !service
            .add_group_member(&boss, group, member)
            .await
            .expect("a no-op")
    );
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn remove_group_member_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let group = service
        .create_group(&boss, "audited leaving")
        .await
        .expect("makes a group");
    let member = new_user(&service, &boss, "audited-leaver").await;
    service
        .add_group_member(&boss, group, member)
        .await
        .expect("adds");
    assert!(
        service
            .remove_group_member(&boss, group, member)
            .await
            .expect("removes")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_group_member".to_owned(),
            target: ("group".to_owned(), group.0.to_string()),
            before: Some(json!({"member": member.0})),
            after: None,
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(
        !service
            .remove_group_member(&boss, group, member)
            .await
            .expect("a no-op")
    );
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn set_api_key_scope_records_its_row(db: &Db) -> String {
    let service = service(db);
    let boss = admin(db).await;
    let key = service
        .create_api_key(&boss, "audited scope", None, &[pattern("alert", "read")])
        .await
        .expect("makes a key");
    let scope = [pattern("observable", "read"), pattern("alert", "*")];
    assert!(
        service
            .set_api_key_scope(&boss, key.id, "rescoped", &scope)
            .await
            .expect("sets it")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_api_key_scope".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: Some(json!({"name": "audited scope", "owner": null, "scope": ["alert:read"]})),
            after: Some(json!({
                "name": "rescoped",
                "owner": null,
                "scope": ["alert:*", "observable:read"],
            })),
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(
        !service
            .set_api_key_scope(&boss, key.id, "rescoped", &scope)
            .await
            .expect("a no-op")
    );
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

pub(crate) async fn create_own_api_key_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(
        &service,
        db,
        "audited-own-key",
        &[("user", "self"), ("alert", "read")],
    )
    .await;
    let key = service
        .create_own_api_key(&me, "mine", &[pattern("alert", "read")])
        .await
        .expect("makes a key");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "create_own_api_key".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: None,
            after: Some(json!({
                "name": "mine",
                "owner": actor_id(&me).0,
                "scope": ["alert:read"],
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn set_own_api_key_scope_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(
        &service,
        db,
        "audited-own-scope",
        &[("user", "self"), ("alert", "*")],
    )
    .await;
    let key = service
        .create_own_api_key(&me, "mine", &[pattern("alert", "read")])
        .await
        .expect("makes a key");
    assert!(
        service
            .set_own_api_key_scope(&me, key.id, "still mine", &[pattern("alert", "write")])
            .await
            .expect("sets it")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "set_own_api_key_scope".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: Some(json!({
                "name": "mine",
                "owner": actor_id(&me).0,
                "scope": ["alert:read"],
            })),
            after: Some(json!({
                "name": "still mine",
                "owner": actor_id(&me).0,
                "scope": ["alert:write"],
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn revoke_own_api_key_records_its_row(db: &Db) -> String {
    let service = service(db);
    let me = holding(
        &service,
        db,
        "audited-own-revoke",
        &[("user", "self"), ("alert", "read")],
    )
    .await;
    let key = service
        .create_own_api_key(&me, "mine", &[pattern("alert", "read")])
        .await
        .expect("makes a key");
    assert!(
        service
            .revoke_own_api_key(&me, key.id)
            .await
            .expect("revokes")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json(&me),
            action: "revoke_own_api_key".to_owned(),
            target: ("api_key".to_owned(), key.id.0.to_string()),
            before: Some(json!({
                "name": "mine",
                "owner": actor_id(&me).0,
                "scope": ["alert:read"],
            })),
            after: None,
            details: json!({}),
        }
    );
    let count = audit_rows(db).await.len();
    assert!(
        !service
            .revoke_own_api_key(&me, key.id)
            .await
            .expect("a no-op")
    );
    assert_eq!(audit_rows(db).await.len(), count, "a no-op has no row");
    row.action
}

/// ace3's `_check_scope_within_grants`: a key a user makes for themselves lists what it needs, each
/// pattern covering something ACE checks that they hold, and never `user:self`, and `own_permissions`
/// offers those. A key can't make one.
#[tokio::test]
async fn a_user_s_own_key_holds_only_what_they_do() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let me = holding(
        &service,
        db,
        "keymaker",
        &[("user", "self"), ("alert", "read")],
    )
    .await;
    // what the picker offers: the catalog's permissions they hold, without user:self
    let offered: Vec<String> = service
        .own_permissions(&me)
        .await
        .expect("reads")
        .iter()
        .map(|entry| entry.name.to_string())
        .collect();
    assert_eq!(offered, ["alert:read"]);
    let before = (permission_rows(db).await, credential_rows(db).await);
    for (scope, says) in [
        (vec![], "has to list"),
        (
            vec![pattern("alret", "read")],
            "alret:read matches no permission",
        ),
        (vec![pattern("alert", "*")], "alert:*"),
        (vec![pattern("*", "*")], "which you don't hold"),
        (
            vec![pattern("user", "self")],
            "user:self is only ever a person's",
        ),
    ] {
        let error = service
            .create_own_api_key(&me, "mine", &scope)
            .await
            .expect_err("refused");
        assert!(
            matches!(error, ServiceError::InvalidRequest(_)) && error.to_string().contains(says),
            "{scope:?}: {error}"
        );
    }
    let error = service
        .create_own_api_key(&me, "mine", &[pattern("alert", "*")])
        .await
        .expect_err("refused");
    assert_eq!(
        error.to_string(),
        "alert:* covers alert:create, alert:queue, alert:write, which you don't hold"
    );
    assert_eq!(
        (permission_rows(db).await, credential_rows(db).await),
        before,
        "a refused scope made nothing"
    );

    // what it may hold, it gets, and a repeated pattern is one row
    let key = service
        .create_own_api_key(
            &me,
            "mine",
            &[pattern("alert", "read"), pattern("ALERT", "Read")],
        )
        .await
        .expect("makes a key");
    let mine = service.own_api_keys(&me).await.expect("reads");
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, key.id);
    assert_eq!(mine[0].owner, Some(actor_id(&me)));
    assert_eq!(
        mine[0]
            .grants
            .iter()
            .map(|grant| format!("{}:{}", grant.major, grant.minor))
            .collect::<Vec<_>>(),
        ["alert:read"]
    );
    let as_key = service
        .authenticate_api_key(key.token.expose())
        .await
        .expect("authenticates");
    assert!(
        matches!(
            service
                .create_own_api_key(&as_key, "another", &[pattern("alert", "read")])
                .await,
            Err(ServiceError::PermissionDenied { ref permission, .. }) if *permission == USER_SELF
        ),
        "a key can't make a key"
    );
    assert!(matches!(
        service.own_account(&as_key).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.own_permissions(&as_key).await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    // someone else's key isn't there, to them
    let other = holding(
        &service,
        db,
        "other",
        &[("user", "self"), ("alert", "read")],
    )
    .await;
    let count = audit_rows(db).await.len();
    assert!(matches!(
        service
            .set_own_api_key_scope(&other, key.id, "theirs", &[pattern("alert", "read")])
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(
        !service
            .revoke_own_api_key(&other, key.id)
            .await
            .expect("reads as missing")
    );
    assert_eq!(audit_rows(db).await.len(), count);
    assert_eq!(service.own_api_keys(&other).await.expect("reads"), []);

    // a scope the owner no longer holds has to go before the key changes
    let boss = admin(db).await;
    service
        .revoke(
            &boss,
            &Holder::User(actor_id(&me)),
            &pattern("alert", "read"),
            Effect::Allow,
        )
        .await
        .expect("revokes");
    assert!(matches!(
        service
            .set_own_api_key_scope(&me, key.id, "renamed", &[pattern("alert", "read")])
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
}

/// Setting a scope replaces a key's allows and leaves a deny, so an administrator's deny can't be lifted
/// by rescoping.
#[tokio::test]
async fn a_scope_keeps_a_key_s_deny() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let key = service
        .create_api_key(&boss, "scoped", None, &[pattern("alert", "*")])
        .await
        .expect("makes a key");
    service
        .grant(
            &boss,
            &Holder::ApiKey(key.id),
            &pattern("alert", "write"),
            Effect::Deny,
        )
        .await
        .expect("denies");
    service
        .set_api_key_scope(&boss, key.id, "scoped", &[pattern("*", "*")])
        .await
        .expect("sets it");
    let as_key = service
        .authenticate_api_key(key.token.expose())
        .await
        .expect("authenticates");
    assert!(
        service
            .allowed(&as_key, &name("observable", "read"))
            .await
            .expect("checks")
    );
    assert!(
        !service
            .allowed(&as_key, &ALERT_WRITE)
            .await
            .expect("checks")
    );
    let keys = service.api_keys(&boss, None).await.expect("lists");
    let grants: Vec<String> = keys[0]
        .grants
        .iter()
        .map(|grant| format!("{}:{}:{:?}", grant.major, grant.minor, grant.effect))
        .collect();
    assert_eq!(grants, ["*:*:Allow", "alert:write:Deny"]);
    assert!(matches!(
        service
            .set_api_key_scope(&boss, ApiKeyId(Uuid::from_u128(99)), "x", &[])
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .create_api_key(&boss, "x", None, &[pattern("user", "self")])
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
}

/// The management reads: what each user holds, through which group, and who may see it.
#[tokio::test]
async fn reading_users_and_groups_needs_user_read() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let reader = holding(&service, db, "reader", &[("user", "read")]).await;
    let nobody = holding(&service, db, "nobody", &[]).await;
    let member = new_user(&service, &boss, "member").await;
    let group = service
        .create_group(&boss, "triage")
        .await
        .expect("a group");
    service
        .add_group_member(&boss, group, member)
        .await
        .expect("adds");
    service
        .grant(
            &boss,
            &Holder::Group(group),
            &pattern("alert", "read"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    service
        .grant(
            &boss,
            &Holder::User(member),
            &pattern("alert", "write"),
            Effect::Deny,
        )
        .await
        .expect("denies");
    service
        .set_user_enabled(&boss, member, false)
        .await
        .expect("disables");

    let detail = service.user(&reader, member).await.expect("reads");
    assert_eq!(detail.user.username, "member");
    assert!(!detail.user.enabled);
    assert_eq!(detail.grants.len(), 1);
    assert_eq!(detail.grants[0].effect, Effect::Deny);
    assert_eq!(detail.groups.len(), 1);
    assert_eq!(detail.groups[0].id, group);
    assert_eq!(detail.groups[0].members, [member]);
    assert_eq!(detail.groups[0].grants[0].major, "alert");

    let names = |users: Vec<ace_service::User>| -> Vec<String> {
        users.into_iter().map(|user| user.username).collect()
    };
    let all = names(service.users(&reader, true).await.expect("lists"));
    assert!(all.contains(&"member".to_owned()));
    let enabled = names(service.users(&reader, false).await.expect("lists"));
    assert!(!enabled.contains(&"member".to_owned()));
    assert_eq!(service.groups(&reader).await.expect("lists").len(), 1);
    assert!(
        service
            .permission_catalog(&reader)
            .await
            .expect("reads")
            .iter()
            .any(|entry| entry.name == ALERT_WRITE)
    );
    assert!(matches!(
        service.user(&reader, UserId(Uuid::from_u128(98))).await,
        Err(ServiceError::NoUser(_))
    ));

    for refused in [
        service.users(&nobody, true).await.map(|_| ()),
        service.user(&nobody, member).await.map(|_| ()),
        service.groups(&nobody).await.map(|_| ()),
        service.api_keys(&nobody, None).await.map(|_| ()),
        service.permission_catalog(&nobody).await.map(|_| ()),
    ] {
        assert!(matches!(
            refused,
            Err(ServiceError::PermissionDenied { .. })
        ));
    }
    let own = service.own_account(&nobody).await.expect("needs no grant");
    assert_eq!(own.username, "nobody");
    assert_eq!(own.timezone, "UTC");

    service
        .create_group(&boss, "Triage")
        .await
        .expect("a name in another case is another group");
    assert!(matches!(
        service.create_group(&boss, "triage").await,
        Err(ServiceError::GroupNameTaken)
    ));
    assert!(matches!(
        service
            .add_group_member(&boss, GroupId(Uuid::from_u128(97)), member)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .grant(
                &boss,
                &Holder::Group(GroupId(Uuid::from_u128(97))),
                &pattern("a", "b"),
                Effect::Allow
            )
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

/// A profile's fields are checked before anything is written, and a user changes only their own name and
/// timezone.
#[tokio::test]
async fn a_profile_is_checked() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let me = holding(&service, db, "profiled", &[]).await;
    let id = actor_id(&me);
    for bad in [
        Profile {
            timezone: Some("Mars/Olympus".to_owned()),
            ..Profile::default()
        },
        Profile {
            email: Some("no at sign".to_owned()),
            ..Profile::default()
        },
        Profile {
            email: Some("@example.com".to_owned()),
            ..Profile::default()
        },
        display_name("a\u{7}bell"),
        display_name(&"x".repeat(1025)),
    ] {
        assert!(
            matches!(
                service.update_user(&boss, id, &bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        service
            .update_own_profile(
                &me,
                &Profile {
                    email: Some("me@example.com".to_owned()),
                    ..Profile::default()
                }
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .update_user(&boss, UserId(Uuid::from_u128(96)), &display_name("x"))
            .await,
        Err(ServiceError::NoUser(_))
    ));
    // an empty field clears it, and a timezone's name is the canonical one
    service
        .update_user(
            &boss,
            id,
            &Profile {
                display_name: Some("Shown".to_owned()),
                email: Some("me@example.com".to_owned()),
                timezone: Some(" US/Eastern ".to_owned()),
                queue: None,
            },
        )
        .await
        .expect("updates");
    service
        .update_own_profile(&me, &display_name("  "))
        .await
        .expect("clears");
    let own = service.own_account(&me).await.expect("reads");
    assert_eq!(own.display_name, None);
    assert_eq!(own.email.as_deref(), Some("me@example.com"));
    assert_eq!(own.timezone, "US/Eastern");
}

/// The catalog lists every permission this crate checks, so a router that brings one has to add it.
#[test]
fn the_catalog_lists_every_permission_checked() {
    let source = std::fs::read_to_string(ace_testkit::manifest_dir().join("src/permission.rs"))
        .expect("reads the source");
    let known =
        regex::Regex::new(r#"PermissionName::known\("(\w+)", "(\w+)"\)"#).expect("a pattern");
    let checked: BTreeSet<String> = known
        .captures_iter(&source)
        .map(|found| format!("{}:{}", &found[1], &found[2]))
        .collect();
    let listed: BTreeSet<String> = CATALOG.iter().map(|entry| entry.name.to_string()).collect();
    assert_eq!(listed.len(), CATALOG.len(), "each once");
    assert_eq!(listed, checked);
    let mut directories = vec![ace_testkit::manifest_dir().join("src")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("reads the source") {
            let path = entry.expect("reads the source").path();
            if path.is_dir() {
                directories.push(path);
            } else if !path.ends_with("permission.rs") {
                let text = std::fs::read_to_string(&path).expect("reads the source");
                assert!(
                    !text.contains("PermissionName::known("),
                    "{}: a known permission belongs in permission.rs, beside the catalog",
                    path.display()
                );
            }
        }
    }
}
