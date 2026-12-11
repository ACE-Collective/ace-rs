use crate::common::*;

/// The analyst-edited lists' router (PLAN.md 5.14): a list and its entries read back, each write audited
/// with its actor, a bad entry refused, and a value returned as it was sent.
pub(crate) async fn lists_router(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let (alice, alices) = session_of(stack, "list-editor", &["list:read", "list:write"]).await;
    let a = Some(alices.as_str());
    let reader = key(stack, &["list:read"]).await;
    let r = Some(reader.as_str());
    let entries = at(ENTRIES, "", "").replace("{list}", TEST_LIST.name);
    let entry = |id: i64| {
        ENTRY
            .replace("{list}", TEST_LIST.name)
            .replace("{id}", &id.to_string())
    };
    let rows = audit_count(stack).await;

    let listed = client
        .json(M::GET, LISTS, LISTS, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(
        listed,
        json!({"lists": [
            {
                "name": "observable_detection", "description": "the observables ACE detects",
                "typed": true, "entries": 0,
            },
            {
                "name": "test_whitelist", "description": "a list for the tests", "typed": false,
                "entries": 0,
            },
        ]})
    );

    let hostile = "<script>alert(1)</script>@evil.example";
    let added = client
        .json(
            M::POST,
            ENTRIES,
            &entries,
            a,
            json(json!({"match": "substring", "value": hostile, "note": "</td><b>x"})),
            S::CREATED,
        )
        .await;
    assert_eq!(added["value"], hostile, "as it was sent");
    assert_eq!(added["match"], "substring");
    assert_eq!(added["ignore_case"], true, "ace3's whitelist ignored case");
    assert_eq!(added["note"], "</td><b>x");
    assert_eq!(added["created_by"]["kind"], "user");
    assert_eq!(added["created_by"]["id"], json!(alice.to_string()));
    let id = added["id"].as_i64().expect("an id");
    assert_eq!(audit_count(stack).await, rows + 1);
    let (actor, action): (Value, String) =
        sqlx::query_as("SELECT actor::jsonb, action FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(action, "add_list_entry");
    assert_eq!(
        actor["name"], "list-editor",
        "the audit row names the actor"
    );

    let second = client
        .json(
            M::POST,
            ENTRIES,
            &entries,
            a,
            json(json!({"match": "regex", "value": r"^bounce-\d+@", "ignore_case": false})),
            S::CREATED,
        )
        .await;
    let one = client
        .json(
            M::GET,
            LIST_ONE,
            &LIST_ONE.replace("{list}", TEST_LIST.name),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["entries"], json!([added.clone(), second.clone()]));
    assert!(one["version"].as_i64().is_some());
    client
        .json(
            M::GET,
            LIST_ONE,
            &LIST_ONE.replace("{list}", "no_such_list"),
            r,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;

    // what the service won't take
    for (body, status) in [
        (
            json!({"match": "regex", "value": "(unclosed"}),
            S::BAD_REQUEST,
        ),
        (
            json!({"match": "regex", "value": r"\w{100}"}),
            S::BAD_REQUEST,
        ),
        (json!({"match": "exact", "value": ""}), S::BAD_REQUEST),
        (json!({"match": "glob", "value": "x"}), S::BAD_REQUEST),
        (
            json!({"match": "exact", "value": "x", "observable_type": "ipv4"}),
            S::BAD_REQUEST,
        ),
        (json!({"match": "substring", "value": hostile}), S::CONFLICT),
    ] {
        client
            .json(M::POST, ENTRIES, &entries, a, json(body), status)
            .await;
    }
    client
        .json(
            M::POST,
            ENTRIES,
            &ENTRIES.replace("{list}", "no_such_list"),
            a,
            json(json!({"match": "exact", "value": "x"})),
            S::NOT_FOUND,
        )
        .await;
    let response = client
        .call(M::POST, ENTRIES, &entries, a, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);
    let refused = client
        .json(
            M::POST,
            ENTRIES,
            &entries,
            r,
            json(json!({"match": "exact", "value": "x"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs list:write");
    assert_eq!(
        audit_count(stack).await,
        rows + 2,
        "nothing refused has a row"
    );

    // replace an entry, keeping its place
    let replaced = client
        .json(
            M::PUT,
            ENTRY,
            &entry(id),
            a,
            json(json!({"match": "exact", "value": "relay@partner.example"})),
            S::OK,
        )
        .await;
    assert_eq!(replaced["id"], id);
    assert_eq!(replaced["value"], "relay@partner.example");
    assert_eq!(replaced["created_at"], added["created_at"]);
    assert_eq!(audit_count(stack).await, rows + 3);
    client
        .json(
            M::PUT,
            ENTRY,
            &entry(id),
            a,
            json(json!({"match": "regex", "value": r"^bounce-\d+@", "ignore_case": false})),
            S::CONFLICT,
        )
        .await;
    client
        .json(
            M::PUT,
            ENTRY,
            &entry(id),
            a,
            json(json!({"match": "regex", "value": "("})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            ENTRY,
            &ENTRY
                .replace("{list}", TEST_LIST.name)
                .replace("{id}", "abc"),
            a,
            json(json!({"match": "exact", "value": "x"})),
            S::BAD_REQUEST,
        )
        .await;
    client
        .json(
            M::PUT,
            ENTRY,
            &entry(i64::MAX),
            a,
            json(json!({"match": "exact", "value": "x"})),
            S::NOT_FOUND,
        )
        .await;
    let response = client.call(M::PUT, ENTRY, &entry(id), a, too_large()).await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);

    // and delete one
    let response = client
        .call(M::DELETE, ENTRY, &entry(id), a, Send::Nothing)
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    assert_eq!(audit_count(stack).await, rows + 4);
    client
        .json(M::DELETE, ENTRY, &entry(id), a, Send::Nothing, S::NOT_FOUND)
        .await;
    client
        .json(
            M::DELETE,
            ENTRY,
            &ENTRY
                .replace("{list}", TEST_LIST.name)
                .replace("{id}", "abc"),
            a,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let remaining = client
        .json(
            M::GET,
            LIST_ONE,
            &LIST_ONE.replace("{list}", TEST_LIST.name),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(remaining["entries"], json!([second]));
}

/// ace3's `detection` router (PLAN.md 7.6): the observables ACE detects, as entries of the
/// `observable_detection` list, listed and filtered as ace3 does, added with ace3's default lifetime,
/// removed, and given an expiry, each write audited and naming its actor. A value comes back as stored.
pub(crate) async fn detection_router(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let json = Send::Json;
    let stack = client.stack;
    let (_, editors) = session_of(stack, "detector", &["detection:read", "detection:write"]).await;
    let e = Some(editors.as_str());
    let reader = key(stack, &["detection:read"]).await;
    let r = Some(reader.as_str());
    let list_reader = key(stack, &["list:read"]).await;
    let one = |id: &Value| OBSERVED_ONE.replace("{id}", &id.to_string().replace('"', ""));
    let expiry = |id: &Value| OBSERVED_EXPIRY.replace("{id}", &id.to_string().replace('"', ""));
    let rows = audit_count(stack).await;

    let hostile = "<script>alert(1)</script>.evil.example";
    let added = client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            e,
            json(json!({"type": "fqdn", "value": hostile})),
            S::CREATED,
        )
        .await;
    assert_eq!(added["value"], hostile, "as it was sent");
    assert_eq!(added["type"], "fqdn");
    assert_eq!(added["detection_context"], "manually added by detector");
    assert!(added["expires_on"].is_string(), "ace3's 90 days: {added}");
    assert_eq!(added["expired"], false);
    assert_eq!(added["comments"], json!([]));
    let (actor, action): (Value, String) =
        sqlx::query_as("SELECT actor::jsonb, action FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(action, "create_detection");
    assert_eq!(actor["name"], "detector", "the audit row names the actor");
    let forever = client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            e,
            json(json!({
                "type": "ipv4", "value": "192.0.2.1", "expires_on": null,
                "detection_context": "from the phish of the day",
            })),
            S::CREATED,
        )
        .await;
    assert_eq!(forever["expires_on"], Value::Null, "null never expires");
    assert_eq!(audit_count(stack).await, rows + 2);

    // what it won't take
    for (body, status) in [
        (
            json!({"type": "no_such_type", "value": "x"}),
            S::BAD_REQUEST,
        ),
        (
            json!({"type": "file", "value": "not a sha256"}),
            S::BAD_REQUEST,
        ),
        (json!({"type": "fqdn", "value": ""}), S::BAD_REQUEST),
        (
            json!({"type": "fqdn", "value": "x.example", "batch_id": "b"}),
            S::BAD_REQUEST,
        ),
        (
            json!({"type": "fqdn", "value": "x.example", "expires_on": "2001-01-01T00:00:00Z"}),
            S::BAD_REQUEST,
        ),
        (json!({"type": "fqdn", "value": hostile}), S::CONFLICT),
    ] {
        client
            .json(M::POST, OBSERVED, OBSERVED, e, json(body), status)
            .await;
    }
    let response = client
        .call(M::POST, OBSERVED, OBSERVED, e, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);
    let refused = client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            r,
            json(json!({"type": "fqdn", "value": "x.example"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs detection:write");
    assert_eq!(
        audit_count(stack).await,
        rows + 2,
        "nothing refused has a row"
    );

    // the listing: a page, filters, and the types
    let page = client
        .json(M::GET, OBSERVED, OBSERVED, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(page["total"], 2);
    assert_eq!(
        (
            page["page"].clone(),
            page["page_size"].clone(),
            page["total_pages"].clone()
        ),
        (json!(1), json!(50), json!(1))
    );
    assert_eq!(
        page["items"],
        json!([added.clone(), forever.clone()]),
        "by type, then value"
    );
    let searched = client
        .json(
            M::GET,
            OBSERVED,
            &format!("{OBSERVED}?search=*.EVIL.example&type=fqdn&status=all&page=3&page_size=25"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(searched["items"], json!([added.clone()]));
    assert_eq!(
        (searched["page"].clone(), searched["page_size"].clone()),
        (json!(1), json!(25))
    );
    let expired = client
        .json(
            M::GET,
            OBSERVED,
            &format!("{OBSERVED}?status=expired"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(expired["total"], 0);
    client
        .json(
            M::GET,
            OBSERVED,
            &format!("{OBSERVED}?status=dormant"),
            r,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let types = client
        .json(
            M::GET,
            OBSERVED_TYPES,
            OBSERVED_TYPES,
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(types["present"], json!(["fqdn", "ipv4"]));
    assert!(
        types["all"]
            .as_array()
            .is_some_and(|all| all.contains(&json!("file")))
    );

    // each is an entry of the list the module reads, exact and with case
    let list = client
        .json(
            M::GET,
            LIST_ONE,
            &LIST_ONE.replace("{list}", "observable_detection"),
            Some(list_reader.as_str()),
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(list["entries"][0]["match"], "exact");
    assert_eq!(list["entries"][0]["ignore_case"], false);
    assert_eq!(list["entries"][0]["note"], "manually added by detector");

    // an expiry
    let id = &forever["id"];
    let set = client
        .json(
            M::PATCH,
            OBSERVED_EXPIRY,
            &expiry(id),
            e,
            json(json!({"expires_on": "2999-01-01T00:00:00Z"})),
            S::OK,
        )
        .await;
    assert_eq!(set["expires_on"], "2999-01-01T00:00:00Z");
    assert_eq!(audit_count(stack).await, rows + 3);
    for (path, body, status) in [
        (
            expiry(id),
            json!({"expires_on": "2001-01-01T00:00:00Z"}),
            S::BAD_REQUEST,
        ),
        (expiry(id), json!({"expires": null}), S::BAD_REQUEST),
        (
            expiry(&json!("abc")),
            json!({"expires_on": null}),
            S::BAD_REQUEST,
        ),
        (
            expiry(&json!(i64::MAX)),
            json!({"expires_on": null}),
            S::NOT_FOUND,
        ),
    ] {
        client
            .json(M::PATCH, OBSERVED_EXPIRY, &path, e, json(body), status)
            .await;
    }
    let response = client
        .call(M::PATCH, OBSERVED_EXPIRY, &expiry(id), e, too_large())
        .await;
    assert_eq!(response.status(), S::PAYLOAD_TOO_LARGE);

    // and removing one
    let response = client
        .call(M::DELETE, OBSERVED_ONE, &one(id), e, Send::Nothing)
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);
    assert_eq!(audit_count(stack).await, rows + 4);
    client
        .json(
            M::DELETE,
            OBSERVED_ONE,
            &one(id),
            e,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    client
        .json(
            M::DELETE,
            OBSERVED_ONE,
            &one(&json!("abc")),
            e,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    let remaining = client
        .json(M::GET, OBSERVED, OBSERVED, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(remaining["items"], json!([added]));
    let response = client
        .call(
            M::DELETE,
            OBSERVED_ONE,
            &one(&added["id"]),
            e,
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), S::NO_CONTENT);

    yara_export(client, e, r).await;

    // a server whose modules don't read the list has no detections
    let bare = stack_of(
        ace_core::email_archive::ArchiveConfig::default(),
        Catalog::new(vec![Manifest::lookup::<Rdap>()]),
    )
    .await;
    let mut other = Client::new(&bare);
    let admin = key(&bare, &["detection:read", "detection:write"]).await;
    let a = Some(admin.as_str());
    other
        .json(M::GET, OBSERVED, OBSERVED, a, Send::Nothing, S::NOT_FOUND)
        .await;
    other
        .json(
            M::GET,
            OBSERVED_TYPES,
            OBSERVED_TYPES,
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    other
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            a,
            json(json!({"type": "fqdn", "value": "x.example"})),
            S::NOT_FOUND,
        )
        .await;
    other
        .json(
            M::GET,
            OBSERVED_EXPORT,
            OBSERVED_EXPORT,
            a,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    let seen = other.seen;
    client.seen.extend(seen);
}

/// PLAN.md 7.16's Done check: a detection added through the API matches a file's content through the
/// ruleset the core builds from the list, and the match names its entry. A value the export refuses is
/// left out alone and reported, and a detection removed is out of the next build.
async fn yara_export(client: &mut Client<'_>, editor: Option<&str>, reader: Option<&str>) {
    use Method as M;
    use StatusCode as S;
    use ace_core::rulesets::{RULESETS, SignatureRepo, build_new};
    let stack = client.stack;
    let db = stack.test_db.db();
    let add = |body: Value| Send::Json(body);
    let hostile = "<script>alert(1)</script>.evil.example";
    let added = client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            editor,
            add(json!({"type": "fqdn", "value": hostile})),
            S::CREATED,
        )
        .await;
    let id = added["id"].as_i64().expect("an id");
    // more backslashes than a rule's string may hold escapes (ace_yara::export::MAX_ESCAPES)
    let refused_value = format!("{}refused", "\\".repeat(600));
    let refused = client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            editor,
            add(json!({"type": "email_subject", "value": refused_value})),
            S::CREATED,
        )
        .await;
    // a type the export isn't set to hold
    client
        .json(
            M::POST,
            OBSERVED,
            OBSERVED,
            editor,
            add(json!({"type": "hostname", "value": "not-exported-host"})),
            S::CREATED,
        )
        .await;

    // the signatures repository the core builds, with one rule of its own
    let checkout = tempfile::tempdir().expect("a directory");
    let repo = checkout.path();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args([
                "-c",
                "user.name=ace-rs test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    std::fs::create_dir_all(repo.join("yara/fixture")).unwrap();
    std::fs::write(
        repo.join("yara/fixture/good.yar"),
        "rule fixture_good { strings: $a = \"EVIL\" condition: $a }",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "a rule"]);
    let commit = git(&["rev-parse", "HEAD"]);
    let signatures = SignatureRepo::new(repo);
    let row = build_new(db, &stack.bucket, &signatures)
        .await
        .expect("builds")
        .expect("a row");
    assert_eq!(row.commit, commit);

    // the route says what the ruleset holds, and what it left out with why
    let export = client
        .json(
            M::GET,
            OBSERVED_EXPORT,
            OBSERVED_EXPORT,
            reader,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(export["ruleset"]["commit"], commit.as_str(), "{export}");
    assert_eq!(export["ruleset"]["key"], row.key.to_hex());
    assert_eq!(export["exported"], 1);
    assert_eq!(
        export["types"],
        json!([{"type": "fqdn", "detections": 1, "strings": 2}])
    );
    assert_eq!(
        export["skipped"],
        json!([{
            "id": refused["id"], "type": "email_subject", "value": refused_value,
            "error": "the value holds more than 1024 characters a rule has to escape",
        }])
    );
    assert_eq!(export["error"], Value::Null);

    // the ruleset as a pool loads it: the value in a file's content matches, by the entry's id, and the
    // ruleset says which observable that is
    let scan = |key: ace_results::Sha256, data: &'static [u8]| async move {
        let mut object = stack
            .bucket
            .get(RULESETS, &key)
            .await
            .expect("in the bucket");
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut object.file, &mut bytes).unwrap();
        let ruleset = ace_yara::Ruleset::from_bytes(&bytes, &ace_yara::LoadOptions::default())
            .expect("loads");
        let outcome = ace_yara::Scanner::new(&ruleset)
            .scan(&ace_yara::ScanRequest {
                data,
                path: "page.html",
                mime_type: "text/html",
                meta_tags: &[],
                timeout: None,
            })
            .expect("scans");
        (ruleset, outcome.matches)
    };
    let content: &[u8] =
        b"<a href=\"http://<script>alert(1)</script>.evil.example/login\">sign in</a> not-exported-host";
    let (ruleset, matches) = scan(row.key, content).await;
    assert_eq!(matches.len(), 1, "{matches:?}");
    assert_eq!(
        (matches[0].namespace.as_str(), matches[0].rule.as_str()),
        ("observable_export", "detect_fqdn")
    );
    let named: Vec<&str> = matches[0]
        .patterns
        .iter()
        .map(|p| p.identifier.as_str())
        .collect();
    assert_eq!(named, [format!("$obsd_{id}")]);
    assert_eq!(ace_yara::export::string_id(named[0]), Some(id));
    assert_eq!(ruleset.detection(id), Some(("fqdn", hostile)));
    assert_eq!(ruleset.detection(refused["id"].as_i64().unwrap()), None);

    // nothing changed, so nothing is built; removed, the detection is out of the commit's next build
    assert!(
        build_new(db, &stack.bucket, &signatures)
            .await
            .expect("looks")
            .is_none()
    );
    for gone in [&added, &refused] {
        let path = OBSERVED_ONE.replace("{id}", &gone["id"].to_string());
        let response = client
            .call(M::DELETE, OBSERVED_ONE, &path, editor, Send::Nothing)
            .await;
        assert_eq!(response.status(), S::NO_CONTENT);
    }
    let rebuilt = build_new(db, &stack.bucket, &signatures)
        .await
        .expect("builds")
        .expect("the commit's row again");
    assert_eq!((rebuilt.id, &rebuilt.commit), (row.id, &row.commit));
    assert_ne!(rebuilt.key, row.key);
    let (ruleset, matches) = scan(rebuilt.key, content).await;
    assert!(matches.is_empty(), "{matches:?}");
    assert_eq!(ruleset.detection(id), None);
    let export = client
        .json(
            M::GET,
            OBSERVED_EXPORT,
            OBSERVED_EXPORT,
            reader,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(
        (
            export["exported"].clone(),
            export["types"].clone(),
            export["skipped"].clone()
        ),
        (json!(0), json!([]), json!([]))
    );
    sqlx::query("DELETE FROM lists.entries WHERE list = 'observable_detection'")
        .execute(db.pool())
        .await
        .expect("clears the list");
}

/// PLAN.md 7.12: `GET /api/monitoring/v1/state`, the scheduled tasks, their runs and the monitoring
/// checks' records, under `monitoring:read`, with a run's error and a record's value as they were stored.
pub(crate) async fn monitoring(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    let stack = client.stack;
    let pool = stack.test_db.db().pool();
    let reader = key(stack, &["monitoring:read"]).await;
    let r = Some(reader.as_str());
    let other = key(stack, &["admin:read", "alert:read"]).await;
    let refused = client
        .json(
            M::GET,
            MONITORING,
            MONITORING,
            Some(other.as_str()),
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs monitoring:read");

    let hostile = "<script>alert(1)</script>";
    sqlx::query("DELETE FROM scheduler.runs")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM scheduler.tasks")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM monitoring.records")
        .execute(pool)
        .await
        .expect("clears");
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
        ("bucket_gc", "failed", Some(hostile)),
    ] {
        sqlx::query(
            "INSERT INTO scheduler.runs (task, scheduled_for, node, ended_at, outcome, error, summary)
             VALUES ($1, now(), 'host/1', now(), $2, $3, $4)",
        )
        .bind(task)
        .bind(outcome)
        .bind(error)
        .bind(json!({"records": 1}))
        .execute(pool)
        .await
        .expect("a run");
    }
    sqlx::query(
        "INSERT INTO monitoring.records (task, path, identifier, value)
         VALUES ('monitor_queue', 'workload.queue', $1, $2)",
    )
    .bind(hostile)
    .bind(json!({"module": hostile, "queued": 3}))
    .execute(pool)
    .await
    .expect("a record");

    let state = client
        .json(M::GET, MONITORING, MONITORING, r, Send::Nothing, S::OK)
        .await;
    let tasks = state["tasks"].as_array().expect("tasks");
    assert_eq!(tasks.len(), 2, "{state}");
    assert_eq!(
        (
            &tasks[0]["name"],
            &tasks[0]["schedule"],
            &tasks[0]["last_outcome"],
            &tasks[0]["last_error"],
            &tasks[0]["failures_since_success"],
            &tasks[0]["running"],
            &tasks[0]["overdue_seconds"],
            &tasks[0]["last_node"],
        ),
        (
            &json!("bucket_gc"),
            &json!("0 * * * *"),
            &json!("failed"),
            &json!(hostile),
            &json!(1),
            &json!(false),
            &json!(0),
            &json!("host/1"),
        )
    );
    let overdue = tasks[1]["overdue_seconds"].as_i64().expect("seconds");
    // hang guard: the row was made 7200 s overdue; the 60 s past that is for the test's own run
    assert!((7200..7260).contains(&overdue), "{state}");
    let runs: Vec<(&str, &str)> = state["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .map(|run| {
            (
                run["task"].as_str().unwrap(),
                run["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        runs,
        [
            ("bucket_gc", "failed"),
            ("monitor_queue", "succeeded"),
            ("bucket_gc", "succeeded")
        ],
        "newest first"
    );
    assert_eq!(state["runs"][0]["error"], hostile, "as it was stored");
    assert_eq!(state["runs"][0]["summary"], json!({"records": 1}));
    assert_eq!(
        state["records"],
        json!([{
            "task": "monitor_queue", "path": "workload.queue", "identifier": hostile,
            "value": {"module": hostile, "queued": 3},
            "emitted_at": state["records"][0]["emitted_at"],
        }])
    );
    assert!(state["records"][0]["emitted_at"].is_string());

    // one task's runs, and as many as asked for
    let one = client
        .json(
            M::GET,
            MONITORING,
            &format!("{MONITORING}?task=bucket_gc&runs=1"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(one["runs"].as_array().map(Vec::len), Some(1));
    assert_eq!(one["runs"][0]["outcome"], "failed");
    assert_eq!(
        one["tasks"].as_array().map(Vec::len),
        Some(2),
        "every task's state still"
    );
    // what it won't take
    for query in [
        "runs=0",
        "runs=501",
        "runs=many",
        "task=Not%20A%20Task",
        "task=../etc",
    ] {
        let refused = client
            .json(
                M::GET,
                MONITORING,
                &format!("{MONITORING}?{query}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
        assert!(refused["error"].is_string(), "{query}: {refused}");
    }

    // Issue #77: POST /api/monitoring/v1/tasks/{task}/run under monitoring:write.
    let run_url = "/api/monitoring/v1/tasks/{task}/run";
    let writer = key(stack, &["monitoring:write"]).await;
    let w = Some(writer.as_str());
    // Unauthenticated -> 401
    client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/bucket_gc/run",
            None,
            Send::Nothing,
            S::UNAUTHORIZED,
        )
        .await;
    // monitoring:read alone -> 403
    let refused = client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/bucket_gc/run",
            r,
            Send::Nothing,
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs monitoring:write");
    // Invalid task name -> 400
    client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/Bad-Name/run",
            w,
            Send::Nothing,
            S::BAD_REQUEST,
        )
        .await;
    // Unknown task -> 404
    client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/no_such_task/run",
            w,
            Send::Nothing,
            S::NOT_FOUND,
        )
        .await;
    // Future task -> 200 with already_due=false
    let triggered = client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/bucket_gc/run",
            w,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(triggered["task"], "bucket_gc");
    assert_eq!(triggered["already_due"], false);
    assert!(triggered["due_at"].is_string());
    // Already-due task -> 200 with already_due=true and same due_at
    let again = client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/bucket_gc/run",
            w,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(again["already_due"], true);
    assert_eq!(again["due_at"], triggered["due_at"]);
    // Running task -> 409 Conflict
    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::claim(
        stack.test_db.db(),
        "bucket_gc",
        "node/1",
        std::time::Duration::from_secs(300),
        &future,
    )
    .await
    .expect("claim")
    .expect("claimed");
    client
        .json(
            M::POST,
            run_url,
            "/api/monitoring/v1/tasks/bucket_gc/run",
            w,
            Send::Nothing,
            S::CONFLICT,
        )
        .await;

    sqlx::query("DELETE FROM scheduler.runs")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM scheduler.tasks")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM monitoring.records")
        .execute(pool)
        .await
        .expect("clears");
}

/// Issue #79: `/api/cache/v1/summary`, `/api/cache/v1/entries`, and `/api/cache/v1/invalidate`.
pub(crate) async fn cache(client: &mut Client<'_>) {
    use Method as M;
    use StatusCode as S;
    const SUMMARY: &str = "/api/cache/v1/summary";
    const ENTRIES: &str = "/api/cache/v1/entries";
    const INVALIDATE: &str = "/api/cache/v1/invalidate";

    let stack = client.stack;
    let db = stack.test_db.db();
    let pool = db.pool();

    let nobody = key(stack, &["alert:read"]).await;
    let reader = key(stack, &["cache:read"]).await;
    let writer = key(stack, &["cache:read", "cache:write"]).await;
    let n = Some(nobody.as_str());
    let r = Some(reader.as_str());
    let w = Some(writer.as_str());

    // 401 and 403 on all three endpoints.
    for path in [SUMMARY, ENTRIES] {
        client
            .json(M::GET, path, path, None, Send::Nothing, S::UNAUTHORIZED)
            .await;
        let refused = client
            .json(M::GET, path, path, n, Send::Nothing, S::FORBIDDEN)
            .await;
        assert_eq!(refused["error"], "this needs cache:read");
    }
    client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            None,
            Send::Json(json!({"scope": "module", "module": "rdap_analyzer"})),
            S::UNAUTHORIZED,
        )
        .await;
    let refused = client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            r,
            Send::Json(json!({"scope": "module", "module": "rdap_analyzer"})),
            S::FORBIDDEN,
        )
        .await;
    assert_eq!(refused["error"], "this needs cache:write");

    // Seed three active cache rows and one probe record.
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
    let e1 = keep(0x61, "rdap_analyzer", "fqdn", "api-one.example").await;
    let _e2 = keep(0x62, "nrd_analyzer", "fqdn", "api-one.example").await;
    let _e3 = keep(0x63, "rdap_analyzer", "fqdn", "api-two.example").await;
    let _e4 = keep(0x64, "site_tagger", "url", "https://api-three.example/path").await;
    {
        let mut tx = db.begin().await.expect("begin");
        let probes =
            std::collections::BTreeMap::from([("tool:zbarimg".to_owned(), "0.23.92".to_owned())]);
        ace_core::cache::record_probes(&mut tx, "rdap_analyzer", &probes)
            .await
            .expect("probes");
        tx.commit().await.expect("commit");
    }

    // GET /api/cache/v1/summary
    let sum = client
        .json(M::GET, SUMMARY, SUMMARY, r, Send::Nothing, S::OK)
        .await;
    assert_eq!(sum["total_active_entries"], 4);
    assert!(sum["total_active_bytes"].as_i64().unwrap_or(0) > 0);
    let mods = sum["modules"].as_array().expect("modules");
    assert_eq!(mods.len(), 3);
    let rdap = mods
        .iter()
        .find(|m| m["module"] == "rdap_analyzer")
        .expect("rdap");
    assert_eq!(rdap["active_entries"], 2);
    assert_eq!(rdap["probes"]["tool:zbarimg"], "0.23.92");

    // GET /api/cache/v1/entries: keyset paging and filters.
    let p1 = client
        .json(
            M::GET,
            ENTRIES,
            &format!("{ENTRIES}?limit=2"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(p1["entries"].as_array().expect("entries").len(), 2);
    let cursor = p1["next"].as_str().expect("next");
    let p2 = client
        .json(
            M::GET,
            ENTRIES,
            &format!("{ENTRIES}?limit=2&after={cursor}"),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    assert_eq!(p2["entries"].as_array().expect("entries").len(), 2);
    assert!(p2["next"].is_null());

    let filtered = client
        .json(
            M::GET,
            ENTRIES,
            &format!(
                "{ENTRIES}?module=rdap_analyzer&observable_type=fqdn&observable_value=api-one"
            ),
            r,
            Send::Nothing,
            S::OK,
        )
        .await;
    let items = filtered["entries"].as_array().expect("entries");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], e1);

    // 400 on bad query parameters.
    for qs in [
        "limit=0",
        "limit=201",
        "after=not-a-cursor",
        "module=bad%20mod!",
    ] {
        client
            .json(
                M::GET,
                ENTRIES,
                &format!("{ENTRIES}?{qs}"),
                r,
                Send::Nothing,
                S::BAD_REQUEST,
            )
            .await;
    }

    // 400 on bad invalidate payloads (including malformed body from a caller without cache:write,
    // matching every other JSON write route where ace-service enforces the permission once).
    client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            r,
            Send::Json(json!({"scope": "module", "module": "rdap_analyzer", "extra": 1})),
            S::BAD_REQUEST,
        )
        .await;
    for bad in [
        json!({"scope": "entry", "id": 0}),
        json!({"scope": "module", "module": "bad name!"}),
        json!({"scope": "module", "module": "rdap_analyzer", "extra": 1}),
    ] {
        client
            .json(
                M::POST,
                INVALIDATE,
                INVALIDATE,
                w,
                Send::Json(bad),
                S::BAD_REQUEST,
            )
            .await;
    }

    // 200 across entry, module_observable, observable, and module scopes.
    let by_entry = client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            w,
            Send::Json(json!({"scope": "entry", "id": e1})),
            S::OK,
        )
        .await;
    assert_eq!(by_entry["invalidated"], 1);
    assert_eq!(by_entry["has_more"], false);

    let by_obs = client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            w,
            Send::Json(json!({
                "scope": "observable",
                "observable_type": "fqdn",
                "observable_value": "api-one.example"
            })),
            S::OK,
        )
        .await;
    assert_eq!(by_obs["invalidated"], 1);

    let by_mod_obs = client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            w,
            Send::Json(json!({
                "scope": "module_observable",
                "module": "rdap_analyzer",
                "observable_type": "fqdn",
                "observable_value": "api-two.example"
            })),
            S::OK,
        )
        .await;
    assert_eq!(by_mod_obs["invalidated"], 1);

    let by_mod = client
        .json(
            M::POST,
            INVALIDATE,
            INVALIDATE,
            w,
            Send::Json(json!({"scope": "module", "module": "site_tagger"})),
            S::OK,
        )
        .await;
    assert_eq!(by_mod["invalidated"], 1);

    let after_all = client
        .json(M::GET, ENTRIES, ENTRIES, r, Send::Nothing, S::OK)
        .await;
    assert!(after_all["entries"].as_array().expect("entries").is_empty());

    sqlx::query("DELETE FROM cache.results")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM cache.probes")
        .execute(pool)
        .await
        .expect("clears");
    sqlx::query("DELETE FROM cache.activity")
        .execute(pool)
        .await
        .expect("clears");
}

const LIST_POOL_TOKEN: &str = "list-pool-token";

/// The core's lease API on a listener of its own, with a pool that runs the list reader.
async fn lease_api(stack: &Stack) -> (String, tokio::task::JoinHandle<std::io::Result<()>>) {
    let api = ace_core::api::Api::new(
        stack.test_db.db().clone(),
        stack.bucket.clone(),
        stack.orchestrator.clone(),
        ace_core::api::ApiConfig::new(vec![ace_core::api::PoolAccess::new(
            "lists",
            LIST_POOL_TOKEN,
            vec![ListReader::NAME.to_owned()],
        )]),
    )
    .await
    .expect("the lease API starts");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let server = tokio::spawn(ace_core::api::serve(listener, api, std::future::pending()));
    (url, server)
}

/// Queues a list reader's task on a new fqdn in `root` and leases it, as a pool would. Returns the
/// list it carries.
async fn lease_list(stack: &Stack, http: &reqwest::Client, url: &str, root: Uuid) -> WireList {
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    let observable = tree::upsert_observable(
        &mut tx,
        root,
        &NewObservable::new(ObservableKind::Fqdn, format!("{}.example", Uuid::new_v4())),
    )
    .await
    .expect("adds")
    .id;
    ace_core::queue::enqueue(&mut tx, root, observable, ListReader::NAME)
        .await
        .expect("queues")
        .expect("a task");
    tx.commit().await.expect("commits");
    let response = http
        .post(format!("{url}{}", ace_sdk::wire::paths::LEASE))
        .bearer_auth(LIST_POOL_TOKEN)
        .json(&json!({"worker": "test/1", "modules": [ListReader::NAME]}))
        .send()
        .await
        .expect("answers");
    assert_eq!(response.status(), 200);
    let mut tasks: Vec<ace_sdk::wire::LeasedTask> = response.json().await.expect("its tasks");
    let task = tasks.pop().expect("a task");
    assert!(tasks.is_empty(), "it asked for one");
    assert_eq!(
        task.lists.len(),
        2,
        "the task carries the lists its module reads"
    );
    task.lists
        .into_iter()
        .find(|list| list.name == TEST_LIST.name)
        .expect("the list")
}

/// PLAN.md 5.14's Done check: an edit through the API applies to the next task leased, with nothing
/// restarted, and its audit row names the actor. Every edit is followed by a lease, so a list served from
/// a cache older than the edit fails it; then edits race leases, and a lease begun after an edit's
/// response must carry that edit or a later one.
#[tokio::test]
async fn an_edit_through_the_api_applies_to_the_next_task_without_a_restart() {
    let stack = stack().await;
    let (lease_url, server) = lease_api(&stack).await;
    let http = reqwest::Client::new();
    let (editor_id, editor) = session_of(&stack, "whitelister", &["list:write"]).await;
    let root = NewRoot::new("analysis");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let entries = ENTRIES.replace("{list}", TEST_LIST.name);
    let session = |request: reqwest::RequestBuilder| {
        request
            .header("cookie", format!("ace_rs_session={editor}"))
            .header("origin", &stack.url)
    };

    let empty = lease_list(&stack, &http, &lease_url, root.id).await;
    assert_eq!(empty.name, TEST_LIST.name);
    assert!(empty.entries.is_empty());

    // add an entry, and the next task has it
    let response = session(http.post(format!("{}{entries}", stack.url)))
        .json(&json!({"match": "substring", "value": "@partner.example"}))
        .send()
        .await
        .expect("answers");
    assert_eq!(response.status(), 201);
    let added: Value = response.json().await.expect("an entry");
    let id = added["id"].as_i64().expect("an id");
    let list = lease_list(&stack, &http, &lease_url, root.id).await;
    assert!(list.version > empty.version);
    assert_eq!(
        list.entries
            .iter()
            .map(|e| e.value.as_str())
            .collect::<Vec<_>>(),
        ["@partner.example"]
    );
    // nothing changed, so the next task has the same version, from the core's cache
    assert_eq!(lease_list(&stack, &http, &lease_url, root.id).await, list);

    // every edit applies to the very next task
    let entry = format!(
        "{}{}",
        stack.url,
        ENTRY
            .replace("{list}", TEST_LIST.name)
            .replace("{id}", &id.to_string())
    );
    let mut version = list.version;
    for i in 0..20 {
        let response = session(http.put(&entry))
            .json(&json!({"match": "exact", "value": format!("relay-{i}@partner.example")}))
            .send()
            .await
            .expect("answers");
        assert_eq!(response.status(), 200);
        let list = lease_list(&stack, &http, &lease_url, root.id).await;
        assert!(list.version > version, "edit {i}");
        version = list.version;
        assert_eq!(list.entries.len(), 1);
        assert_eq!(
            list.entries[0].value,
            format!("relay-{i}@partner.example"),
            "edit {i}"
        );
    }

    // edits racing leases: a lease begun after an edit answered carries it, or a later one
    let done = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(-1));
    let writer = {
        let (http, entry, done) = (http.clone(), entry.clone(), done.clone());
        let (cookie, origin) = (format!("ace_rs_session={editor}"), stack.url.clone());
        tokio::spawn(async move {
            for i in 0..40_i64 {
                let response = http
                    .put(&entry)
                    .header("cookie", &cookie)
                    .header("origin", &origin)
                    .json(&json!({"match": "exact", "value": format!("race-{i:03}")}))
                    .send()
                    .await
                    .expect("answers");
                assert_eq!(response.status(), 200);
                done.store(i, std::sync::atomic::Ordering::SeqCst);
            }
        })
    };
    let mut leases = 0;
    while !writer.is_finished() {
        let answered = done.load(std::sync::atomic::Ordering::SeqCst);
        let list = lease_list(&stack, &http, &lease_url, root.id).await;
        let seen = list.entries[0]
            .value
            .strip_prefix("race-")
            .map_or(-1, |n| n.parse::<i64>().expect("a number"));
        assert!(
            seen >= answered,
            "a lease after edit {answered} carried edit {seen}"
        );
        leases += 1;
    }
    writer.await.expect("the writer finished");
    assert!(leases > 1, "the leases raced the edits");
    let last = lease_list(&stack, &http, &lease_url, root.id).await;
    assert_eq!(last.entries[0].value, "race-039");

    // a delete applies too
    let response = session(http.delete(&entry)).send().await.expect("answers");
    assert_eq!(response.status(), 204);
    assert!(
        lease_list(&stack, &http, &lease_url, root.id)
            .await
            .entries
            .is_empty()
    );

    // and each write's audit row names the actor
    let rows: Vec<(Value, String, String)> = sqlx::query_as(
        "SELECT actor::jsonb, action, target_id FROM service.audit
         WHERE target_kind = 'list_entry' ORDER BY id",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(rows.len(), 1 + 20 + 40 + 1);
    for (actor, _, target) in &rows {
        assert_eq!(
            actor,
            &json!({"kind": "user", "id": editor_id, "name": "whitelister"})
        );
        assert_eq!(target, &id.to_string());
    }
    assert_eq!(rows[0].1, "add_list_entry");
    assert_eq!(rows[rows.len() - 1].1, "delete_list_entry");
    server.abort();
}
