use crate::common::*;

/// ace3's `crashes` router: failed tasks, one with its inputs, and its download as ace3's zip. The error
/// quotes a hostile file name, and comes back as the string it is.
/// ace3's `email` router: an archived email by its Message-ID, decrypted, its read audited, and the 500
/// of a node with no key, from `keyless`, whose statuses it returns.
pub(crate) async fn email_archive(
    client: &mut Client<'_>,
    keyless: &Stack,
    token: &str,
) -> BTreeSet<(String, String, u16)> {
    let email = b"From: a@example.com\r\nMessage-ID: <a/b@example.com>\r\n\r\nthe body\r\n";
    let (archive_id, _) = client
        .stack
        .archive
        .seed(&ace_core::email_archive::Seed {
            email,
            message_id: "<a/b@example.com>",
            insert_date: chrono::Utc::now().naive_utc(),
        })
        .await
        .expect("archives");
    let audits = audit_count(client.stack).await;
    // a Message-ID can hold a "/", which is why it's a query parameter
    let response = client
        .call(
            Method::GET,
            EMAIL_ARCHIVE,
            &format!("{EMAIL_ARCHIVE}?message_id=%3Ca%2Fb%40example.com%3E"),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "message/rfc822");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.bytes().await.expect("a body").as_ref(), email);
    assert_eq!(audit_count(client.stack).await, audits + 1);
    let row: (String, String, Value) = sqlx::query_as(
        "SELECT target_kind, target_id, details FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(client.stack.test_db.db().pool())
    .await
    .expect("the audit row");
    assert_eq!(row.0, "archived_email");
    assert_eq!(row.1, archive_id.to_string());
    assert_eq!(row.2["message_id"], "<a/b@example.com>");
    assert_eq!(row.2["hash"], sha256_hex(email));
    // without its brackets, as ace3 normalizes it
    let response = client
        .call(
            Method::GET,
            EMAIL_ARCHIVE,
            &format!("{EMAIL_ARCHIVE}?message_id=a%2Fb%40example.com"),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    let body = client
        .json(
            Method::GET,
            EMAIL_ARCHIVE,
            &format!("{EMAIL_ARCHIVE}?message_id=%3Cnothing%40example.com%3E"),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(
        body["error"],
        "no archived email has message id <nothing@example.com>"
    );
    client
        .json(
            Method::GET,
            EMAIL_ARCHIVE,
            EMAIL_ARCHIVE,
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(audit_count(client.stack).await, audits + 2);

    // a node with no key can't decrypt one, and says so
    let mut other = Client::new(keyless);
    let reader = key(keyless, &["email:read"]).await;
    let keyless_audits = audit_count(keyless).await;
    let body = other
        .json(
            Method::GET,
            EMAIL_ARCHIVE,
            &format!("{EMAIL_ARCHIVE}?message_id=%3Ca%40example.com%3E"),
            Some(&reader),
            Send::Nothing,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
    assert_eq!(
        body["error"],
        "archived emails cannot be decrypted: no encryption key is configured"
    );
    let ids = Send::Json(json!({"message_ids": ["<a@example.com>"]}));
    other
        .json(
            Method::POST,
            EMAIL_DOWNLOAD,
            EMAIL_DOWNLOAD,
            Some(&reader),
            ids,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
    let copy = EMAIL_COPY.replace("{sha256}", &"0".repeat(64));
    other
        .json(
            Method::GET,
            EMAIL_COPY,
            &copy,
            Some(&reader),
            Send::Nothing,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
    assert_eq!(audit_count(keyless).await, keyless_audits);
    other.seen
}

/// ace3 e7cd8be8's routes: every email of many Message-IDs, one by its hash, and a zip of them all.
pub(crate) async fn email_archive_copies(client: &mut Client<'_>, token: &str) {
    let first = b"Message-ID: <bulk/1@example.com>\r\n\r\nfirst\r\n";
    let second = b"Message-ID: <bulk/1@example.com>\r\n\r\nsecond\r\n";
    for (email, days) in [(&first[..], 2), (&second[..], 1)] {
        client
            .stack
            .archive
            .seed(&ace_core::email_archive::Seed {
                email,
                message_id: "<bulk/1@example.com>",
                insert_date: chrono::Utc::now().naive_utc() - chrono::Duration::days(days),
            })
            .await
            .expect("archives");
    }
    let asked = json!({"message_ids": ["bulk/1@example.com", "<none@example.com>"]});
    let audits = audit_count(client.stack).await;
    let found = client
        .json(
            Method::POST,
            EMAIL_LOOKUP,
            EMAIL_LOOKUP,
            Some(token),
            Send::Json(asked.clone()),
            StatusCode::OK,
        )
        .await;
    assert_eq!(found["results"][0]["message_id"], "<bulk/1@example.com>");
    assert_eq!(
        found["results"][0]["copies"][0]["sha256"],
        sha256_hex(second),
        "newest first"
    );
    assert_eq!(found["results"][0]["copies"][1]["size"], first.len());
    assert_eq!(
        found["results"][1],
        json!({"index": 1, "message_id": "<none@example.com>", "copies": [], "expired_copies": 0})
    );
    assert_eq!(
        audit_count(client.stack).await,
        audits,
        "a lookup opens nothing"
    );
    for bad in [
        json!({"message_ids": []}),
        json!({"message_ids": [" "]}),
        json!({}),
    ] {
        client
            .json(
                Method::POST,
                EMAIL_LOOKUP,
                EMAIL_LOOKUP,
                Some(token),
                Send::Json(bad),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    let big = format!("{{\"message_ids\": [\"{}\"]}}", "a".repeat(MAX_JSON));
    for route in [EMAIL_LOOKUP, EMAIL_DOWNLOAD] {
        client
            .json(
                Method::POST,
                route,
                route,
                Some(token),
                Send::Bytes(big.clone().into_bytes()),
                StatusCode::PAYLOAD_TOO_LARGE,
            )
            .await;
    }

    // one copy by its hash, not only the newest
    let copy = EMAIL_COPY.replace("{sha256}", &sha256_hex(first));
    let response = client
        .call(Method::GET, EMAIL_COPY, &copy, Some(token), Send::Nothing)
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "message/rfc822");
    assert_eq!(response.bytes().await.expect("a body").as_ref(), first);
    assert_eq!(audit_count(client.stack).await, audits + 1);
    for (path, status) in [
        (
            EMAIL_COPY.replace("{sha256}", &"0".repeat(64)),
            StatusCode::NOT_FOUND,
        ),
        (EMAIL_COPY.replace("{sha256}", "x"), StatusCode::BAD_REQUEST),
    ] {
        client
            .json(
                Method::GET,
                EMAIL_COPY,
                &path,
                Some(token),
                Send::Nothing,
                status,
            )
            .await;
    }

    // all of them in a zip with ace3's password and a manifest
    let response = client
        .call(
            Method::POST,
            EMAIL_DOWNLOAD,
            EMAIL_DOWNLOAD,
            Some(token),
            Send::Json(asked),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/zip");
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"archived-emails.zip\""
    );
    let zipped = response.bytes().await.expect("a body");
    let (names, mut read) = unzip(&zipped);
    let (one, two) = (
        format!("archived-emails/0000/{}.eml", sha256_hex(first)),
        format!("archived-emails/0000/{}.eml", sha256_hex(second)),
    );
    assert_eq!(
        names,
        BTreeSet::from([
            "archived-emails/manifest.json".to_owned(),
            one.clone(),
            two.clone()
        ])
    );
    assert_eq!(read(&one), first);
    assert_eq!(read(&two), second);
    let manifest: Value =
        serde_json::from_slice(&read("archived-emails/manifest.json")).expect("JSON");
    assert_eq!(manifest["emails"][0]["copies"][0]["path"], two);
    assert_eq!(
        manifest["skipped"],
        json!([{"index": 1, "message_id": "<none@example.com>", "reason": "not_archived"}])
    );
    assert_eq!(audit_count(client.stack).await, audits + 2);
    client
        .json(
            Method::POST,
            EMAIL_DOWNLOAD,
            EMAIL_DOWNLOAD,
            Some(token),
            Send::Json(json!({"message_ids": ["<none@example.com>"]})),
            StatusCode::NOT_FOUND,
        )
        .await;
    client
        .json(
            Method::POST,
            EMAIL_DOWNLOAD,
            EMAIL_DOWNLOAD,
            Some(token),
            Send::Json(json!({"message_ids": []})),
            StatusCode::BAD_REQUEST,
        )
        .await;
    assert_eq!(audit_count(client.stack).await, audits + 2);
}

pub(crate) async fn crashes(
    client: &mut Client<'_>,
    token: &str,
    root: Uuid,
    file: i64,
    bytes: &[u8],
) {
    let hostile =
        "the module panicked: \"<img src=x onerror=alert(1)>/../../etc/passwd\"\n\u{fffd}";
    let pool = client.stack.test_db.db().pool();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, error, input_hashes)
         SELECT o.root_id, o.id, 'crasher', 'failed', 3, $3, ARRAY[o.value, repeat('0', 64)]
         FROM analysis.observables o WHERE o.root_id = $1 AND o.id = $2
         RETURNING id",
    )
    .bind(root)
    .bind(file)
    .bind(hostile)
    .fetch_one(pool)
    .await
    .expect("a failed task");
    let sha256 = sha256_hex(bytes);

    let page = client
        .json(
            Method::GET,
            CRASHES,
            CRASHES,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["next"], Value::Null);
    let listed = &page["crashes"][0];
    assert_eq!(listed["id"], id);
    assert_eq!(listed["error"], hostile);
    assert_eq!(listed["root"], root.to_string());
    assert_eq!(listed["alerted"], true);
    assert_eq!(listed["module"], "crasher");
    assert_eq!(
        listed["observable"],
        json!({"id": file, "type": "file", "value": sha256})
    );
    assert_eq!(listed["input_hashes"], json!([sha256, "0".repeat(64)]));
    for query in [
        format!("?root={root}&module=crasher&limit=1"),
        "?module=crasher".to_owned(),
    ] {
        let page = client
            .json(
                Method::GET,
                CRASHES,
                &format!("{CRASHES}{query}"),
                Some(token),
                Send::Nothing,
                StatusCode::OK,
            )
            .await;
        assert_eq!(page["crashes"][0]["id"], id, "{query}");
    }
    let page = client
        .json(
            Method::GET,
            CRASHES,
            &format!("{CRASHES}?module=nothing"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["crashes"], json!([]));
    for query in ["?limit=0", "?limit=501", "?after=0", "?root=x"] {
        client
            .json(
                Method::GET,
                CRASHES,
                &format!("{CRASHES}{query}"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    let detail = client
        .json(
            Method::GET,
            CRASH,
            &format!("{CRASHES}/{id}"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(&detail["crash"], listed);
    assert_eq!(detail["paths"], json!(["mail/invoice.zip"]));
    assert_eq!(detail["root_title"], "a file to download");
    assert_eq!(detail["inputs"][0]["sha256"], sha256);
    assert_eq!(detail["inputs"][0]["present"], true);
    assert_eq!(detail["inputs"][0]["size"], bytes.len());
    assert_eq!(
        detail["inputs"][1],
        json!({"sha256": "0".repeat(64), "present": false, "size": null, "mime_type": null})
    );
    for route in [CRASH, CRASH_DOWNLOAD] {
        client
            .json(
                Method::GET,
                route,
                &route.replace("{id}", "x"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
        let error = client
            .json(
                Method::GET,
                route,
                &route.replace("{id}", &(id + 1000).to_string()),
                Some(token),
                Send::Nothing,
                StatusCode::NOT_FOUND,
            )
            .await;
        assert_eq!(error["error"], format!("no failed task {}", id + 1000));
    }

    let rows = audit_count(client.stack).await;
    let response = client
        .call(
            Method::GET,
            CRASH_DOWNLOAD,
            &format!("{CRASHES}/{id}/download"),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/zip");
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"crash-{id}.zip\"")
    );
    let zipped = response.bytes().await.expect("the zip");
    let mut archive = zip::ZipArchive::new(Cursor::new(zipped.to_vec())).expect("a zip");
    let names: BTreeSet<String> = archive
        .file_names()
        .map(|name| name.expect("a name").into_owned())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([
            format!("task-{id}/task.json"),
            format!("task-{id}/inputs/{sha256}"),
        ])
    );
    assert!(archive.by_index(0).is_err(), "it needs the password");
    let mut read = |name: String| {
        let at = archive.index_for_name(&name).expect("an entry");
        let mut entry = archive.by_index_decrypt(at, b"infected").expect("opens");
        let mut unzipped = Vec::new();
        entry.read_to_end(&mut unzipped).expect("reads");
        unzipped
    };
    assert_eq!(read(format!("task-{id}/inputs/{sha256}")), bytes);
    let manifest: Value =
        serde_json::from_slice(&read(format!("task-{id}/task.json"))).expect("JSON");
    assert_eq!(manifest["crash"]["error"], hostile);
    assert_eq!(
        manifest["omitted"],
        json!([{"sha256": "0".repeat(64), "reason": "the bucket doesn't have it"}])
    );
    assert_eq!(
        audit_count(client.stack).await,
        rows + 1,
        "the download has a row"
    );
    let (action, target): (String, String) =
        sqlx::query_as("SELECT action, target_id FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(pool)
            .await
            .expect("the download's row");
    assert_eq!(
        (action.as_str(), target),
        ("download_crash", id.to_string())
    );

    // alert:read alone doesn't read crashes
    let reader = key(client.stack, &["alert:read"]).await;
    for route in [CRASHES, CRASH, CRASH_DOWNLOAD] {
        let error = client
            .json(
                Method::GET,
                route,
                &route.replace("{id}", &id.to_string()),
                Some(&reader),
                Send::Nothing,
                StatusCode::FORBIDDEN,
            )
            .await;
        assert_eq!(error["error"], "this needs crash:read");
    }
}

/// A kept QA match of `uuid` on the submitted file, held as the core's recorder holds one.
async fn qa_match(stack: &Stack, root: Uuid, file: i64, uuid: &str) -> i64 {
    let pool = stack.test_db.db().pool();
    let record = json!({
        "rule": "qa_rule",
        "namespace": "ns",
        "meta": {"uuid": uuid, "modifiers": "qa", "description": "<script>alert(1)</script>"},
        "tags": ["candidate"],
        "commit": "c0ffee",
        "ruleset": null,
        "target": "mail/invoice.zip",
        "strings": [[4, "$a", {"base64": "RVZJTA=="}], [9, "$a", {"base64": "RVZJTA=="}]],
        "context": [],
        "match_context": [],
    });
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO yara.qa_matches
             (signature_uuid, signature_version, rule, namespace, sha256, file_path, root_id,
              observable_id, match, expires_at)
         SELECT $3, 'c0ffee', 'qa_rule', 'ns', o.value, $4, o.root_id, o.id, $5,
                now() + interval '30 days'
         FROM analysis.observables o WHERE o.root_id = $1 AND o.id = $2
         RETURNING id",
    )
    .bind(root)
    .bind(file)
    .bind(uuid)
    .bind("mail/<b>\u{fffd}/../../etc/passwd")
    .bind(record)
    .fetch_one(pool)
    .await
    .expect("a QA match");
    sqlx::query(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
         SELECT 'alert_files', sha256, 'yara_qa', id::text, expires_at
         FROM yara.qa_matches WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("holds the file");
    id
}

/// ace3's `yara_qa` router: the rules in QA mode and with matches, one rule, its matches, one match and
/// its record, the downloads, and a purge. A rule's meta and a file's path come back as the text they are.
pub(crate) async fn yara_qa(
    client: &mut Client<'_>,
    token: &str,
    root: Uuid,
    file: i64,
    bytes: &[u8],
) {
    const UUID: &str = "4c3c8330-545d-4673-9a7c-7bd4597d0098";
    let hostile = "../x <y>";
    let pool = client.stack.test_db.db().pool();
    let id = qa_match(client.stack, root, file, UUID).await;
    let other = qa_match(client.stack, root, file, hostile).await;
    sqlx::query(
        "INSERT INTO yara.rulesets
             (key, commit, tree, sources_sha256, yara_x_version, files, left_out, qa_rules)
         VALUES (repeat('b', 64), 'c0ffee', 'tree', 'sources', $1, '[]', '[]', $2)",
    )
    .bind(ace_core::rulesets::YARA_X_VERSION)
    .bind(json!([
        {"namespace": "ns", "path": "ns/qa.yar", "name": "qa_rule", "uuid": UUID,
         "enabled": true, "tags": ["candidate"]},
        {"namespace": "ns", "path": "ns/new.yar", "name": "never_matched", "uuid": "never",
         "enabled": true, "tags": []},
    ]))
    .execute(pool)
    .await
    .expect("a ruleset");
    let sha256 = sha256_hex(bytes);

    let page = client
        .json(
            Method::GET,
            QA_RULES,
            QA_RULES,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["total"], 3);
    assert_eq!(
        (page["limit"].clone(), page["offset"].clone()),
        (json!(50), json!(0))
    );
    assert_eq!(page["ruleset"]["commit"], "c0ffee");
    assert_eq!(page["ruleset"]["qa_rules_recorded"], true);
    let names: Vec<&str> = page["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["signature_uuid"].as_str().expect("a uuid"))
        .collect();
    assert_eq!(names, ["never", hostile, UUID], "by name, then uuid");
    let listed = &page["rules"][2];
    assert_eq!(listed["status"], "qa");
    assert_eq!(listed["path"], "ns/qa.yar");
    assert_eq!(
        (
            listed["match_count"].clone(),
            listed["stored_count"].clone()
        ),
        (json!(1), json!(1))
    );
    assert_eq!(page["rules"][1]["status"], "not_qa");
    let page = client
        .json(
            Method::GET,
            QA_RULES,
            &format!("{QA_RULES}?status=not_qa&has_matches=true&sort=match_count&descending=true&limit=1&q=X"),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["rules"][0]["signature_uuid"], hostile);
    assert_eq!(page["total"], 1);
    for query in ["?limit=0", "?status=missing", "?sort=size"] {
        client
            .json(
                Method::GET,
                QA_RULES,
                &format!("{QA_RULES}{query}"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    let detail = client
        .json(
            Method::GET,
            QA_RULE,
            &QA_RULE.replace("{uuid}", UUID),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(&detail["rule"], listed);
    assert_eq!(detail["versions"][0]["signature_version"], "c0ffee");
    assert_eq!(detail["versions"][0]["match_count"], 1);
    let error = client
        .json(
            Method::GET,
            QA_RULE,
            &QA_RULE.replace("{uuid}", "nothing"),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(
        error["error"],
        "no rule in QA mode and no QA matches with that uuid"
    );
    for route in [QA_RULE, QA_RULE_MATCHES] {
        client
            .json(
                Method::GET,
                route,
                &route.replace("{uuid}", "%FF"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    let page = client
        .json(
            Method::GET,
            QA_RULE_MATCHES,
            &format!(
                "{}?version=c0ffee&limit=10",
                QA_RULE_MATCHES.replace("{uuid}", UUID)
            ),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(page["next"], Value::Null);
    let kept = &page["matches"][0];
    assert_eq!(kept["id"], id);
    assert_eq!(kept["sha256"], sha256);
    assert_eq!(
        kept["file_path"], "mail/<b>\u{fffd}/../../etc/passwd",
        "a path is data"
    );
    assert_eq!(kept["file_size"], bytes.len());
    assert_eq!(
        (kept["root"].clone(), kept["alerted"].clone()),
        (json!(root), json!(true))
    );
    client
        .json(
            Method::GET,
            QA_RULE_MATCHES,
            &format!("{}?after=x", QA_RULE_MATCHES.replace("{uuid}", UUID)),
            Some(token),
            Send::Nothing,
            StatusCode::BAD_REQUEST,
        )
        .await;

    let detail = client
        .json(
            Method::GET,
            QA_MATCH,
            &QA_MATCH.replace("{id}", &id.to_string()),
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    assert_eq!(&detail["match"], kept);
    assert_eq!(
        detail["summary"]["meta"]["description"],
        "<script>alert(1)</script>"
    );
    assert_eq!(
        detail["summary"]["strings"],
        json!([{"identifier": "$a", "count": 2, "first_offset": 4}])
    );
    let response = client
        .call(
            Method::GET,
            QA_RECORD,
            &QA_RECORD.replace("{id}", &id.to_string()),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        response.headers()["content-disposition"],
        format!("inline; filename=\"yara-qa-match-{id}.json\"")
    );
    let record: Value = response.json().await.expect("JSON");
    assert_eq!(record["strings"][1][0], 9, "the whole record");
    for route in [QA_MATCH, QA_RECORD, QA_MATCH_DOWNLOAD] {
        client
            .json(
                Method::GET,
                route,
                &route.replace("{id}", "x"),
                Some(token),
                Send::Nothing,
                StatusCode::BAD_REQUEST,
            )
            .await;
        let error = client
            .json(
                Method::GET,
                route,
                &route.replace("{id}", &(other + 1000).to_string()),
                Some(token),
                Send::Nothing,
                StatusCode::NOT_FOUND,
            )
            .await;
        assert_eq!(
            error["error"],
            format!("no kept YARA QA match {}", other + 1000)
        );
    }

    // one match's download, and a rule's: entries are named by id and hash, never by the file's path
    let rows = audit_count(client.stack).await;
    let response = client
        .call(
            Method::GET,
            QA_MATCH_DOWNLOAD,
            &QA_MATCH_DOWNLOAD.replace("{id}", &id.to_string()),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/zip");
    let label = format!("yara-qa-match-{id}");
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"{label}.zip\"")
    );
    let zipped = response.bytes().await.expect("the zip");
    let (names, mut read) = unzip(&zipped);
    assert_eq!(
        names,
        BTreeSet::from([
            format!("{label}/manifest.json"),
            format!("{label}/{id}/match.json"),
            format!("{label}/{id}/{sha256}"),
        ])
    );
    assert_eq!(read(&format!("{label}/{id}/{sha256}")), bytes);
    let manifest: Value =
        serde_json::from_slice(&read(&format!("{label}/manifest.json"))).expect("JSON");
    assert_eq!(manifest["matches"][0]["file_path"], kept["file_path"]);
    assert_eq!(
        manifest["matches"][0]["file"],
        format!("{label}/{id}/{sha256}")
    );
    let record: Value =
        serde_json::from_slice(&read(&format!("{label}/{id}/match.json"))).expect("JSON");
    assert_eq!(record["rule"], "qa_rule");
    let (action, target): (String, String) =
        sqlx::query_as("SELECT action, target_id FROM service.audit ORDER BY id DESC LIMIT 1")
            .fetch_one(pool)
            .await
            .expect("the download's row");
    assert_eq!(
        (action.as_str(), target),
        ("download_qa_match", id.to_string())
    );

    // a uuid that isn't plain doesn't name the archive
    let response = client
        .call(
            Method::GET,
            QA_RULE_DOWNLOAD,
            &QA_RULE_DOWNLOAD.replace("{uuid}", "..%2Fx%20%3Cy%3E"),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"yara-qa-rule.zip\""
    );
    let zipped = response.bytes().await.expect("the zip");
    let (names, _) = unzip(&zipped);
    assert!(
        names.contains(&format!("yara-qa-rule/{other}/{sha256}")),
        "{names:?}"
    );
    let response = client
        .call(
            Method::GET,
            QA_RULE_DOWNLOAD,
            &format!(
                "{}?match_ids={id}",
                QA_RULE_DOWNLOAD.replace("{uuid}", UUID)
            ),
            Some(token),
            Send::Nothing,
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"yara-qa-{UUID}.zip\"")
    );
    assert_eq!(
        audit_count(client.stack).await,
        rows + 3,
        "each download has a row"
    );
    let many: Vec<String> = (1..=501).map(|n| n.to_string()).collect();
    for (query, status) in [
        ("?match_ids=x".to_owned(), StatusCode::BAD_REQUEST),
        (format!("?match_ids={other}"), StatusCode::NOT_FOUND),
        ("?version=none".to_owned(), StatusCode::NOT_FOUND),
        (
            format!("?match_ids={}", many.join(",")),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        client
            .json(
                Method::GET,
                QA_RULE_DOWNLOAD,
                &format!("{}{query}", QA_RULE_DOWNLOAD.replace("{uuid}", UUID)),
                Some(token),
                Send::Nothing,
                status,
            )
            .await;
    }

    // a purge: refused bodies first, then one that removes the match and its hold, with a row
    let purge = QA_PURGE.replace("{uuid}", UUID);
    for body in [
        Send::Json(json!({})),
        Send::Json(json!({"versions": ["c0ffee"], "match_ids": [id]})),
        Send::Json(json!({"match_ids": [id], "extra": 1})),
        Send::Bytes(b"not json".to_vec()),
    ] {
        client
            .json(
                Method::POST,
                QA_PURGE,
                &purge,
                Some(token),
                body,
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
    client
        .json(
            Method::POST,
            QA_PURGE,
            &purge,
            Some(token),
            too_large(),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
    let rows = audit_count(client.stack).await;
    let purged = client
        .json(
            Method::POST,
            QA_PURGE,
            &purge,
            Some(token),
            Send::Json(json!({"match_ids": [id, other], "reason": "noisy"})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(purged, json!({"purged": [id], "remaining": 0}));
    assert_eq!(audit_count(client.stack).await, rows + 1);
    let (action, target, reason): (String, String, Value) = sqlx::query_as(
        "SELECT action, target_id, details->'reason' FROM service.audit ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .expect("the purge's row");
    assert_eq!(
        (action.as_str(), target.as_str(), reason),
        ("purge_qa_matches", UUID, json!("noisy"))
    );
    let holds: Vec<String> = sqlx::query_scalar(
        "SELECT holder_kind || ':' || holder_id FROM store.holds WHERE sha256 = $1 ORDER BY 1",
    )
    .bind(&sha256)
    .fetch_all(pool)
    .await
    .expect("the holds");
    assert_eq!(holds, [format!("root:{root}"), format!("yara_qa:{other}")]);
    client
        .json(
            Method::GET,
            QA_MATCH,
            &QA_MATCH.replace("{id}", &id.to_string()),
            Some(token),
            Send::Nothing,
            StatusCode::NOT_FOUND,
        )
        .await;

    // signature:read reads and doesn't download or purge; alert:read does neither
    let reader = key(client.stack, &["signature:read"]).await;
    client
        .json(
            Method::GET,
            QA_RULES,
            QA_RULES,
            Some(&reader),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    for (route, path) in [
        (
            QA_RULE_DOWNLOAD,
            QA_RULE_DOWNLOAD.replace("{uuid}", "..%2Fx%20%3Cy%3E"),
        ),
        (
            QA_MATCH_DOWNLOAD,
            QA_MATCH_DOWNLOAD.replace("{id}", &other.to_string()),
        ),
    ] {
        let error = client
            .json(
                Method::GET,
                route,
                &path,
                Some(&reader),
                Send::Nothing,
                StatusCode::FORBIDDEN,
            )
            .await;
        assert_eq!(error["error"], "this needs signature:download");
    }
    let error = client
        .json(
            Method::POST,
            QA_PURGE,
            &purge,
            Some(&reader),
            Send::Json(json!({"match_ids": [other]})),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(error["error"], "this needs signature:qa_purge");
    let alerts = key(client.stack, &["alert:read"]).await;
    let error = client
        .json(
            Method::GET,
            QA_RULES,
            QA_RULES,
            Some(&alerts),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(error["error"], "this needs signature:read");
}
