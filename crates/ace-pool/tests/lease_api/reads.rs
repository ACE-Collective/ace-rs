use super::common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_with_only_an_api_token_runs_a_task_end_to_end() {
    let core = Core::start(
        vec![ace_mod_archive::MANIFEST],
        &["archive"],
        Duration::from_secs(30),
    )
    .await;
    let (root, _, zip) = core
        .root_with_file("file", "ace3/archive/test.zip", "test.zip")
        .await;
    assert_eq!(
        core.tasks(root).await,
        [("archive".to_owned(), zip.to_hex(), "queued".to_owned())]
    );

    let mut worker = test_pool(&core, &["once"]);
    let output = tokio::task::spawn_blocking(move || worker.output())
        .await
        .expect("joins")
        .expect("the worker runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}\n{stdout}\n{stderr}",
        output.status
    );
    assert!(stdout.contains("(archive): done"), "{stdout}");

    let db = core.test_db.db();
    // the result is stored, and the file it extracted is in the tree, the bucket and the queue
    let result: (String, i32) = sqlx::query_as(
        "SELECT analysis_type, jsonb_array_length(details->'extracted_files')
         FROM analysis.results WHERE root_id = $1 AND module = 'archive'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("a result");
    assert_eq!(result, ("archive_analysis".to_owned(), 1));
    let (path, member): (String, String) = sqlx::query_as(
        "SELECT f.path, o.value FROM analysis.files f
         JOIN analysis.observables o ON o.id = f.observable_id
         WHERE f.root_id = $1 AND f.path <> 'test.zip'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("the extracted file");
    assert_eq!(
        path,
        "test.zip.extracted/Faktura.FS.17.9.20_2018_2_13_AI02668779.pdf.js"
    );
    let member: Sha256 = member.parse().expect("a sha256");
    let object = core
        .bucket
        .object(ALERT_FILES, &member)
        .await
        .expect("reads")
        .expect("the member is in the bucket");
    assert_eq!(object.size, 23405);
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(member.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(holds, [("root".to_owned(), root.to_string())]);
    // the upload is gone once the core checked it and moved it into the pool
    let uploads = core.bucket.store().list("uploads/").await.expect("lists");
    assert!(
        !uploads.iter().any(|key| key.ends_with(&member.to_hex())),
        "{uploads:?}"
    );
    assert_eq!(
        core.tasks(root).await,
        [
            ("archive".to_owned(), zip.to_hex(), "done".to_owned()),
            ("archive".to_owned(), member.to_hex(), "queued".to_owned()),
        ]
    );
    // tidy the shared bucket
    for sha in [zip, member] {
        core.bucket
            .store()
            .delete(ALERT_FILES, &sha)
            .await
            .expect("deletes");
    }
    assert!(Store::key(ALERT_FILES, &member).is_ok());
}

/// A zero-byte output, such as a zip's empty member, is uploaded like any other: its presigned URL
/// signs `content-length`, so a request without that header is refused with a 403.
#[tokio::test]
async fn an_empty_file_uploads_to_its_presigned_url() {
    let core = Core::start(
        vec![ace_mod_archive::MANIFEST],
        &["archive"],
        Duration::from_secs(30),
    )
    .await;
    let client = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("client");
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("empty");
    std::fs::write(&path, b"").expect("writes");
    let sha256 = Sha256(sha2::Sha256::digest(b"").into());
    let key = format!(
        "uploads/test-{}/{}",
        uuid::Uuid::new_v4().simple(),
        sha256.to_hex()
    );
    let store = core.bucket.store();
    let url = store
        .presign_put(&key, 0, Duration::from_secs(60))
        .await
        .expect("presigns");
    let url = ace_sdk::wire::Presigned {
        url: url.url,
        headers: url.headers,
    };
    client.upload(&url, &path).await.expect("uploads");
    let spooled = store.spool_key(&key, &sha256).await.expect("the object");
    assert_eq!(spooled.size, 0);
    store.delete_key(&key).await.expect("deletes");
}

/// evil.zip's one member is empty. The module's task ends done, the member reaches the tree and
/// the bucket, and its own task can download it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_with_an_empty_member_runs_end_to_end() {
    let core = Core::start(
        vec![ace_mod_archive::MANIFEST],
        &["archive"],
        Duration::from_secs(30),
    )
    .await;
    let (root, _, zip) = core
        .root_with_file("file", "ace3/archive/evil.zip", "evil.zip")
        .await;
    let empty = Sha256(sha2::Sha256::digest(b"").into());
    for _ in 0..2 {
        let mut worker = test_pool(&core, &["once"]);
        let output = tokio::task::spawn_blocking(move || worker.output())
            .await
            .expect("joins")
            .expect("the worker runs");
        assert!(
            output.status.success(),
            "{}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        core.tasks(root).await,
        [
            ("archive".to_owned(), zip.to_hex(), "done".to_owned()),
            ("archive".to_owned(), empty.to_hex(), "done".to_owned()),
        ]
    );
    let object = core
        .bucket
        .object(ALERT_FILES, &empty)
        .await
        .expect("reads")
        .expect("the empty member is in the bucket");
    assert_eq!(object.size, 0);
}

#[tokio::test]
async fn a_request_without_the_pools_token_is_refused() {
    let core = Core::start(
        vec![ace_mod_archive::MANIFEST],
        &["archive"],
        Duration::from_secs(30),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, "not-the-token", "w").expect("a client");
    let refused = client.lease(&[], Duration::ZERO).await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 401, .. })
        ),
        "{refused:?}"
    );
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("a client");
    let other = client
        .lease(&["email_analyzer".to_owned()], Duration::ZERO)
        .await;
    assert!(
        matches!(
            &other,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{other:?}"
    );
    assert!(
        client
            .lease(&[], Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
}

/// The rules ace3's snort reference dumps read (PLAN.md 7.4).
fn snort_rules() -> std::path::PathBuf {
    ace_testkit::manifest_dir().join("../../tools/ace3/dumps/fixtures/snort/snort.rules")
}

/// A core whose test pool runs the modules with reads and archive, which declares none, and a
/// second pool, `other`, that runs the same.
async fn reads_core(rules: std::path::PathBuf) -> Core {
    let modules = [
        "snort_signature_analysis_v1",
        "email_conversation_frequency_analyzer",
        "nrd_analyzer",
        "user_defined_tagging",
        "archive",
    ];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_snort::MANIFEST,
            ace_mod_brocess::frequency::MANIFEST,
            ace_mod_nrd::MANIFEST,
            ace_mod_tag::user::MANIFEST,
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config.snort_rules(rules)
        },
    )
    .await
}

/// A root with a snort_sig observable for each value, and a task of `module` on the first.
async fn snort_root(core: &Core, values: &[&str], module: &str) -> uuid::Uuid {
    root_of(core, ace_results::ObservableKind::SnortSig, values, module).await
}

/// What ace3's reference dump for `value` shows: the rule, or None for "unknown signature".
fn ace3_rule(value: &str) -> Option<String> {
    let dump = ace_testkit::reference::Dump::load(&format!(
        "snort_signature_analysis_v1/snort_sig_{value}"
    ))
    .expect("the dump reads");
    let details = &dump
        .analysis("SnortSignatureAnalysis_v1")
        .expect("an analysis")["details"];
    details["signature_id"]
        .is_string()
        .then(|| details["signature"].as_str().expect("a rule").to_owned())
}

/// PLAN.md 7.2's contract for the first read built, `snort-signature` (7.4): the task's worker gets
/// the rule while it holds the lease, as ace3's dumps show it, and every other caller is refused.
#[tokio::test]
async fn a_read_answers_the_task_s_worker_while_it_holds_the_lease_and_refuses_the_rest() {
    let core = reads_core(snort_rules()).await;
    let values = [
        "1:9000001:3",
        "1:9000003:2",
        "1:9000002:2",
        "1:9000004:1",
        "9000001",
    ];
    let root = snort_root(&core, &values, "snort_signature_analysis_v1").await;
    let elsewhere = snort_root(&core, &["1:9000005:1"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["snort_signature_analysis_v1".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    let read = |client: &ace_pool::client::LeaseClient, body: serde_json::Value| {
        let client = client.clone();
        async move { client.read(task.id, "snort-signature", &body, false).await }
    };

    // the task's own observable, and the others in its root: the core's index of the rules file
    // answers as ace3's index did in its dumps
    let own = read(&client, serde_json::json!({})).await.expect("answers");
    assert_eq!(
        own["rule"].as_str().map(str::to_owned),
        ace3_rule(values[0])
    );
    for value in values {
        let answer = read(&client, subject(value)).await.expect("answers");
        assert_eq!(
            answer["rule"].as_str().map(str::to_owned),
            ace3_rule(value),
            "{value}"
        );
    }

    // a subject from another root, one in no root, and one that isn't a snort signature
    assert_eq!(
        status(&read(&client, subject("1:9000005:1")).await),
        Some(403)
    );
    assert_eq!(
        status(&read(&client, subject("1:9000099:1")).await),
        Some(403)
    );
    let not_snort = read(
        &client,
        serde_json::json!({"subject": {"type": "fqdn", "value": "1:9000003:2"}}),
    )
    .await;
    assert_eq!(status(&not_snort), Some(403));
    // a body that isn't the read's
    assert_eq!(
        status(&read(&client, serde_json::json!({"subject": 5})).await),
        Some(400)
    );
    // an unknown token, another worker of the pool, and another pool
    let unknown =
        ace_pool::client::LeaseClient::new(&core.url, "not-a-token", "w1").expect("a client");
    assert_eq!(
        status(&read(&unknown, serde_json::json!({})).await),
        Some(401)
    );
    assert_eq!(
        status(&read(&client.as_worker("w2"), serde_json::json!({})).await),
        Some(409)
    );
    let other_pool =
        ace_pool::client::LeaseClient::new(&core.url, OTHER_TOKEN, "w1").expect("a client");
    assert_eq!(
        status(&read(&other_pool, serde_json::json!({})).await),
        Some(409)
    );

    // a module that doesn't declare the read
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    let undeclared = client
        .read(
            archive_task.id,
            "snort-signature",
            &serde_json::json!({}),
            false,
        )
        .await;
    assert_eq!(status(&undeclared), Some(403));
    // a read nobody declares
    let unknown_read = client
        .read(task.id, "no-such-read", &serde_json::json!({}), false)
        .await;
    assert_eq!(status(&unknown_read), Some(403));

    // the replay route takes the admin token and no lease
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("a client");
    let replayed = admin
        .read(task.id, "snort-signature", &serde_json::json!({}), true)
        .await
        .expect("answers");
    assert_eq!(replayed, own);
    assert_eq!(
        status(
            &client
                .read(task.id, "snort-signature", &serde_json::json!({}), true)
                .await
        ),
        Some(401)
    );

    // a lease past its expiry reads nothing, though no one has claimed the task yet
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(task.id)
    .execute(core.test_db.db().pool())
    .await
    .expect("expires the lease");
    assert_eq!(
        status(&read(&client, serde_json::json!({})).await),
        Some(409)
    );
    // the replay still reads it
    assert!(
        admin
            .read(task.id, "snort-signature", &serde_json::json!({}), true)
            .await
            .is_ok()
    );
}

/// Issue #127: `api::read` checks lease expiry against Postgres's `now()`, not the API host's
/// `Utc::now()`. Shadowing `now()` in this test's isolated database simulates clock skew in both
/// directions so the test fails if `api::read` compares `lease_expires_at` against `Utc::now()`.
#[tokio::test]
async fn a_read_checks_lease_expiry_against_postgres_now_under_clock_skew() {
    let core = reads_core(snort_rules()).await;
    let db = core.test_db.db();

    // Install a shiftable `now()` ahead of `pg_catalog` on new connections to this test database.
    sqlx::raw_sql(
        r#"
        CREATE SCHEMA clock_skew;
        CREATE TABLE clock_skew.clock (offset_secs double precision NOT NULL);
        INSERT INTO clock_skew.clock VALUES (0.0);
        CREATE FUNCTION clock_skew.now() RETURNS timestamptz LANGUAGE sql STABLE AS $$
            SELECT pg_catalog.now() + make_interval(secs => (SELECT offset_secs FROM clock_skew.clock))
        $$;
        DO $$
        BEGIN
            EXECUTE format(
                'ALTER DATABASE %I SET search_path = clock_skew, pg_catalog, public',
                current_database()
            );
        END $$;
        "#,
    )
    .execute(db.pool())
    .await
    .expect("installs clock skew schema");

    let skewed_db = ace_core::db::Db::connect(core.test_db.config())
        .await
        .expect("connects skewed pool");
    let config = ace_core::api::ApiConfig::new(vec![ace_core::api::PoolAccess::new(
        "test",
        common::TOKEN,
        vec!["snort_signature_analysis_v1".to_owned()],
    )])
    .admin_token(common::ADMIN_TOKEN)
    .lease(Duration::from_secs(30))
    .snort_rules(snort_rules());
    let api = ace_core::api::Api::new(
        skewed_db,
        core.bucket.clone(),
        core.orchestrator.clone(),
        config,
    )
    .await
    .expect("starts skewed API");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, api.router())
            .await
            .expect("serves skewed API");
    });

    snort_root(&core, &["1:9000001:3"], "snort_signature_analysis_v1").await;
    let client = ace_pool::client::LeaseClient::new(&format!("http://{addr}"), common::TOKEN, "w1")
        .expect("a client");
    let task = client
        .lease(&["snort_signature_analysis_v1".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");

    // 1. Postgres leads the API host by 1 hour: lease_expires_at is 30 min ahead of host Utc::now()
    //    but 30 min behind Postgres now(). The read must be refused with 409.
    sqlx::query("UPDATE clock_skew.clock SET offset_secs = 3600.0")
        .execute(db.pool())
        .await
        .expect("advances postgres clock");
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = pg_catalog.now() + interval '30 minutes' WHERE id = $1",
    )
    .bind(task.id)
    .execute(db.pool())
    .await
    .expect("sets lease between host now and skewed postgres now");
    assert_eq!(
        status(
            &client
                .read(task.id, "snort-signature", &serde_json::json!({}), false)
                .await
        ),
        Some(409),
        "expired by Postgres now() must fail with 409 even when ahead of host Utc::now()"
    );

    // 2. Postgres lags the API host by 1 hour: lease_expires_at is 30 min behind host Utc::now()
    //    but 30 min ahead of Postgres now(). The read must succeed.
    sqlx::query("UPDATE clock_skew.clock SET offset_secs = -3600.0")
        .execute(db.pool())
        .await
        .expect("rewinds postgres clock");
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = pg_catalog.now() - interval '30 minutes' WHERE id = $1",
    )
    .bind(task.id)
    .execute(db.pool())
    .await
    .expect("sets lease between skewed postgres now and host now");
    let answer = client
        .read(task.id, "snort-signature", &serde_json::json!({}), false)
        .await
        .expect("unexpired by Postgres now() must succeed even when behind host Utc::now()");
    assert_eq!(
        answer["rule"].as_str().map(str::to_owned),
        ace3_rule("1:9000001:3")
    );

    server.abort();
}

/// A rules file that can't be read is the store behind the read being down: 503, and the module
/// fails the task as unavailable, so it runs again later.
#[tokio::test]
async fn a_read_whose_store_is_down_answers_503() {
    let dir = tempfile::tempdir().expect("a directory");
    // a directory where the file should be: it's there, and reading it fails
    let core = reads_core(dir.path().to_owned()).await;
    snort_root(&core, &["1:9000001:3"], "snort_signature_analysis_v1").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let answer = client
        .read(task.id, "snort-signature", &serde_json::json!({}), false)
        .await;
    assert_eq!(status(&answer), Some(503));
}

/// The snort module run by a pool, as the lookups pool runs it: its read goes through the pool's
/// client and its result lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_snort_module_reads_its_rule_through_the_lease_api() {
    let core = reads_core(snort_rules()).await;
    let root = snort_root(&core, &["1:9000001:3"], "snort_signature_analysis_v1").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_snort::SnortSignatureAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let end = ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
        "{end:?}"
    );
    let (summary, id): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT summary, details->>'signature_id' FROM analysis.results
         WHERE root_id = $1 AND module = 'snort_signature_analysis_v1'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a result");
    assert_eq!(id.as_deref(), Some("9000001 rev 3"));
    assert!(
        summary
            .expect("a summary")
            .starts_with("Signature Analysis - (9000001 rev 3) alert http"),
    );
    // its end said how long its analyze took, and no CPU, since a lookup shares its process
    let (analyze, cpu) = run_cost(&core, root, "snort_signature_analysis_v1").await;
    assert!(analyze.is_some_and(|s| s >= 0.0), "{analyze:?}");
    assert_eq!(cpu, None);
}

/// What a task's runs cost in its pool, as its row keeps them (PLAN.md 3.6).
async fn run_cost(core: &Core, root: uuid::Uuid, module: &str) -> (Option<f64>, Option<f64>) {
    sqlx::query_as(
        "SELECT analyze_seconds, cpu_seconds FROM queue.tasks WHERE root_id = $1 AND module = $2",
    )
    .bind(root)
    .bind(module)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the task")
}

/// A task's end carries what its run cost in its request's headers, beside a body that is the end
/// alone, and the core keeps each number that can be one: a negative time is a pool's bug, and one
/// past a day a hostile process's, so it's dropped and the end still lands, with a WARN naming the
/// task and the number.
#[tokio::test]
async fn an_ends_run_cost_is_kept_and_one_that_cant_be_a_time_is_dropped() {
    // the core serves on this test's one thread, so its log is caught here too
    let logs = ace_testkit::LogCapture::this_thread();
    let core = reads_core(snort_rules()).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let skipped = || ace_sdk::wire::TaskEnd::Skipped {
        reason: "nothing to do".to_owned(),
        writes: Vec::new(),
    };
    for (analyze, cpu, kept) in [
        (Some(0.5), Some(0.25), (Some(0.5), Some(0.25))),
        (Some(-1.0), Some(0.25), (None, Some(0.25))),
        (None, None, (None, None)),
        // a hostile task process's, which float8 sums would overflow; a day is the most kept
        (Some(f64::MAX), Some(86_400.5), (None, None)),
        (Some(86_400.0), Some(f64::MAX), (Some(86_400.0), None)),
    ] {
        let root = snort_root(&core, &["1:9000001:3"], "snort_signature_analysis_v1").await;
        let task = client
            .lease(&[], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let cost = ace_sdk::wire::RunCost {
            analyze_seconds: analyze,
            cpu_seconds: cpu,
        };
        client
            .end_timed(task.id, &skipped(), cost)
            .await
            .expect("ends");
        let (state, _) = common::task_of(&core, root, "snort_signature_analysis_v1").await;
        assert_eq!(state, "done");
        assert_eq!(
            run_cost(&core, root, "snort_signature_analysis_v1").await,
            kept,
            "{analyze:?} {cpu:?}"
        );
        let log = logs.text();
        logs.clear();
        for (field, sent, kept) in [
            ("analyze_seconds", analyze, kept.0),
            ("cpu_seconds", cpu, kept.1),
        ] {
            let warned = log.lines().any(|line| {
                line.contains("WARN")
                    // the event's own field, not the request span's
                    && line.contains(&format!("task={}", ace_core::queue::TaskId(task.id)))
                    && line.contains(&format!("field=\"{field}\""))
            });
            assert_eq!(warned, sent.is_some() && kept.is_none(), "{field}: {log}");
        }
    }
}

/// The smtplog rows ace3's conversation frequency dumps counted from.
async fn insert_smtplog_fixture(core: &Core) {
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            ace_testkit::manifest_dir()
                .join("../../tools/ace3/dumps/fixtures/brocess/smtplog.json"),
        )
        .expect("the fixture reads"),
    )
    .expect("JSON");
    for row in fixture["smtplog"].as_array().expect("rows") {
        sqlx::query(
            "INSERT INTO brocess.smtplog (source, destination, numconnections) VALUES ($1, $2, $3)",
        )
        .bind(row[0].as_str().expect("a source").as_bytes())
        .bind(row[1].as_str().expect("a destination").as_bytes())
        .bind(row[2].as_i64())
        .execute(core.test_db.db().pool())
        .await
        .expect("inserts");
    }
}

/// `smtp-counts` (PLAN.md 7.4): brocess's counts for each conversation ace3's dumps have, as ace3
/// counted them from the same rows, and the refusals every read makes.
#[tokio::test]
async fn smtp_counts_answers_as_ace3_counted_and_refuses_the_rest() {
    let core = reads_core(snort_rules()).await;
    insert_smtplog_fixture(&core).await;
    let values = [
        "sender@example.com|recipient@example.com",
        "sender@example.com|new@example.com",
        "once@example.org|recipient@example.com",
        "once@example.org|nobody@example.com",
        "stranger@example.net|recipient@example.com",
        "Sender@Example.com|other@example.com",
        "no-pipe@example.com",
        "a@example.com|b@example.com|c@example.com",
    ];
    let kind = ace_results::ObservableKind::EmailConversation;
    root_of(
        &core,
        kind,
        &values,
        "email_conversation_frequency_analyzer",
    )
    .await;
    let elsewhere = root_of(&core, kind, &["x@example.com|y@example.com"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(
            &["email_conversation_frequency_analyzer".to_owned()],
            Duration::ZERO,
        )
        .await
        .expect("leases")
        .expect("a task");
    for value in values {
        let answer = client
            .read(
                task.id,
                "smtp-counts",
                &serde_json::json!({"subject": {"type": "email_conversation", "value": value}}),
                false,
            )
            .await
            .expect("answers");
        let dump = ace_testkit::reference::Dump::load(&format!(
            "email_conversation_frequency_analyzer/email_conversation_{value}"
        ))
        .expect("the dump reads");
        let ace3 = &dump
            .analysis("EmailConversationFrequencyAnalysis")
            .expect("an analysis")["details"];
        assert_eq!(answer["source_count"], ace3["source_count"], "{value}");
        if !ace3["dest_count"].is_null() {
            assert_eq!(answer["conversation_count"], ace3["dest_count"], "{value}");
        }
    }
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    let not_a_conversation =
        serde_json::json!({"subject": {"type": "snort_sig", "value": values[0]}});
    assert_eq!(
        status(
            &client
                .read(task.id, "smtp-counts", &not_a_conversation, false)
                .await
        ),
        Some(403)
    );
    assert_refusals(
        &core,
        task.id,
        "smtp-counts",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "email_conversation", "value": "x@example.com|y@example.com"}}),
        archive_task.id,
    )
    .await;
}

/// The conversation frequency module run as the lookups pool runs it: its read goes through the
/// pool's client, and its result and tag land.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_frequency_module_reads_its_counts_through_the_lease_api() {
    let core = reads_core(snort_rules()).await;
    insert_smtplog_fixture(&core).await;
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailConversation,
        &["sender@example.com|recipient@example.com"],
        "email_conversation_frequency_analyzer",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_brocess::EmailConversationFrequencyAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let end = ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
        "{end:?}"
    );
    let summary: Option<String> = sqlx::query_scalar(
        "SELECT summary FROM analysis.results
         WHERE root_id = $1 AND module = 'email_conversation_frequency_analyzer'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a result");
    assert_eq!(
        summary.as_deref(),
        Some("Email Conversation Frequency Analysis - 10 emails received before, 7 to this user")
    );
}

/// The domains ace3's first refresh left in the list its nrd_analyzer dumps read
/// (tools/ace3/dumps/reference/nrd/reference.json), in the core's list.
async fn insert_nrd_fixture(core: &Core) {
    let reference: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(ace_testkit::reference::dumps_dir().join("nrd/reference.json"))
            .expect("the reference reads"),
    )
    .expect("JSON");
    let domains: Vec<String> = reference["refresh"][0]["database"]["domains"]
        .as_array()
        .expect("domains")
        .iter()
        .map(|d| d.as_str().expect("a domain").to_owned())
        .collect();
    let mut rebuild = ace_core::nrd::Rebuild::begin(core.test_db.db())
        .await
        .expect("begins fixture rebuild");
    rebuild.add(&domains).await.expect("inserts");
    rebuild
        .commit("fixture", Vec::new())
        .await
        .expect("publishes fixture");
}

/// `newly-registered` (PLAN.md 7.4): for each value ace3's nrd_analyzer dumps have, the core finds
/// it in the list, or doesn't, as ace3's `is_newly_registered` did over the same domains; it
/// answers only for the task's own observable; and the refusals every read makes.
#[tokio::test]
async fn newly_registered_answers_as_ace3_s_list_did_and_only_for_the_task_s_own_observable() {
    let core = reads_core(snort_rules()).await;
    insert_nrd_fixture(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let dumps = ace_testkit::reference::Dump::all("nrd_analyzer").expect("the dumps read");
    assert_eq!(dumps.len(), 10);
    for dump in dumps {
        let input = &dump.value["input"]["observable"];
        let kind: ace_results::ObservableKind = input["type"]
            .as_str()
            .expect("a type")
            .parse()
            .expect("a kind");
        let value = input["value"].as_str().expect("a value");
        root_of(&core, kind, &[value], "nrd_analyzer").await;
        let task = client
            .lease(&["nrd_analyzer".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let answer = client
            .read(task.id, "newly-registered", &serde_json::json!({}), false)
            .await
            .expect("answers");
        // ace3 made an analysis for every hit but example.com and its subdomain, a hit by its
        // parent, which RDAP said was registered in 1995, so it dropped them
        let ace3_listed = dump.analysis("NRDAnalysis").is_some()
            || ["fqdn_example.com", "fqdn_not-listed.example.com"].contains(&dump.short_name());
        assert_eq!(
            answer,
            serde_json::json!({"listed": ace3_listed}),
            "{value}"
        );
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "checked".into(),
                    writes: Vec::new(),
                },
            )
            .await
            .expect("ends");
    }

    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["ace4-fresh.com", "ace4-second.org"],
        "nrd_analyzer",
    )
    .await;
    let elsewhere = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["x.example.com"],
        "archive",
    )
    .await;
    let task = client
        .lease(&["nrd_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    let own = serde_json::json!({"subject": {"type": "fqdn", "value": "ace4-fresh.com"}});
    assert_eq!(
        client
            .read(task.id, "newly-registered", &own, false)
            .await
            .expect("answers"),
        serde_json::json!({"listed": true})
    );
    // another observable of its own root, listed or not, isn't the task's own
    let sibling = serde_json::json!({"subject": {"type": "fqdn", "value": "ace4-second.org"}});
    assert_eq!(
        status(
            &client
                .read(task.id, "newly-registered", &sibling, false)
                .await
        ),
        Some(403)
    );
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    assert_refusals(
        &core,
        task.id,
        "newly-registered",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "fqdn", "value": "x.example.com"}}),
        archive_task.id,
    )
    .await;
}

/// The newly registered domains module run as the lookups pool runs it, with verification off:
/// its read goes through the pool's client, and its result and tag land.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nrd_module_reads_the_list_through_the_lease_api() {
    let core = reads_core(snort_rules()).await;
    insert_nrd_fixture(&core).await;
    let root = root_of(
        &core,
        ace_results::ObservableKind::Url,
        &["https://login.ACE4-fresh.com/x"],
        "nrd_analyzer",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let settings = serde_json::json!({"max_registration_age_days": 0});
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_nrd::NrdAnalyzer>::lookup(
                Some(&settings),
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let end = ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
        "{end:?}"
    );
    let summary: Option<String> = sqlx::query_scalar(
        "SELECT summary FROM analysis.results WHERE root_id = $1 AND module = 'nrd_analyzer'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a result");
    assert_eq!(
        summary.as_deref(),
        Some("Newly Registered Domain: present in local NRD list")
    );
}

/// The tag mappings ace3's user_defined_tagging dumps read (tools/ace3/dumps/fixtures/tag), in the
/// core's table, in the order the fixture lists them.
async fn insert_observable_tags_fixture(core: &Core) {
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            ace_testkit::manifest_dir()
                .join("../../tools/ace3/dumps/fixtures/tag/observable_tags.json"),
        )
        .expect("the fixture reads"),
    )
    .expect("JSON");
    for mapping in fixture["tags"].as_array().expect("tags") {
        sqlx::query("INSERT INTO analysis.observable_tags (type, value, tag) VALUES ($1, $2, $3)")
            .bind(mapping["type"].as_str())
            .bind(mapping["value"].as_str())
            .bind(mapping["tag"].as_str())
            .execute(core.test_db.db().pool())
            .await
            .expect("inserts");
    }
}

/// `observable-tags` (PLAN.md 7.6): for each observable and file ace3's user_defined_tagging dumps
/// have, the core answers the tags ace3's database gave it, in their order; it answers only for the
/// task's own observable; it says when it cut an answer at its bound; and the refusals every read
/// makes.
#[tokio::test]
async fn observable_tags_answers_as_ace3_s_database_did_and_only_for_the_task_s_own_observable() {
    let core = reads_core(snort_rules()).await;
    insert_observable_tags_fixture(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let dumps = ace_testkit::reference::Dump::all("user_defined_tagging").expect("the dumps read");
    assert_eq!(dumps.len(), 8);
    for dump in dumps {
        let input = &dump.value["input"]["observable"];
        let kind: ace_results::ObservableKind = input["type"]
            .as_str()
            .expect("a type")
            .parse()
            .expect("a kind");
        let value = input["value"].as_str().expect("a value");
        if kind == ace_results::ObservableKind::File {
            let path = ace_testkit::samples_dir().join("ace3/pcap/sslkeylog.txt");
            file_root(&core, &path, "sslkeylog.txt", "user_defined_tagging").await;
        } else {
            root_of(&core, kind, &[value], "user_defined_tagging").await;
        }
        let task = client
            .lease(&["user_defined_tagging".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let answer = client
            .read(task.id, "observable-tags", &serde_json::json!({}), false)
            .await
            .expect("answers");
        let ace3 = &dump
            .analysis("UserDefinedTaggingAnalysis")
            .expect("an analysis")["details"]["tags_added"];
        assert_eq!(
            answer,
            serde_json::json!({"tags": ace3, "truncated": false}),
            "{value}"
        );
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "checked".into(),
                    writes: Vec::new(),
                },
            )
            .await
            .expect("ends");
    }

    // past the bound, the first MAX_OBSERVABLE_TAGS, said to be cut
    sqlx::query(
        "INSERT INTO analysis.observable_tags (type, value, tag)
         SELECT 'fqdn', 'many.example', 'tag_' || lpad(n::text, 4, '0') FROM generate_series(1, $1) n",
    )
    .bind(i32::try_from(ace_sdk::reads::MAX_OBSERVABLE_TAGS + 1).expect("small"))
    .execute(core.test_db.db().pool())
    .await
    .expect("inserts");
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["many.example", "tagged.example"],
        "user_defined_tagging",
    )
    .await;
    let elsewhere = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["x.example.com"],
        "archive",
    )
    .await;
    let task = client
        .lease(&["user_defined_tagging".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    let answer = client
        .read(task.id, "observable-tags", &serde_json::json!({}), false)
        .await
        .expect("answers");
    let tags = answer["tags"].as_array().expect("tags");
    assert_eq!(tags.len(), ace_sdk::reads::MAX_OBSERVABLE_TAGS);
    assert_eq!(tags[0], "tag_0001");
    assert_eq!(answer["truncated"], true);
    // another observable of its own root, tagged or not, isn't the task's own
    let sibling = serde_json::json!({"subject": {"type": "fqdn", "value": "tagged.example"}});
    assert_eq!(
        status(
            &client
                .read(task.id, "observable-tags", &sibling, false)
                .await
        ),
        Some(403)
    );
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    assert_refusals(
        &core,
        task.id,
        "observable-tags",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "fqdn", "value": "x.example.com"}}),
        archive_task.id,
    )
    .await;
}

/// The user defined tagging module run as the lookups pool runs it: its read goes through the pool's
/// client, and its result and the tags land on its observable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_user_defined_tagging_module_reads_its_tags_through_the_lease_api() {
    let core = reads_core(snort_rules()).await;
    insert_observable_tags_fixture(&core).await;
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["tagged.example"],
        "user_defined_tagging",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_tag::UserDefinedTagging>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let end = ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
        "{end:?}"
    );
    let row: (Option<String>, Vec<String>) = sqlx::query_as(
        "SELECT r.summary, o.tags FROM analysis.results r
         JOIN analysis.observables o ON o.root_id = r.root_id AND o.id = r.observable_id
         WHERE r.root_id = $1 AND r.module = 'user_defined_tagging'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a result");
    assert_eq!(row.0.as_deref(), Some("User Defined Tagging: added 3 tags"));
    assert_eq!(row.1, ["phish_infra", "watchlist", "phish_infra2"]);
}
