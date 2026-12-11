//! PLAN.md 2.14's Done check: a worker with only an API token runs a task end to end. The
//! worker is the test pool binary, started with an empty environment plus the lease API's URL
//! and its pool's token, so it holds no database URL and no bucket key.

use crate::common;

use std::path::Path;
use std::time::Duration;

use ace_core::bucket::ALERT_FILES;
use ace_results::Sha256;
use ace_store::Store;
use sha2::Digest as _;

use common::{Core, test_pool};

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

pub(crate) const OTHER_TOKEN: &str = "ace-rs-test-other-pool-token";

/// A root with a snort_sig observable for each value, and a task of `module` on the first.
async fn snort_root(core: &Core, values: &[&str], module: &str) -> uuid::Uuid {
    root_of(core, ace_results::ObservableKind::SnortSig, values, module).await
}

/// A root with an observable of `kind` for each value, and a task of `module` on the first.
pub(crate) async fn root_of(
    core: &Core,
    kind: ace_results::ObservableKind,
    values: &[&str],
    module: &str,
) -> uuid::Uuid {
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    for (i, value) in values.iter().enumerate() {
        let id = ace_core::tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(kind, *value),
        )
        .await
        .expect("adds")
        .id;
        if i == 0 {
            ace_core::queue::enqueue(&mut tx, root.id, id, module)
                .await
                .expect("queues");
        }
    }
    tx.commit().await.expect("commits");
    root.id
}

fn subject(value: &str) -> serde_json::Value {
    serde_json::json!({"subject": {"type": "snort_sig", "value": value}})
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

pub(crate) fn status(result: &Result<serde_json::Value, ace_sdk::reads::ReadError>) -> Option<u16> {
    match result {
        Err(ace_sdk::reads::ReadError::Refused { status, .. }) => Some(*status),
        Err(ace_sdk::reads::ReadError::LeaseLost(_)) => Some(409),
        Err(ace_sdk::reads::ReadError::Unavailable { .. }) => Some(503),
        Err(_) => Some(0),
        Ok(_) => None,
    }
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

/// The refusals every read shares, which the core makes before it reads anything: an unknown token
/// (401), another worker of the pool and another pool (409), a body that isn't the read's (400), a
/// subject from another root (403), a module that doesn't declare it (403, on `undeclared`), and,
/// last, since it ends the lease, a lease past its expiry (409). `ok` is a request the read answers.
pub(crate) async fn assert_refusals(
    core: &Core,
    task: i64,
    read: &'static str,
    ok: serde_json::Value,
    foreign: serde_json::Value,
    undeclared: i64,
) {
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    assert!(client.read(task, read, &ok, false).await.is_ok(), "{read}");
    let unknown =
        ace_pool::client::LeaseClient::new(&core.url, "not-a-token", "w1").expect("a client");
    assert_eq!(
        status(&unknown.read(task, read, &ok, false).await),
        Some(401),
        "{read}"
    );
    let w2 = client.as_worker("w2");
    assert_eq!(
        status(&w2.read(task, read, &ok, false).await),
        Some(409),
        "{read}"
    );
    let other = ace_pool::client::LeaseClient::new(&core.url, OTHER_TOKEN, "w1").expect("a client");
    assert_eq!(
        status(&other.read(task, read, &ok, false).await),
        Some(409),
        "{read}"
    );
    let bad = serde_json::json!({"subject": 5});
    assert_eq!(
        status(&client.read(task, read, &bad, false).await),
        Some(400),
        "{read}"
    );
    assert_eq!(
        status(&client.read(task, read, &foreign, false).await),
        Some(403),
        "{read}"
    );
    assert_eq!(
        status(&client.read(undeclared, read, &ok, false).await),
        Some(403),
        "{read}"
    );
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(task)
    .execute(core.test_db.db().pool())
    .await
    .expect("expires the lease");
    assert_eq!(
        status(&client.read(task, read, &ok, false).await),
        Some(409),
        "{read}"
    );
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

// ---- nrd_analyzer: the newly-registered read ----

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
    sqlx::query("INSERT INTO nrd.domains (domain) SELECT unnest($1::text[])")
        .bind(&domains)
        .execute(core.test_db.db().pool())
        .await
        .expect("inserts");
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

// ---- user_defined_tagging: the observable-tags read ----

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

// ---- email_logger: the email-thread-domains read and the smtp-log and email-thread writes ----

/// A core whose pools run the email logger and archive, which declares no read or write.
async fn logger_core() -> Core {
    let modules = ["email_logger", "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::logger::MANIFEST,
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
            config
        },
    )
    .await
}

fn logger_fixture(name: &str) -> std::path::PathBuf {
    ace_testkit::manifest_dir()
        .join("../../tools/ace3/dumps/fixtures/email_logger")
        .join(name)
}

/// The email module's result for the email at `path`, as ace-rs parses it.
fn parsed_email(path: &std::path::Path) -> ace_results::ResultEnvelope<serde_json::Value> {
    let harness = ace_testkit::Harness::<ace_mod_email::EmailAnalyzer>::new()
        .expect("harness")
        .dependency_result(
            "file_type",
            ace_testkit::file_type_details("RFC 822 mail, ASCII text", "message/rfc822"),
        );
    let observable = harness
        .file("email.rfc822", path, &[])
        .expect("a file")
        .with_directive("original_email");
    let ace_sdk::Outcome::Done(result) = harness.run_parser(observable).expect("parses") else {
        panic!("{} isn't an email", path.display());
    };
    result.to_raw().expect("JSON")
}

/// A root holding the email at `path` with the email module's result for it, and a task of `module`
/// on it. Returns the root and the email's details.
async fn email_root(
    core: &Core,
    path: &std::path::Path,
    module: &str,
) -> (uuid::Uuid, ace_results::types::email::EmailDetails) {
    use ace_core::tree;
    let result = parsed_email(path);
    let db = core.test_db.db();
    let root = tree::NewRoot::new("email");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let sha256 = core
        .bucket
        .put_file(
            ALERT_FILES,
            path,
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the email")
        .object
        .sha256;
    let mut tx = db.begin().await.expect("begins");
    let mut observable =
        ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex());
    observable.directives = vec!["original_email".to_owned()];
    let id = tree::upsert_observable(&mut tx, root.id, &observable)
        .await
        .expect("adds")
        .id;
    tree::add_file(&mut tx, root.id, id, "email.rfc822", &[])
        .await
        .expect("records the file");
    tree::insert_result(&mut tx, root.id, id, "email_analyzer", &result)
        .await
        .expect("stores the email's result");
    ace_core::queue::enqueue(&mut tx, root.id, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let analysis: ace_results::types::email::EmailAnalysis =
        serde_json::from_value(result.details).expect("an email result");
    (root.id, analysis.email.expect("a parsed email"))
}

/// brocess's thread store as ace3's dumps write it, in id order, without what the store makes of
/// the time it was written.
async fn thread_store(core: &Core) -> serde_json::Value {
    let pool = core.test_db.db().pool();
    let rows = |sql: &'static str| async move {
        sqlx::query_scalar::<_, serde_json::Value>(sql)
            .fetch_one(pool)
            .await
            .expect("reads the store")
    };
    serde_json::json!({
        "email_thread_message": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
                 'thread_id', thread_id,
                 'thread_id_hash', upper(encode(thread_id_hash, 'hex')),
                 'message_id', message_id,
                 'message_id_hash', upper(encode(message_id_hash, 'hex')),
                 'in_reply_to', in_reply_to,
                 'normalized_subject', normalized_subject,
                 'normalized_subject_hash', upper(encode(normalized_subject_hash, 'hex')),
                 'from_address', from_address,
                 'from_domain', from_domain,
                 'direction', direction,
                 'message_date', to_char(message_date, 'YYYY-MM-DD HH24:MI:SS')) ORDER BY id),
                 '[]')
             FROM brocess.email_thread_message",
        )
        .await,
        "email_thread_domain": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
                 'thread_id', thread_id,
                 'thread_id_hash', upper(encode(thread_id_hash, 'hex')),
                 'message_id_hash', upper(encode(message_id_hash, 'hex')),
                 'domain', domain,
                 'address', address,
                 'role', role,
                 'entry_hash', upper(encode(entry_hash, 'hex')),
                 'numseen', numseen) ORDER BY id), '[]')
             FROM brocess.email_thread_domain",
        )
        .await,
        "smtplog": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_array(
                 convert_from(source, 'UTF8'), convert_from(destination, 'UTF8'), numconnections)
                 ORDER BY source, destination), '[]')
             FROM brocess.smtplog",
        )
        .await,
    })
}

/// The same of a dump's `brocess_after`.
fn ace3_store(after: &serde_json::Value) -> serde_json::Value {
    let keep = |rows: &serde_json::Value, keys: &[&str]| -> Vec<serde_json::Value> {
        rows.as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                serde_json::Value::Object(
                    keys.iter()
                        .map(|k| ((*k).to_owned(), row[*k].clone()))
                        .collect(),
                )
            })
            .collect()
    };
    let mut smtplog: Vec<serde_json::Value> = after["smtplog"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| serde_json::json!([r[0], r[1], r[2]]))
        .collect();
    smtplog.sort_by_key(|r| r.to_string());
    serde_json::json!({
        "email_thread_message": keep(&after["email_thread_message"], &[
            "thread_id", "thread_id_hash", "message_id", "message_id_hash", "in_reply_to",
            "normalized_subject", "normalized_subject_hash", "from_address", "from_domain",
            "direction", "message_date",
        ]),
        "email_thread_domain": keep(&after["email_thread_domain"], &[
            "thread_id", "thread_id_hash", "message_id_hash", "domain", "address", "role",
            "entry_hash", "numseen",
        ]),
        "smtplog": smtplog,
    })
}

/// A read's earliest sighting as both stores have it: the seed's own time, or that the store wrote
/// the row while the runs went.
fn sighting(first_seen: &serde_json::Value) -> serde_json::Value {
    match first_seen.as_str() {
        Some("2026-10-01 08:00:00") => first_seen.clone(),
        Some(_) => serde_json::json!("<written>"),
        None => serde_json::Value::Null,
    }
}

fn sightings(established: &serde_json::Value) -> serde_json::Value {
    serde_json::Value::Array(
        established
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| {
                let mut d = d.clone();
                d["first_seen"] = sighting(&d["first_seen"]);
                d
            })
            .collect(),
    )
}

/// The email logger's thread dumps, replayed through the core: each email's
/// `email-thread-domains` read answers what ace3's reads answered, and the writes its end carries
/// leave brocess as ace3 left it, hashes and all, from the seed through the whole conversation.
/// Then a journaled email's recipients land in smtplog.
#[tokio::test]
async fn the_email_logger_s_read_and_writes_replay_ace3_s_thread_dumps() {
    let core = logger_core().await;
    let seed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(logger_fixture("seed.json")).expect("the seed reads"),
    )
    .expect("JSON");
    for row in seed["email_thread_domain"].as_array().expect("rows") {
        let hex = |key: &str| {
            row[key].as_str().map(|h| {
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
                    .collect::<Vec<u8>>()
            })
        };
        sqlx::query(
            "INSERT INTO brocess.email_thread_domain
                 (thread_id, thread_id_hash, message_id_hash, domain, address, role, entry_hash,
                  numseen, firstseendate)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamp)",
        )
        .bind(row["thread_id"].as_str())
        .bind(hex("thread_id_hash"))
        .bind(hex("message_id_hash"))
        .bind(row["domain"].as_str())
        .bind(row["address"].as_str())
        .bind(row["role"].as_str())
        .bind(hex("entry_hash"))
        .bind(row["numseen"].as_i64())
        .bind(row["firstseendate"].as_str())
        .execute(core.test_db.db().pool())
        .await
        .expect("seeds");
    }
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let mut runs: Vec<(String, std::path::PathBuf)> = [
        "01_thread_start",
        "02_reply",
        "03_lookalike_reply",
        "04_no_reply_headers",
        "05_calendar_response",
        "06_same_subject_elsewhere",
        "07_no_message_id",
    ]
    .iter()
    .map(|name| {
        (
            format!("email_logger/thread/{name}"),
            logger_fixture(&format!("{name}.email.rfc822")),
        )
    })
    .collect();
    let journaled = "ace3/email/o365_journaled_multi_rcpt.email.rfc822";
    runs.push((
        format!("email_logger/{journaled}"),
        ace_testkit::manifest_dir()
            .join("../../samples")
            .join(journaled),
    ));
    for (dump_name, path) in runs {
        let dump = ace_testkit::reference::Dump::load(&dump_name).expect("the dump reads");
        let (_, email) = email_root(&core, &path, "email_logger").await;
        let task = client
            .lease(&["email_logger".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let context = ace_mod_brocess::threads::ThreadContext::of(&email, &[]);
        let reads = dump.value["brocess_reads"].as_array().expect("reads");
        if let Some(established) = reads.iter().find_map(|r| r.get("established")) {
            let request = ace_sdk::reads::EmailThreadDomainsRequest {
                thread_id: context.thread_id.clone(),
                thread_method: context.thread_method.to_owned(),
                normalized_subject: context.normalized_subject.clone(),
                participant_domains: context.participant_domains(),
            };
            let answer = client
                .read(
                    task.id,
                    "email-thread-domains",
                    &serde_json::to_value(&request).expect("JSON"),
                    false,
                )
                .await
                .unwrap_or_else(|e| panic!("{dump_name}: {e}"));
            assert_eq!(
                sightings(&answer["established"]),
                sightings(established),
                "{dump_name}"
            );
            let count = reads
                .iter()
                .find_map(|r| r.get("thread_message_count"))
                .expect("a count");
            assert_eq!(&answer["thread_message_count"], count, "{dump_name}");
            assert_eq!(answer["truncated"], false);
        } else {
            assert!(
                context.record().is_none(),
                "{dump_name}: no read, no thread"
            );
        }
        let mut writes = Vec::new();
        if let Some(rows) = ace_mod_brocess::logger::smtplog_rows(&email.log_entry) {
            writes.push(ace_sdk::writes::WireWrite {
                write: "smtp-log".to_owned(),
                body: serde_json::to_value(rows).expect("JSON"),
            });
        }
        if let Some(record) = context.record() {
            writes.push(ace_sdk::writes::WireWrite {
                write: "email-thread".to_owned(),
                body: serde_json::to_value(record).expect("JSON"),
            });
        }
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "logged".to_owned(),
                    writes,
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{dump_name}: {e}"));
        let mut store = thread_store(&core).await;
        let mut ace3 = ace3_store(&dump.value["brocess_after"]);
        if dump_name.ends_with(journaled) {
            // its dump started from an empty brocess, so only its smtplog rows are its own
            ace3["email_thread_message"] = store["email_thread_message"].clone();
            ace3["email_thread_domain"] = store["email_thread_domain"].clone();
            assert!(!ace3["smtplog"].as_array().expect("rows").is_empty());
        } else {
            store["smtplog"] = ace3["smtplog"].clone();
        }
        assert_eq!(store, ace3, "{dump_name}");
    }
    // another email of the same thread, recorded again, changes nothing: ace3's ON DUPLICATE KEY
    // UPDATE id = id
    let before = thread_store(&core).await;
    let (_, email) = email_root(
        &core,
        &logger_fixture("02_reply.email.rfc822"),
        "email_logger",
    )
    .await;
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let record = ace_mod_brocess::threads::ThreadContext::of(&email, &[])
        .record()
        .expect("a thread");
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "logged".to_owned(),
                writes: vec![ace_sdk::writes::WireWrite {
                    write: "email-thread".to_owned(),
                    body: serde_json::to_value(record).expect("JSON"),
                }],
            },
        )
        .await
        .expect("ends");
    assert_eq!(thread_store(&core).await, before);
}

fn thread_request(email: &ace_results::types::email::EmailDetails) -> serde_json::Value {
    let context = ace_mod_brocess::threads::ThreadContext::of(email, &[]);
    serde_json::to_value(ace_sdk::reads::EmailThreadDomainsRequest {
        thread_id: context.thread_id.clone(),
        thread_method: context.thread_method.to_owned(),
        normalized_subject: context.normalized_subject.clone(),
        participant_domains: context.participant_domains(),
    })
    .expect("JSON")
}

/// `email-thread-domains`' refusals, a thread or subject no email in the root has (403), its bound
/// on the domains asked about (403) and on the rows read (truncated), and the replay route.
#[tokio::test]
async fn email_thread_domains_refuses_what_isn_t_the_root_s_thread_and_says_when_it_truncated() {
    let core = logger_core().await;
    let (_, email) = email_root(
        &core,
        &logger_fixture("02_reply.email.rfc822"),
        "email_logger",
    )
    .await;
    let (_, other) = email_root(
        &core,
        &logger_fixture("06_same_subject_elsewhere.email.rfc822"),
        "archive",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let ok = thread_request(&email);
    // a thread the root has, past the bound of rows read
    let thread_hash = ace_core::writes::hash("<inv-1@example.com>");
    sqlx::query(
        "INSERT INTO brocess.email_thread_domain
             (thread_id, thread_id_hash, domain, address, role, entry_hash)
         SELECT '<inv-1@example.com>', $1, 'example.com', 'a' || n || '@example.com', 'to',
                sha256(n::text::bytea)
         FROM generate_series(1, 10001) AS n",
    )
    .bind(&thread_hash)
    .execute(core.test_db.db().pool())
    .await
    .expect("fills the thread");
    let answer = client
        .read(task.id, "email-thread-domains", &ok, false)
        .await
        .expect("answers");
    assert_eq!(answer["truncated"], true);
    assert_eq!(answer["established"].as_array().map(Vec::len), Some(10_000));
    let admin =
        ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "w1").expect("a client");
    assert!(
        admin
            .read(task.id, "email-thread-domains", &ok, true)
            .await
            .is_ok()
    );
    let mut wrong_subject = ok.clone();
    wrong_subject["normalized_subject"] = serde_json::json!("another subject");
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread-domains", &wrong_subject, false)
                .await
        ),
        Some(403)
    );
    let mut too_many = ok.clone();
    too_many["participant_domains"] = serde_json::json!(
        (0..101)
            .map(|n| format!("d{n}.example"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread-domains", &too_many, false)
                .await
        ),
        Some(403)
    );
    assert_refusals(
        &core,
        task.id,
        "email-thread-domains",
        ok,
        thread_request(&other),
        archive_task.id,
    )
    .await;
}

/// A task's writes land with its end and only then: a write the module doesn't declare, one about
/// another email, one past its bound or one that doesn't read is refused and fails the task with
/// nothing written; a lost lease writes nothing; and a module's own write lands once.
#[tokio::test]
async fn a_task_s_writes_land_with_its_end_or_not_at_all() {
    let core = logger_core().await;
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let smtplog = |source: &str| serde_json::json!({"rows": [{"source": source, "destination": "x@example.org"}]});
    let write = |name: &str, body: serde_json::Value| ace_sdk::writes::WireWrite {
        write: name.to_owned(),
        body,
    };
    let rows = |core: &Core| {
        let pool = core.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM brocess.smtplog")
                .fetch_one(&pool)
                .await
                .expect("counts")
        }
    };
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let skipped = |writes| ace_sdk::wire::TaskEnd::Skipped {
        reason: "logged".to_owned(),
        writes,
    };
    let refusals = [
        // archive declares no write
        (
            "archive",
            vec![write("smtp-log", smtplog("a@example.com"))],
            403,
        ),
        (
            "email_logger",
            vec![write("no-such-write", serde_json::json!({}))],
            403,
        ),
        (
            "email_logger",
            vec![write("smtp-log", serde_json::json!({"rows": 5}))],
            400,
        ),
        (
            "email_logger",
            vec![write(
                "smtp-log",
                serde_json::json!({"rows": (0..1001).map(|n| serde_json::json!(
                    {"source": "a@example.com", "destination": format!("{n}@example.org")}
                )).collect::<Vec<_>>()}),
            )],
            403,
        ),
        (
            "email_logger",
            vec![
                write("smtp-log", smtplog("a@example.com")),
                write(
                    "email-thread",
                    serde_json::json!({
                        "thread_id": "<someone-else@example.com>",
                        "message_id": "<someone-else@example.com>",
                        "in_reply_to": null, "normalized_subject": null, "from_address": null,
                        "from_domain": null, "direction": null, "message_date": null,
                        "participants": [],
                    }),
                ),
            ],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let (root, _) = email_root(&core, &journaled, module).await;
        let task = client
            .lease(&[module.to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let refused = client.end(task.id, &skipped(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert_eq!(rows(&core).await, 0, "{module}: nothing written");
    }
    // a lease lost before the end writes nothing
    let (_, _) = email_root(&core, &journaled, "email_logger").await;
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let w2 = client.as_worker("w2");
    let lost = w2
        .end(
            task.id,
            &skipped(vec![write("smtp-log", smtplog("a@example.com"))]),
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(rows(&core).await, 0);
    // its own worker's end lands it, and the same pair again counts twice, as in ace3
    client
        .end(
            task.id,
            &skipped(vec![write(
                "smtp-log",
                serde_json::json!({"rows": [
                    {"source": "a@example.com", "destination": "x@example.org"},
                    {"source": "a@example.com", "destination": "x@example.org"},
                ]}),
            )]),
        )
        .await
        .expect("ends");
    let counted: (i64, f64) = sqlx::query_as(
        "SELECT numconnections, firstconnectdate FROM brocess.smtplog WHERE source = 'a@example.com'::bytea",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a row");
    assert_eq!(counted.0, 2);
    assert_eq!(
        counted.1.fract(),
        0.0,
        "whole seconds, as UNIX_TIMESTAMP(NOW())"
    );
    // a second end of the same task is refused, and writes nothing more
    let again = client
        .end(
            task.id,
            &skipped(vec![write("smtp-log", smtplog("a@example.com"))]),
        )
        .await;
    assert!(again.is_err());
    let count: i64 = sqlx::query_scalar(
        "SELECT numconnections FROM brocess.smtplog WHERE source = 'a@example.com'::bytea",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a row");
    assert_eq!(count, 2);
}

/// The email logger run as the lookups pool runs it, on an email whose thread an earlier one
/// started: its read goes through the pool's client, its writes land with its skip, and no result
/// is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_email_logger_runs_through_the_lease_api() {
    let core = logger_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_brocess::EmailLogger>::lookup(
                // no fluent-bit here: what goes to it is the reference test's
                Some(&serde_json::json!({"fluent_bit_logging_enabled": false})),
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    for name in ["01_thread_start", "02_reply"] {
        let (root, _) = email_root(
            &core,
            &logger_fixture(&format!("{name}.email.rfc822")),
            "email_logger",
        )
        .await;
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
            matches!(&end, ace_sdk::wire::TaskEnd::Skipped { writes, .. } if writes.len() == 1),
            "{end:?}"
        );
        let (state, _) = common::task_of(&core, root, "email_logger").await;
        assert_eq!(state, "done");
        let results: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM analysis.results WHERE root_id = $1 AND module = 'email_logger'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
        assert_eq!(results, 0);
    }
    let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM brocess.email_thread_message")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(messages, 2);
}

// ---- email_thread_analyzer: the email-thread read ----

fn unhex(value: &serde_json::Value) -> Option<Vec<u8>> {
    let h = value.as_str()?;
    Some(
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
            .collect(),
    )
}

/// brocess's thread store as a dump's brocess has it, rows in order, times and all.
async fn seed_thread_store(core: &Core, store: &serde_json::Value) {
    let pool = core.test_db.db().pool();
    for m in store["email_thread_message"].as_array().expect("rows") {
        sqlx::query(
            "INSERT INTO brocess.email_thread_message
                 (insert_date, thread_id, thread_id_hash, message_id, message_id_hash, in_reply_to,
                  normalized_subject, normalized_subject_hash, from_address, from_domain,
                  direction, message_date)
             VALUES ($1::timestamp, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamp)",
        )
        .bind(m["insert_date"].as_str())
        .bind(m["thread_id"].as_str())
        .bind(unhex(&m["thread_id_hash"]))
        .bind(m["message_id"].as_str())
        .bind(unhex(&m["message_id_hash"]))
        .bind(m["in_reply_to"].as_str())
        .bind(m["normalized_subject"].as_str())
        .bind(unhex(&m["normalized_subject_hash"]))
        .bind(m["from_address"].as_str())
        .bind(m["from_domain"].as_str())
        .bind(m["direction"].as_i64().map(|d| d as i16))
        .bind(m["message_date"].as_str())
        .execute(pool)
        .await
        .expect("seeds a message");
    }
    for d in store["email_thread_domain"].as_array().expect("rows") {
        sqlx::query(
            "INSERT INTO brocess.email_thread_domain
                 (thread_id, thread_id_hash, message_id_hash, domain, address, role, entry_hash,
                  numseen, firstseendate)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamp)",
        )
        .bind(d["thread_id"].as_str())
        .bind(unhex(&d["thread_id_hash"]))
        .bind(unhex(&d["message_id_hash"]))
        .bind(d["domain"].as_str())
        .bind(d["address"].as_str())
        .bind(d["role"].as_str())
        .bind(unhex(&d["entry_hash"]))
        .bind(d["numseen"].as_i64())
        .bind(d["firstseendate"].as_str())
        .execute(pool)
        .await
        .expect("seeds a participant");
    }
}

/// Participants in the order ace3's `Conversation` keeps them, which the dumps record: those tied to
/// no message, then each message's, in the order the first of each was read.
fn as_ace3_keeps_them(participants: &serde_json::Value) -> serde_json::Value {
    let rows = participants.as_array().cloned().unwrap_or_default();
    let mut order: Vec<serde_json::Value> = Vec::new();
    for row in &rows {
        if !row["message_id_hex"].is_null() && !order.contains(&row["message_id_hex"]) {
            order.push(row["message_id_hex"].clone());
        }
    }
    let unattributed = rows
        .iter()
        .filter(|r| r["message_id_hex"].is_null())
        .cloned();
    let attributed = order.iter().flat_map(|hex| {
        rows.iter()
            .filter(move |r| &r["message_id_hex"] == hex)
            .cloned()
    });
    serde_json::Value::Array(unattributed.chain(attributed).collect())
}

/// A core whose pools run the thread module and archive, which declares no read.
async fn thread_core() -> Core {
    let modules = ["email_thread_analyzer", "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::thread::MANIFEST,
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
            config
        },
    )
    .await
}

/// `email-thread` over the brocess the logger's thread runs left: for each of the thread module's
/// dumps, the core answers what ace3's `get_conversation` answered, with the dump's caps.
#[tokio::test]
async fn email_thread_answers_what_ace3_s_get_conversation_did() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let dumps = ace_testkit::reference::Dump::all("email_thread_analyzer").expect("the dumps");
    let values: Vec<String> = dumps
        .iter()
        .map(|d| {
            d.value["input"]["observable"]["value"]
                .as_str()
                .expect("a value")
                .to_owned()
        })
        .collect();
    let value_refs: Vec<&str> = values.iter().map(String::as_str).collect();
    root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &value_refs,
        "email_thread_analyzer",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    for (dump, value) in dumps.iter().zip(&values) {
        let name = dump.short_name();
        let (max_messages, max_threads) = if name.ends_with(".capped") {
            (2, 1)
        } else {
            (50, 50)
        };
        let answer = client
            .read(
                task.id,
                "email-thread",
                &serde_json::json!({
                    "subject": {"type": "message_id", "value": value},
                    "max_messages": max_messages, "max_threads": max_threads,
                }),
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let ace3 = dump.value["brocess_reads"]
            .as_array()
            .and_then(|reads| reads.iter().find_map(|r| r.get("conversation")))
            .expect("ace3 read it");
        let mut ace_rs = answer["conversation"].clone();
        if let Some(participants) = ace_rs.get_mut("participants") {
            *participants = as_ace3_keeps_them(participants);
        }
        assert_eq!(&ace_rs, ace3, "{name}");
    }
}

/// `email-thread`'s refusals, a subject that isn't a message_id (403), its caps, and the cut it
/// says it made of the rows the roles come from.
#[tokio::test]
async fn email_thread_refuses_the_rest_and_says_when_it_cut_the_roles() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let kind = ace_results::ObservableKind::MessageId;
    root_of(
        &core,
        kind,
        &["<inv-4@example.com>"],
        "email_thread_analyzer",
    )
    .await;
    let elsewhere = root_of(&core, kind, &["<inv-1@example.com>"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    let ok = serde_json::json!({"max_messages": 100000, "max_threads": 100000});
    let answer = client
        .read(task.id, "email-thread", &ok, false)
        .await
        .expect("caps past 500 are cut to it");
    assert_eq!(answer["conversation"]["roles_truncated"], false);
    // a same-subject thread past the bound of rows read
    sqlx::query(
        "INSERT INTO brocess.email_thread_domain
             (thread_id, thread_id_hash, domain, address, role, entry_hash)
         SELECT '<inv-4@example.com>', $1, 'example.com', 'a' || n || '@example.com', 'to',
                sha256(n::text::bytea)
         FROM generate_series(1, 10001) AS n",
    )
    .bind(ace_core::writes::hash("<inv-4@example.com>"))
    .execute(core.test_db.db().pool())
    .await
    .expect("fills the thread");
    let answer = client
        .read(task.id, "email-thread", &ok, false)
        .await
        .expect("answers");
    assert_eq!(answer["conversation"]["roles_truncated"], true);
    let not_a_message_id = serde_json::json!({
        "subject": {"type": "fqdn", "value": "example.com"}, "max_messages": 1, "max_threads": 1,
    });
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread", &not_a_message_id, false)
                .await
        ),
        Some(403)
    );
    let never = client
        .read(
            task.id,
            "email-thread",
            &serde_json::json!({"max_messages": 1, "max_threads": 1}),
            false,
        )
        .await
        .expect("answers");
    assert!(never["conversation"].is_object());
    assert_refusals(
        &core,
        task.id,
        "email-thread",
        ok,
        serde_json::json!({"subject": {"type": "message_id", "value": "<inv-1@example.com>"},
                           "max_messages": 1, "max_threads": 1}),
        archive_task.id,
    )
    .await;
}

/// The thread module run as the lookups pool runs it: its read goes through the pool's client and
/// its result lands; a message never recorded gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_thread_module_reads_its_conversation_through_the_lease_api() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_brocess::EmailThreadAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    for (value, stored) in [("<inv-3@examp1e.com>", 1), ("<never@example.com>", 0)] {
        let root = root_of(
            &core,
            ace_results::ObservableKind::MessageId,
            &[value],
            "email_thread_analyzer",
        )
        .await;
        let task = client
            .lease(&[], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        ace_pool::run::run_in_process(
            &client,
            &modules,
            task,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("runs");
        let results: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM analysis.results
             WHERE root_id = $1 AND module = 'email_thread_analyzer'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
        assert_eq!(results, stored, "{value}");
    }
}

/// A lookup that asks the thread store which of its own message id and two others it holds, and
/// fails with the answer, so a test reads what reached it through the pool's client.
mod recorded {
    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::reads::{Read, ReadKind, RecordedMessageIds, RecordedMessageIdsRequest};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    pub struct AsksTheStore;

    impl Module for AsksTheStore {
        const NAME: &'static str = "test_recorded_message_ids";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::MessageId];
        const READS: &'static [Read] = &[RecordedMessageIds::READ];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(AsksTheStore)
        }
    }

    impl Lookup for AsksTheStore {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            let answer = ctx
                .read::<RecordedMessageIds>(&RecordedMessageIdsRequest {
                    message_ids: vec![
                        ctx.observable().value.clone(),
                        "never@example.com".to_owned(),
                        String::new(),
                    ],
                })
                .await?;
            Err(ModuleError::other(format!(
                "recorded: {}",
                answer.recorded.join(" ")
            )))
        }
    }
}

/// Two messages in the thread store, in threads of their own.
async fn seed_recorded_messages(core: &Core) {
    sqlx::query(
        "INSERT INTO brocess.email_thread_message
             (thread_id, thread_id_hash, message_id, message_id_hash)
         SELECT id, sha256(convert_to(id, 'UTF8')), id, sha256(convert_to(id, 'UTF8'))
         FROM unnest(ARRAY['<scanned@example.com>', '<other@example.org>']) AS id",
    )
    .execute(core.test_db.db().pool())
    .await
    .expect("seeds the store");
    // the same message recorded in a second thread is one answer
    sqlx::query(
        "INSERT INTO brocess.email_thread_message
             (thread_id, thread_id_hash, message_id, message_id_hash)
         VALUES ('<parent@example.com>', sha256(convert_to('<parent@example.com>', 'UTF8')),
                 '<scanned@example.com>', sha256(convert_to('<scanned@example.com>', 'UTF8')))",
    )
    .execute(core.test_db.db().pool())
    .await
    .expect("seeds the second thread");
}

/// `recorded-message-ids` (PLAN.md decision 29), ace3's `get_recorded_message_ids`: which of the
/// ids the store holds in any thread, normalized as the logger records them, each once; an empty
/// id is dropped; past 500 ids, or for a task whose observable isn't a message_id, it refuses
/// (403); and the rest of the contract's refusals.
#[tokio::test]
async fn recorded_message_ids_answers_what_the_store_holds_and_refuses_the_rest() {
    let modules = ["test_recorded_message_ids", "archive"];
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<recorded::AsksTheStore>(),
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
            config
        },
    )
    .await;
    seed_recorded_messages(&core).await;
    let kind = ace_results::ObservableKind::MessageId;
    root_of(
        &core,
        kind,
        &["<anchor@example.com>"],
        "test_recorded_message_ids",
    )
    .await;
    root_of(&core, kind, &["<elsewhere@example.com>"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, "test_recorded_message_ids").await;
    let archive_task = lease_one(&client, "archive").await;

    let asked = serde_json::json!({"message_ids": [
        "scanned@example.com", " <other@example.org> ", "<never@example.com>", "",
        "<scanned@example.com>",
    ]});
    let answer = client
        .read(task.id, "recorded-message-ids", &asked, false)
        .await
        .expect("answers");
    assert_eq!(
        answer,
        serde_json::json!({"recorded": ["<other@example.org>", "<scanned@example.com>"]})
    );
    let none = client
        .read(
            task.id,
            "recorded-message-ids",
            &serde_json::json!({"message_ids": []}),
            false,
        )
        .await
        .expect("answers");
    assert_eq!(none, serde_json::json!({"recorded": []}));
    let at_the_bound: Vec<String> = (0..500).map(|n| format!("<{n}@example.com>")).collect();
    assert!(
        client
            .read(
                task.id,
                "recorded-message-ids",
                &serde_json::json!({"message_ids": at_the_bound}),
                false,
            )
            .await
            .is_ok()
    );
    let past_the_bound: Vec<String> = (0..501).map(|n| format!("<{n}@example.com>")).collect();
    assert_refusals(
        &core,
        task.id,
        "recorded-message-ids",
        asked,
        serde_json::json!({"message_ids": past_the_bound}),
        archive_task.id,
    )
    .await;
}

/// The read refuses a task whose observable isn't a message_id, and the module that declares it
/// gets its answer through the pool's client, as the lookups pool runs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_message_ids_reaches_a_module_through_the_lease_api() {
    let names = ["test_recorded_message_ids"];
    let core = Core::start(
        vec![ace_sdk::Manifest::lookup::<recorded::AsksTheStore>()],
        &names,
        Duration::from_secs(30),
    )
    .await;
    seed_recorded_messages(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    // a task of the module on what isn't a message_id, which only a hand-made queue holds
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_recorded_message_ids",
    )
    .await;
    let task = lease_one(&client, "test_recorded_message_ids").await;
    assert_eq!(
        status(
            &client
                .read(
                    task.id,
                    "recorded-message-ids",
                    &serde_json::json!({"message_ids": ["<scanned@example.com>"]}),
                    false,
                )
                .await
        ),
        Some(403)
    );
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<recorded::AsksTheStore>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["scanned@example.com"],
        "test_recorded_message_ids",
    )
    .await;
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    let (state, error) = common::task_of(&core, root, "test_recorded_message_ids").await;
    assert_eq!(state, "failed");
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("recorded: <scanned@example.com>") && !e.contains("never")),
        "{error:?}"
    );
}

/// `email-thread` says the root's email is still to be recorded while a module that writes
/// `email-thread` has a task in the root that hasn't finished, and not once it has.
#[tokio::test]
async fn email_thread_says_while_the_root_s_email_is_still_to_be_recorded() {
    let modules = ["email_thread_analyzer", "email_logger"];
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::thread::MANIFEST,
            ace_mod_brocess::logger::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |config| config,
    )
    .await;
    let (root, _) = email_root(
        &core,
        &logger_fixture("01_thread_start.email.rfc822"),
        "email_logger",
    )
    .await;
    {
        let db = core.test_db.db();
        let mut tx = db.begin().await.expect("begins");
        let id = ace_core::tree::upsert_observable(
            &mut tx,
            root,
            &ace_results::NewObservable::new(
                ace_results::ObservableKind::MessageId,
                "<inv-1@example.com>",
            ),
        )
        .await
        .expect("adds")
        .id;
        ace_core::queue::enqueue(&mut tx, root, id, "email_thread_analyzer")
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    }
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let thread = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let request = serde_json::json!({"max_messages": 50, "max_threads": 50});
    let answer = client
        .read(thread.id, "email-thread", &request, false)
        .await
        .expect("answers");
    assert_eq!(answer["recording"], true);
    let logger = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    client
        .end(
            logger.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "logged".to_owned(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    let answer = client
        .read(thread.id, "email-thread", &request, false)
        .await
        .expect("answers");
    assert_eq!(answer["recording"], false);
}

// ---- the email archive: archived-email and email-archive (PLAN.md 7.5 batch 9) ----

fn archive_fixture(name: &str) -> std::path::PathBuf {
    ace_testkit::manifest_dir()
        .join("../../tools/ace3/dumps/fixtures/email_archive")
        .join(name)
}

/// The test-only key ace3's archive dumps were sealed with.
fn archive_key() -> ace_core::email_archive::ArchiveKey {
    let hex = std::fs::read_to_string(archive_fixture("key")).expect("the key reads");
    ace_core::email_archive::ArchiveKey::from_hex(&hex).expect("a key")
}

const ARCHIVE_MODULES: [&str; 3] = ["message_id_analyzer_v2", "email_archiver", "archive"];

/// A core whose pools run the archive's modules and archive, with the archive's key, or none.
async fn archive_core(key: bool) -> Core {
    let mut archive = ace_core::email_archive::ArchiveConfig::default();
    if key {
        archive = archive.with_key(archive_key());
    }
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_emailarchive::message_id::MANIFEST,
            ace_mod_emailarchive::archiver::MANIFEST,
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &ARCHIVE_MODULES,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                ARCHIVE_MODULES.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config.archive(archive)
        },
    )
    .await
}

fn email_archive(core: &Core) -> ace_core::email_archive::EmailArchive {
    ace_core::email_archive::EmailArchive::new(
        core.test_db.db().clone(),
        core.bucket.clone(),
        ace_core::email_archive::ArchiveConfig::default().with_key(archive_key()),
    )
}

/// The archive ace3's Message-ID dumps read: fixtures/email_archive/store.json, each email archived at
/// its insert_date, and missing-object's object gone from the bucket's index.
async fn seed_archive_store(core: &Core) {
    let store: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(archive_fixture("store.json")).expect("reads"),
    )
    .expect("JSON");
    let archive = email_archive(core);
    for email in store["emails"].as_array().expect("emails") {
        let bytes =
            std::fs::read(archive_fixture(email["file"].as_str().expect("a file"))).expect("reads");
        let insert_date = chrono::NaiveDateTime::parse_from_str(
            email["insert_date"].as_str().expect("a date"),
            "%Y-%m-%d %H:%M:%S",
        )
        .expect("a date");
        let (_, object) = archive
            .seed(&ace_core::email_archive::Seed {
                email: &bytes,
                message_id: email["message_id"].as_str().expect("an id"),
                insert_date,
            })
            .await
            .expect("archives");
        if email["delete_file"] == true {
            sqlx::query("DELETE FROM store.objects WHERE pool = 'email_archive' AND sha256 = $1")
                .bind(object.to_hex())
                .execute(core.test_db.db().pool())
                .await
                .expect("loses the object");
        }
    }
}

/// Leases the next task of `module`, which is on the root just made.
pub(crate) async fn lease_one(
    client: &ace_pool::client::LeaseClient,
    module: &str,
) -> ace_sdk::wire::LeasedTask {
    client
        .lease(&[module.to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task")
}

/// `archived-email` answers each Message-ID ace3's dumps asked about as ace3's archive did: the newer
/// of two archives, the plaintext in the root's files held by the root, and nothing for an object
/// gone or one never archived, as ace3's `find_archived_email`; and it answers only the task's own
/// Message-ID.
#[tokio::test]
async fn archived_email_answers_as_ace3_s_archive_did_and_refuses_the_rest() {
    let core = archive_core(true).await;
    seed_archive_store(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let kind = ace_results::ObservableKind::MessageId;
    let dumps =
        ace_testkit::reference::Dump::all("message_id_analyzer_v2").expect("the dumps read");
    assert_eq!(dumps.len(), 6);
    for dump in dumps {
        let value = dump.value["input"]["observable"]["value"]
            .as_str()
            .expect("a value");
        let root = root_of(&core, kind, &[value], "message_id_analyzer_v2").await;
        let task = lease_one(&client, "message_id_analyzer_v2").await;
        let answer = client
            .read(task.id, "archived-email", &serde_json::json!({}), false)
            .await
            .expect("answers");
        match dump.analysis("MessageIDAnalysisV2") {
            Some(ace3) => {
                let file = &ace3["observables"][0];
                assert_eq!(answer["email"]["sha256"], file["value"], "{value}");
                assert_eq!(answer["email"]["size"], file["size"], "{value}");
                let held: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM store.holds WHERE pool = 'alert_files'
                                    AND sha256 = $1 AND holder_kind = 'root' AND holder_id = $2)",
                )
                .bind(answer["email"]["sha256"].as_str())
                .bind(root.to_string())
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("reads");
                assert!(held, "{value}: the root holds the email");
            }
            None if value.contains("empty") => assert_eq!(answer["email"]["size"], 0, "{value}"),
            None => assert_eq!(
                answer,
                serde_json::json!({"email": null, "error": null}),
                "{value}"
            ),
        }
    }
    root_of(
        &core,
        kind,
        &["<archived-1@example.com>", "<archived-2@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    let task = lease_one(&client, "message_id_analyzer_v2").await;
    let sibling =
        serde_json::json!({"subject": {"type": "message_id", "value": "<archived-2@example.com>"}});
    assert_eq!(
        status(
            &client
                .read(task.id, "archived-email", &sibling, false)
                .await
        ),
        Some(403)
    );
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["x.example.com"],
        "archive",
    )
    .await;
    let archive_task = lease_one(&client, "archive").await;
    assert_refusals(
        &core,
        task.id,
        "archived-email",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "message_id", "value": "<elsewhere@example.com>"}}),
        archive_task.id,
    )
    .await;
}

/// A root holding the fixture `name` at the path `name`, with a task of `module` on it.
async fn file_root(core: &Core, path: &std::path::Path, name: &str, module: &str) -> uuid::Uuid {
    use ace_core::tree;
    let db = core.test_db.db();
    let root = tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let sha256 = core
        .bucket
        .put_file(
            ALERT_FILES,
            path,
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the file")
        .object
        .sha256;
    let mut tx = db.begin().await.expect("begins");
    let observable =
        ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex());
    let id = tree::upsert_observable(&mut tx, root.id, &observable)
        .await
        .expect("adds")
        .id;
    tree::add_file(&mut tx, root.id, id, name, &[])
        .await
        .expect("records the file");
    ace_core::queue::enqueue(&mut tx, root.id, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    root.id
}

/// The Message-ID module runs as the lookups pool runs it: it adds the email the core put in the root,
/// with no upload, and its result lands; a result that adds a file no read put there, or from a
/// module that declares no such read, is refused as a missing upload is (400).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_archive_readers_add_the_email_the_core_opened() {
    let core = archive_core(true).await;
    seed_archive_store(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_emailarchive::MessageIdAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let pulled = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["<archived-2@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    {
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
    }
    let plain = |name: &str| {
        Sha256(sha2::Sha256::digest(std::fs::read(archive_fixture(name)).expect("reads")).into())
            .to_hex()
    };
    for (root, module, sha256, path) in [(
        pulled,
        "message_id_analyzer_v2",
        plain("archived_2_resent.email.rfc822"),
        ace_mod_emailarchive::message_id::file_name("<archived-2@example.com>"),
    )] {
        // the email it added gets a task of its own
        let first: String = sqlx::query_scalar(
            "SELECT state::text FROM queue.tasks WHERE root_id = $1 AND module = $2 ORDER BY id LIMIT 1",
        )
        .bind(root)
        .bind(module)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the task");
        assert_eq!(first, "done", "{module}");
        let (value, file_path, tags): (String, String, Vec<String>) = sqlx::query_as(
            "SELECT o.value, f.path, o.tags FROM analysis.observables o
             JOIN analysis.files f ON f.root_id = o.root_id AND f.observable_id = o.id
             WHERE o.root_id = $1 AND o.type = 'file' AND f.path = $2",
        )
        .bind(root)
        .bind(&path)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the added email");
        assert_eq!((value, file_path), (sha256, path), "{module}");
        assert_eq!(tags, ["decrypted_email"], "{module}");
    }

    // a result naming a file nobody uploaded and the root doesn't hold is refused, and its task fails
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["<forged@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    let task = lease_one(&client, "message_id_analyzer_v2").await;
    assert_eq!(task.root, root);
    let forged = Sha256(sha2::Sha256::digest(b"never put anywhere").into());
    let mut result = ace_results::ResultEnvelope::new(
        ace_results::types::email_archive::MessageIdAnalysis::default(),
    );
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("forged.rfc822").expect("a path"),
        forged,
        18,
    ));
    let raw = result.to_raw().expect("JSON");
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: raw,
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    // as for any upload that's missing: it could still be put right, so nothing lands and the task
    // stays the worker's
    let (state, _) = common::task_of(&core, root, "message_id_analyzer_v2").await;
    assert_eq!(state, "running");
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(files, 0);

    // nor may a module that declares no read putting a file there name one, even one its root holds
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["y.example.com"],
        "email_archiver",
    )
    .await;
    let held = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"a file the root holds",
            Some(&ace_core::bucket::Hold::root(root)),
        )
        .await
        .expect("puts")
        .object;
    let task = lease_one(&client, "email_archiver").await;
    assert_eq!(task.root, root);
    let mut result = ace_results::ResultEnvelope::new(
        ace_results::types::email_archive::EmailArchiveResults::default(),
    );
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("held.txt").expect("a path"),
        held.sha256,
        held.size,
    ));
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result.to_raw().expect("JSON"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    let (state, _) = common::task_of(&core, root, "email_archiver").await;
    assert_eq!(state, "running");
    let results: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.results WHERE root_id = $1")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts");
    assert_eq!(results, 0);
}

/// The archive's row for an email, by its sha256, as ace3's dumps write `archived_messages`: the
/// Message-ID's hash in upper-case hex and the email's digest in lower-case. Two samples with the same
/// bytes and Message-ID archived in the same second are one row, as ace3's `INSERT IGNORE` makes them.
async fn archive_row(core: &Core, email: &str) -> (i64, serde_json::Value) {
    let (archive_id, message_id_hash, hash): (i64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT archive_id, message_id_hash, hash FROM email_archive.archive
         WHERE encode(hash, 'hex') = $1 ORDER BY archive_id DESC LIMIT 1",
    )
    .bind(email)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the row");
    let upper = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
    (
        archive_id,
        serde_json::json!([{
            "message_id_hash": upper(&message_id_hash),
            "digest": hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        }]),
    )
}

/// The same rows from ace3's dump.
fn ace3_archive_rows(dump: &ace_testkit::reference::Dump) -> serde_json::Value {
    dump.value["email_archive_after"]["archived_messages"]
        .as_array()
        .expect("rows")
        .iter()
        .map(
            |m| serde_json::json!({"message_id_hash": m["message_id_hash"], "digest": m["digest"]}),
        )
        .collect()
}

/// The archiver run as the lookups pool runs it, on each email ace3 archived: its write lands with its
/// result, the email is sealed in the archive's pool held by its row, and the row is ace3's: the
/// Message-ID to the email.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_archiver_s_write_lands_ace3_s_rows() {
    let core = archive_core(true).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_emailarchive::EmailArchiver>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let samples = ace_testkit::manifest_dir().join("../../samples");
    let mut archived = 0;
    for dump in ace_testkit::reference::Dump::all("email_archiver").expect("the dumps read") {
        if dump.analysis("EmailArchiveResults").is_none() || dump.short_name().starts_with("local/")
        {
            continue;
        }
        archived += 1;
        let path = samples.join(dump.short_name());
        let (root, _) = email_root(&core, &path, "email_archiver").await;
        let email =
            Sha256(sha2::Sha256::digest(std::fs::read(&path).expect("reads")).into()).to_hex();
        let task = lease_one(&client, "email_archiver").await;
        let end = ace_pool::run::run_in_process(
            &client,
            &modules,
            task,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("runs");
        assert!(
            matches!(&end, ace_sdk::wire::TaskEnd::Done { writes, .. } if writes.len() == 1),
            "{end:?}"
        );
        // the root's analysis is done once the tasks the result made eligible end, which this pool
        // doesn't run
        while let Some(task) = client.lease(&[], Duration::ZERO).await.expect("leases") {
            assert_ne!(task.module, "email_archiver");
            client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Skipped {
                        reason: "not here".into(),
                        writes: Vec::new(),
                    },
                )
                .await
                .expect("ends");
        }
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'email_archiver'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the result");
        assert_eq!(details["hash"], email.as_str());
        assert_eq!(
            details,
            dump.analysis("EmailArchiveResults").expect("ace3's")["details"],
            "{}",
            dump.name
        );
        let (archive_id, rows) = archive_row(&core, &email).await;
        assert_eq!(rows, ace3_archive_rows(&dump), "{}", dump.name);
        let (object, holds): (String, i64) = sqlx::query_as(
            "SELECT a.object_sha256, (SELECT count(*) FROM store.holds h WHERE h.pool = 'email_archive'
                 AND h.sha256 = a.object_sha256 AND h.holder_kind = 'email_archive'
                 AND h.holder_id = a.archive_id::text AND h.expires_at > now() + interval '30 days')
             FROM email_archive.archive a WHERE a.archive_id = $1",
        )
        .bind(archive_id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the row");
        assert_eq!(holds, 1, "the row holds its object past retention");
        let sealed = core
            .bucket
            .get("email_archive", &object.parse().expect("a sha256"))
            .await
            .expect("in the bucket");
        let sealed = std::fs::read(&sealed.path).expect("reads");
        assert!(
            sealed.starts_with(b"ACE-GCM\x01"),
            "sealed in ace3's v1 layout"
        );
        assert_eq!(
            ace_core::email_archive::open(&archive_key(), &sealed).expect("opens"),
            std::fs::read(&path).expect("reads")
        );
    }
    assert!(archived >= 10, "{archived}");
}

/// The archive write is refused, failing its task and writing nothing, from a module that doesn't
/// declare it, with a body that doesn't read (a field it hasn't, as the recipients it once had),
/// about another Message-ID, twice in one end, or to a core with no key; and a lease lost before the
/// end writes nothing.
#[tokio::test]
async fn the_archive_write_is_refused_unless_it_s_the_task_s_own_email() {
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let write = |body: serde_json::Value| ace_sdk::writes::WireWrite {
        write: "email-archive".to_owned(),
        body,
    };
    let own = |message_id: &str| write(serde_json::json!({ "message_id": message_id }));
    let result = || {
        ace_results::ResultEnvelope::new(
            ace_results::types::email_archive::EmailArchiveResults::default(),
        )
        .to_raw()
        .expect("JSON")
    };
    let rows = |core: &Core| {
        let pool = core.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM email_archive.archive")
                .fetch_one(&pool)
                .await
                .expect("counts")
        }
    };
    let core = archive_core(true).await;
    let (_, email) = email_root(&core, &journaled, "archive").await;
    let mine = email.message_id.clone().expect("a Message-ID");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let refusals = [
        ("archive", vec![own(&mine)], 403),
        (
            "email_archiver",
            vec![write(serde_json::json!({"message_id": 5}))],
            400,
        ),
        (
            "email_archiver",
            vec![write(
                serde_json::json!({"message_id": mine, "recipients": ["r@example.com"]}),
            )],
            400,
        ),
        (
            "email_archiver",
            vec![own("<someone-else@example.com>")],
            403,
        ),
        ("email_archiver", vec![own(&mine), own(&mine)], 403),
    ];
    let mut first = true;
    for (module, writes, expected) in refusals {
        let root = if first {
            first = false;
            let task = client
                .lease(&[module.to_owned()], Duration::ZERO)
                .await
                .expect("leases")
                .expect("a task");
            let refused = client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Done {
                        result: result(),
                        writes,
                        probes: Default::default(),
                        keep: true,
                        keep_for_seconds: None,
                    },
                )
                .await;
            assert!(
                matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
                "{module}: {refused:?}"
            );
            task.root
        } else {
            let (root, _) = email_root(&core, &journaled, module).await;
            let task = client
                .lease(&[module.to_owned()], Duration::ZERO)
                .await
                .expect("leases")
                .expect("a task");
            let refused = client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Done {
                        result: result(),
                        writes,
                        probes: Default::default(),
                        keep: true,
                        keep_for_seconds: None,
                    },
                )
                .await;
            assert!(
                matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
                "{module}: {refused:?}"
            );
            root
        };
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert_eq!(rows(&core).await, 0, "{module}: nothing written");
    }
    // a lease lost before the end writes nothing; its own worker's end lands it
    email_root(&core, &journaled, "email_archiver").await;
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let lost = client
        .as_worker("w2")
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(rows(&core).await, 0);
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await
        .expect("lands");
    assert_eq!(rows(&core).await, 1);

    // a core with no key can't archive, and the task fails saying so
    let keyless = archive_core(false).await;
    let (root, _) = email_root(&keyless, &journaled, "email_archiver").await;
    let client =
        ace_pool::client::LeaseClient::new(&keyless.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    let (state, error) = common::task_of(&keyless, root, "email_archiver").await;
    assert_eq!(state, "failed");
    assert!(error.expect("why").contains("no encryption key"));
    assert_eq!(rows(&keyless).await, 0);
}

/// An `email-archive` write lands its archive row and bucket upload before `Api::land` takes
/// `analysis.roots FOR NO KEY UPDATE`, so S3 I/O and `store.objects` locking never hold the root
/// lock across concurrent task endings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_email_archive_landing_uploads_before_locking_the_root() {
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let core = archive_core(true).await;
    let (root, email) = email_root(&core, &journaled, "email_archiver").await;
    let mine = email.message_id.clone().expect("a Message-ID");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");

    let db = core.test_db.db();
    let mut holder = db.begin().await.expect("begins holder");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR NO KEY UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("locks root");

    let end = tokio::spawn(async move {
        let result = ace_results::ResultEnvelope::new(
            ace_results::types::email_archive::EmailArchiveResults::default(),
        )
        .to_raw()
        .expect("JSON");
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Done {
                    result,
                    writes: vec![ace_sdk::writes::WireWrite {
                        write: "email-archive".to_owned(),
                        body: serde_json::json!({ "message_id": mine }),
                    }],
                    probes: Default::default(),
                    keep: true,
                    keep_for_seconds: None,
                },
            )
            .await
    });

    until_sessions_wait(db, 1, "email_archiver landing").await;

    // While the landing is blocked on `analysis.roots FOR NO KEY UPDATE`, check whether it has
    // already written to `email_archive.archive` and `store.objects` before taking the root lock.
    let (archive_locked, objects_locked): (bool, bool) = sqlx::query_as(
        "SELECT
             EXISTS (
                 SELECT 1
                 FROM pg_locks wait_l
                 JOIN pg_stat_activity a ON a.pid = wait_l.pid
                 JOIN pg_locks held_l ON held_l.pid = wait_l.pid
                 JOIN pg_class c ON c.oid = held_l.relation
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE a.datname = current_database()
                   AND NOT wait_l.granted
                   AND held_l.granted
                   AND held_l.mode = 'RowExclusiveLock'
                   AND n.nspname = 'email_archive'
                   AND c.relname = 'archive'
             ),
             EXISTS (
                 SELECT 1
                 FROM pg_locks wait_l
                 JOIN pg_stat_activity a ON a.pid = wait_l.pid
                 JOIN pg_locks held_l ON held_l.pid = wait_l.pid
                 JOIN pg_class c ON c.oid = held_l.relation
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE a.datname = current_database()
                   AND NOT wait_l.granted
                   AND held_l.granted
                   AND held_l.mode = 'RowExclusiveLock'
                   AND n.nspname = 'store'
                   AND c.relname = 'objects'
             )",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads pg_locks for blocked landing");

    holder.rollback().await.expect("releases root lock");
    // hang guard: releasing the root lock lets the landing finish right away; this only stops a
    // lost wake hanging the test
    let landed = tokio::time::timeout(Duration::from_secs(60), end)
        .await
        .expect("landing finishes after root lock releases")
        .expect("landing task does not panic");
    assert!(landed.is_ok(), "landing failed: {landed:?}");
    assert_eq!(
        (archive_locked, objects_locked),
        (true, true),
        "expected email_archive.archive and store.objects writes to run before locking analysis.roots"
    );

    let archived: i64 = sqlx::query_scalar("SELECT count(*) FROM email_archive.archive")
        .fetch_one(db.pool())
        .await
        .expect("counts archive rows");
    assert_eq!(archived, 1);
    let (state, _) = common::task_of(&core, root, "email_archiver").await;
    assert_eq!(state, "done");
}

// ---- PLAN.md 7.5 batch 13: files a result stores for its root, which another module adds ----

const PCAP_MODULES: [&str; 3] = ["pcap_analyzer", "pcap_files", "pcap_dns"];

/// pcap_analyzer stores the objects and certificates it carves for the root without adding them
/// (`ResultEnvelope::stored`), and pcap_files adds them with no upload, which the core takes from a
/// module that declares `Module::ADDS_STORED_FILES` when the root holds the file, giving it the
/// bucket's size; a module that doesn't declare it, or a file the root doesn't hold, is refused as a
/// missing upload is (400), and nothing lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pcap_files_adds_what_pcap_analyzer_stored() {
    let core = Core::start(
        vec![
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapAnalyzer>(),
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapFiles>(),
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapDns>(),
        ],
        &PCAP_MODULES,
        Duration::from_secs(60),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new()
            .with_tools(ace_sdk::tools::SANDBOX_TOOLS)
            .with_parser(
                ace_pool::modules::Entry::<ace_mod_pcap::PcapAnalyzer>::parser(
                    None,
                    &ace_sdk::Secrets::new(),
                )
                .expect("the module"),
            )
            .with_parser(
                ace_pool::modules::Entry::<ace_mod_pcap::PcapFiles>::parser(
                    None,
                    &ace_sdk::Secrets::new(),
                )
                .expect("the module"),
            ),
    );
    let sample = ace_testkit::manifest_dir().join("../../samples/ace3/pcap/http_tls.pcapng");
    let root = file_root(&core, &sample, "http_tls.pcapng", "pcap_analyzer").await;
    let run = |module: &'static str| {
        let (client, modules) = (&client, &modules);
        async move {
            let task = lease_one(client, module).await;
            let end = ace_pool::run::run_in_process(
                client,
                modules,
                task,
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("runs");
            assert!(
                matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
                "{module}: {end:?}"
            );
        }
    };
    run("pcap_analyzer").await;
    // what it stored is the root's, and no file of the alert yet
    let payload = Sha256(sha2::Sha256::digest(b"plaintext payload carried over http\n").into());
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2",
    )
    .bind(ALERT_FILES)
    .bind(root.to_string())
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("counts");
    // the capture, its payload and its certificate
    assert_eq!(held, 3);
    let files = |root: uuid::Uuid| {
        let pool = core.test_db.db().pool().clone();
        async move {
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT f.path, o.value FROM analysis.files f
                 JOIN analysis.observables o ON o.root_id = f.root_id AND o.id = f.observable_id
                 WHERE f.root_id = $1 ORDER BY f.path",
            )
            .bind(root)
            .fetch_all(&pool)
            .await
            .expect("the files");
            rows
        }
    };
    assert_eq!(files(root).await.len(), 1);
    let pcap: (i64,) =
        sqlx::query_as("SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'file'")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the capture");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    for module in ["pcap_files", "pcap_dns"] {
        ace_core::queue::enqueue(&mut tx, root, ace_core::tree::ObservableId(pcap.0), module)
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    run("pcap_files").await;
    let added = files(root).await;
    assert_eq!(
        added,
        [
            ("http_tls.pcapng".to_owned(), added[0].1.clone()),
            (
                "http_tls.pcapng.pcap_objects/http/payload.txt".to_owned(),
                payload.to_hex()
            ),
        ]
    );
    // the size is the bucket's, which pcap_files gave as 0
    let size: i64 =
        sqlx::query_scalar("SELECT size FROM store.objects WHERE pool = $1 AND sha256 = $2")
            .bind(ALERT_FILES)
            .bind(payload.to_hex())
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the object");
    assert_eq!(size, 36);

    // pcap_dns doesn't declare that it adds stored files
    let task = lease_one(&client, "pcap_dns").await;
    let mut result =
        ace_results::ResultEnvelope::new(ace_results::types::pcap::PcapDnsAnalysis::default());
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("http_tls.pcapng.pcap_objects/http/copy.txt").expect("a path"),
        payload,
        0,
    ));
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result.to_raw().expect("JSON"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(common::task_of(&core, root, "pcap_dns").await.0, "running");
    assert_eq!(files(root).await.len(), 2);
}

// ---- PLAN.md 7.7: scans ----

/// Test parser module exercising the two-run `queue.scans` protocol (`Delay::with_scan` ->
/// `TaskContext::scan`) for the scanner pool and lease API tests below, now that
/// `JavaScriptDeobfuscationAnalyzer` itself runs through the sandbox tool runner (PLAN.md 8.8).
struct TestJsScanModule;

impl ace_sdk::Module for TestJsScanModule {
    const NAME: &'static str = "javascript_deobfuscation";
    const INPUTS: &'static [ace_results::ObservableKind] = &[ace_results::ObservableKind::File];
    const SCANNERS: &'static [&'static str] = &[ace_sdk::scanners::JS_DEOBFUSCATOR.name];
    type Output = ace_results::types::scanners::JavaScriptDeobfuscationAnalysis;
    type Settings = ace_mod_scanners::js::JsSettings;

    fn init(_: &Self::Settings) -> Result<Self, ace_sdk::ModuleError> {
        Ok(TestJsScanModule)
    }
}

impl ace_sdk::Parser for TestJsScanModule {
    fn analyze(
        &self,
        ctx: &ace_sdk::TaskContext<Self::Settings>,
    ) -> Result<
        ace_sdk::Outcome<ace_results::types::scanners::JavaScriptDeobfuscationAnalysis>,
        ace_sdk::ModuleError,
    > {
        use ace_results::types::scanners::JavaScriptDeobfuscationAnalysis;
        use ace_sdk::scanners::{JS_DEOBFUSCATOR, ScanInput, ScanRequest, ScanState};
        let file = ctx.input_file()?;
        let Some(scan) = ctx.scan() else {
            let input = format!("job/{}", file.name());
            let req = ScanRequest::new(
                JS_DEOBFUSCATOR.name,
                Duration::from_secs(u64::from(ctx.settings().scanner_timeout)),
            )
            .arg(format!("{}/{input}", JS_DEOBFUSCATOR.input_dir))
            .arg(format!("{}/deobfuscated.js", JS_DEOBFUSCATOR.output_dir))
            .input(ScanInput {
                name: input,
                sha256: file.sha256,
                size: file.size,
            });
            let wait = Duration::from_secs(u64::from(ctx.settings().celery_timeout));
            let delay = ace_sdk::Delay::new(wait, wait + Duration::from_secs(1))
                .with_state(&serde_json::json!({"waiting": true}))?
                .with_scan(req);
            return Ok(ace_sdk::Outcome::Delay(delay));
        };
        let mut result =
            ace_results::ResultEnvelope::new(JavaScriptDeobfuscationAnalysis::default());
        result.analyzed.add_tag("js");
        if scan.state == ScanState::TimedOut {
            let msg = format!(
                "scanner container timed out after {}s",
                ctx.settings().scanner_timeout
            );
            result.details.exit_code = Some(-1);
            result.details.stderr = Some(msg.clone());
            result.error = Some(msg);
            return Ok(ace_sdk::Outcome::Done(result));
        }
        if scan.state != ScanState::Completed {
            result.error = Some(format!(
                "js deobfuscator call failed: {}",
                scan.error.as_deref().unwrap_or(scan.state.as_str())
            ));
            return Ok(ace_sdk::Outcome::Done(result));
        }
        if let Some(archive) = &scan.output {
            let out = ace_mod_scanners::read_output(ctx, archive, &|_| false)?;
            let stdout = ace_mod_scanners::text(&out.stdout);
            result.details.stdout = Some(stdout.clone());
            result.details.stderr = Some(ace_mod_scanners::text(&out.stderr));
            result.details.exit_code = scan.exit_code.map(i64::from);
            if let Ok(report) = serde_json::from_str::<serde_json::Value>(&stdout) {
                result.details.event_count = report["event_count"].as_i64().unwrap_or(0);
                if let Some(trace) = out.at("deobfuscated.js") {
                    let name = format!("deobfuscated-{}", file.name());
                    let mut f = trace.file.clone();
                    f.path =
                        ace_results::AlertPath::new(&name).map_err(ace_sdk::ModuleError::other)?;
                    result.details.extracted_files.push(name);
                    result.files.push(f);
                }
                for blob in report["blob_files"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                {
                    if let Some(found) = out.files.iter().rev().find(|f| f.name() == blob) {
                        let name = format!("{}.{blob}", file.name());
                        let mut f = found.file.clone();
                        f.path = ace_results::AlertPath::new(&name)
                            .map_err(ace_sdk::ModuleError::other)?;
                        result.details.extracted_files.push(name);
                        result.files.push(f);
                    }
                }
            }
        }
        Ok(ace_sdk::Outcome::Done(result))
    }
}

/// A core whose test pool runs the test scanner module and its scanner.
async fn scans_core(lease: Duration) -> Core {
    Core::start(
        vec![ace_sdk::Manifest::parser::<TestJsScanModule>()],
        &["javascript_deobfuscation", "@scan/js-deobfuscator"],
        lease,
    )
    .await
}

/// The test scanner module, as a pool runs it.
fn js_modules() -> std::sync::Arc<ace_pool::modules::Modules> {
    use ace_pool::modules::{Entry, Modules};
    std::sync::Arc::new(Modules::new().with_parser(
        Entry::<TestJsScanModule>::parser(None, &ace_sdk::Secrets::new()).expect("builds"),
    ))
}

/// Leases the root's deobfuscator task and runs it in this process, as a pool would.
async fn run_js_task(core: &Core, worker: &str) -> ace_sdk::wire::TaskEnd {
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, worker).expect("a client");
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a task");
    ace_pool::run::run_in_process(
        &client,
        &js_modules(),
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs")
}

/// An output archive as the scanner pool packs one: Docker's tar of the output directory, and the two
/// log streams in Docker's frames.
fn scan_archive(files: &[(&str, &[u8])], stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let tar_of = |entries: &[(String, Vec<u8>)]| {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, name, &bytes[..])
                .expect("appends");
        }
        builder.into_inner().expect("a tar")
    };
    let framed = |stream: u8, bytes: &[u8]| {
        let mut out = vec![stream, 0, 0, 0];
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    };
    let output: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|(name, bytes)| (format!("output/{name}"), bytes.to_vec()))
        .collect();
    tar_of(&[
        ("output.tar".to_owned(), tar_of(&output)),
        ("stdout".to_owned(), framed(1, stdout)),
        ("stderr".to_owned(), framed(2, stderr)),
    ])
}

/// PLAN.md 7.7: a module's task delays with a scan and holds no slot while it waits; a scanner pool
/// leases the scan with its inputs, ends it with its output archive, and that wakes the task, whose
/// next run reads the archive and lands the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_runs_between_a_tasks_two_runs() {
    let core = scans_core(Duration::from_secs(30)).await;
    let (root, _, js) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    let end = run_js_task(&core, "parser").await;
    let ace_sdk::wire::TaskEnd::Delay {
        scan: Some(request),
        after_seconds,
        ..
    } = &end
    else {
        panic!("a delay with a scan: {end:?}");
    };
    assert_eq!(*after_seconds, 60.0);
    assert_eq!(request.scanner, "js-deobfuscator");
    assert_eq!(
        core.tasks(root).await,
        [(
            "javascript_deobfuscation".to_owned(),
            js.to_hex(),
            "delayed".to_owned()
        )]
    );

    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanner").expect("a client");
    let asked = std::time::Instant::now();
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    let leasing = asked.elapsed().as_secs_f64();
    assert_eq!(scan.scanner, "js-deobfuscator");
    assert_eq!(scan.timeout_seconds, 30);
    // the deadline is the lease's time plus the timeout, in the row; what the scanner is told is
    // what's left of it, less no more than the lease's own call took, give or take a second for
    // the database's clock and this process's
    let (deadline, started): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT deadline_at, started_at FROM queue.scans WHERE id = $1")
            .bind(scan.id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the scan's row");
    assert_eq!(deadline - started, chrono::TimeDelta::seconds(30));
    assert!(
        scan.deadline_seconds <= 30.0 && scan.deadline_seconds >= 30.0 - leasing - 1.0,
        "{} s left, after a lease of {leasing} s",
        scan.deadline_seconds
    );
    // the module asked for no proxy (PLAN.md decision 64)
    assert!(!scan.proxy);
    let [input] = &scan.inputs[..] else {
        panic!("one input: {:?}", scan.inputs);
    };
    let (job, name) = input.name.split_once('/').expect("<job>/<name>");
    assert_eq!(name, "dropper.js");
    assert_eq!(input.sha256, js);
    assert_eq!(
        scan.args,
        [
            format!("/js-deobfuscator/input/{job}/dropper.js"),
            "/js-deobfuscator/output/deobfuscated.js".to_owned(),
        ]
    );
    let dir = tempfile::tempdir().expect("a directory");
    let fetched = dir.path().join("input");
    scanner
        .download(&input.download, &fetched)
        .await
        .expect("downloads");
    let sample = ace_testkit::manifest_dir().join("../../samples/ace-rs/js/dropper.js");
    assert_eq!(
        std::fs::read(&fetched).expect("reads"),
        std::fs::read(&sample).expect("reads")
    );
    assert!(
        !scanner
            .renew_scan(scan.id)
            .await
            .expect("renews")
            .cancel_requested
    );
    // nothing else to lease meanwhile: the task waits, delayed, for the scan
    let idle = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "other")
        .expect("a client")
        .lease(
            &["javascript_deobfuscation".to_owned()],
            Duration::from_secs(1),
        )
        .await
        .expect("asks");
    assert!(idle.is_none(), "{idle:?}");

    let report = br#"{"status": "ok", "event_count": 2, "secondary_script_count": 0, "error": null, "error_type": null, "webcrack_status": "applied", "webcrack_error": null, "blob_files": ["blob_0.html"], "dom_snapshot": false}"#;
    let archive = scan_archive(
        &[
            (
                "deobfuscated.js",
                b"window.location.href = \"https://x.example/\";\n",
            ),
            ("blob_0.html", b"<p>hi</p>"),
        ],
        report,
        b"",
    );
    let path = dir.path().join("scan.tar");
    std::fs::write(&path, &archive).expect("writes");
    let sha256 = Sha256(sha2::Sha256::digest(&archive).into());
    let url = scanner
        .scan_upload_url(scan.id, &sha256, archive.len() as u64)
        .await
        .expect("a URL");
    scanner.upload(&url, &path).await.expect("uploads");
    scanner
        .end_scan(
            scan.id,
            &ace_sdk::scanners::ScanEnd {
                outcome: ace_sdk::scanners::ScanOutcome::Completed { exit_code: 0 },
                output: Some(ace_sdk::scanners::ScanOutputRecord {
                    sha256,
                    size: archive.len() as u64,
                }),
                image_id: None,
                proxied: Some("http://proxy.example.com:3128".to_owned()),
            },
        )
        .await
        .expect("ends");

    // the end woke the task, well before its 60-second delay
    let end = run_js_task(&core, "parser").await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = &end else {
        panic!("a result: {end:?}");
    };
    assert_eq!(
        result.details["extracted_files"],
        serde_json::json!(["deobfuscated-dropper.js", "dropper.js.blob_0.html"])
    );
    assert_eq!(result.details["event_count"], 2);
    assert_eq!(
        result.details["stdout"],
        String::from_utf8_lossy(report).as_ref()
    );
    assert_eq!(result.analyzed.tags, ["js"]);
    let db = core.test_db.db();
    let stored: (String, i64, Option<String>) =
        sqlx::query_as("SELECT state::text, output_size, proxied FROM queue.scans WHERE id = $1")
            .bind(scan.id)
            .fetch_one(db.pool())
            .await
            .expect("the scan");
    assert_eq!(
        stored,
        (
            "completed".to_owned(),
            archive.len() as i64,
            // the route the pool reported, which the module's next run reads (`Scan::proxied`)
            Some("http://proxy.example.com:3128".to_owned())
        )
    );
    // the archive is the root's, held as its files are
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(holds, [("root".to_owned(), root.to_string())]);
    assert_eq!(
        core.tasks(root).await.first().map(|t| t.2.clone()),
        Some("done".to_owned())
    );
}

/// PLAN.md 7.7: cancelling a root asks its running scan to stop through the scan's lease, and ends a
/// queued one; a scan whose pool stops renewing it is abandoned by the reaper, and wakes its task,
/// whose module says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_ends_at_a_cancellation_and_at_a_lost_lease() {
    let core = scans_core(Duration::from_secs(2)).await;
    let db = core.test_db.db();
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanner").expect("a client");

    // cancelled while it runs
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    run_js_task(&core, "parser").await;
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    assert!(
        scanner
            .renew_scan(scan.id)
            .await
            .expect("renews")
            .cancel_requested
    );
    scanner
        .end_scan(
            scan.id,
            &ace_sdk::scanners::ScanEnd {
                outcome: ace_sdk::scanners::ScanOutcome::Cancelled,
                output: None,
                image_id: None,
                proxied: None,
            },
        )
        .await
        .expect("ends");
    let scans = ace_core::scans::for_root(db, root).await.expect("reads");
    assert_eq!(scans[0].state, ace_core::scans::ScanRowState::Cancelled);

    // cancelled before a pool took it
    let (queued, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    run_js_task(&core, "parser").await;
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, queued)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    let scans = ace_core::scans::for_root(db, queued).await.expect("reads");
    assert_eq!(scans[0].state, ace_core::scans::ScanRowState::Cancelled);
    assert!(
        scanner
            .lease_scan(Duration::from_secs(1))
            .await
            .expect("asks")
            .is_none()
    );

    // its pool stops renewing it, as when the pool crashes
    let (lost, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    run_js_task(&core, "parser").await;
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let reaped = ace_core::scans::reap_scans(db).await.expect("reaps");
    assert_eq!(reaped.unreported, 1);
    // the pool's end comes too late
    let late = scanner
        .end_scan(
            scan.id,
            &ace_sdk::scanners::ScanEnd {
                outcome: ace_sdk::scanners::ScanOutcome::Completed { exit_code: 0 },
                output: None,
                image_id: None,
                proxied: None,
            },
        )
        .await;
    assert!(
        matches!(late, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{late:?}"
    );
    let end = run_js_task(&core, "parser").await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = &end else {
        panic!("a result: {end:?}");
    };
    assert_eq!(
        result.error.as_deref(),
        Some("js deobfuscator call failed: its pool stopped reporting on it before it ended")
    );
    let scans = ace_core::scans::for_root(db, lost).await.expect("reads");
    assert_eq!(scans[0].state, ace_core::scans::ScanRowState::Abandoned);
}

/// A root with two JavaScript files, so two deobfuscator tasks, each held by the root.
async fn root_with_two_js(core: &Core) -> uuid::Uuid {
    use ace_core::tree::{self, NewRoot};
    let db = core.test_db.db();
    let root = NewRoot::new("file");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let samples = ace_testkit::manifest_dir().join("../../samples/ace-rs/js");
    let mut files = Vec::new();
    for name in ["dropper.js", "blob_redirect.js"] {
        let put = core
            .bucket
            .put_file(
                ALERT_FILES,
                &samples.join(name),
                Some(&ace_core::bucket::Hold::root(root.id)),
            )
            .await
            .expect("puts the sample");
        files.push((name, put.object.sha256));
    }
    let mut tx = db.begin().await.expect("begins");
    for (name, sha256) in files {
        let observable = tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex()),
        )
        .await
        .expect("adds")
        .id;
        tree::add_file(&mut tx, root.id, observable, name, &[])
            .await
            .expect("records the file");
    }
    core.orchestrator
        .start(&mut tx, root.id)
        .await
        .expect("starts");
    tx.commit().await.expect("commits");
    root.id
}

/// Uploads `bytes` to `url`, through a file in `dir`.
async fn upload_bytes(
    client: &ace_pool::client::LeaseClient,
    url: &ace_sdk::wire::Presigned,
    dir: &Path,
    bytes: &[u8],
) {
    let path = dir.join(Sha256(sha2::Sha256::digest(bytes).into()).to_hex());
    std::fs::write(&path, bytes).expect("writes");
    client.upload(url, &path).await.expect("uploads");
}

/// A deobfuscator's delay with a scan that takes `extra` too, a file its module wrote and uploaded,
/// as the deobfuscator's `.dom.json` is.
fn delay_with_input(extra: &[u8]) -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Delay {
        after_seconds: 60.0,
        state: serde_json::json!({}),
        scan: Some(
            ace_sdk::scanners::ScanRequest::new("js-deobfuscator", Duration::from_secs(30)).input(
                ace_sdk::scanners::ScanInput {
                    name: "job/page.dom.json".to_owned(),
                    sha256: Sha256(sha2::Sha256::digest(extra).into()),
                    size: extra.len() as u64,
                },
            ),
        ),
        writes: Vec::new(),
    }
}

/// How many sessions in this test's database wait for a lock another holds.
async fn sessions_waiting(db: &ace_core::db::Db) -> i64 {
    sqlx::query_scalar(
        "SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE NOT l.granted AND a.datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads pg_locks")
}

/// Waits until `sessions` sessions in the test's database wait for a lock, `what` being the last
/// of them, named in the failure if it never does. Each test has a database of its own, so a
/// waiting session in it is the test's.
pub(crate) async fn until_sessions_wait(db: &ace_core::db::Db, sessions: i64, what: &str) {
    let started = std::time::Instant::now();
    while sessions_waiting(db).await < sessions {
        // hang guard: each waiter's first statements reach the lock it waits for; this only stops
        // one that never does hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{what} never waited for a lock"
        );
        // polls pg_locks for the wait, the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Issue #48: a delay that queues a scan, and a scan's end, put the same bytes in one root. A scan's
/// end (as a landing) takes the bucket object's row and then the root's; the delay took the root's
/// and then the object's, so the two waited in a cycle, and Postgres aborted one (40P01), which
/// `Db::transaction` ran again. The root's row is held while each starts, so that each reaches the
/// first lock it takes before either goes on: the delay waits for the root, the scan's end for
/// whatever it takes after what it holds. Every path now takes the object first, and both commit
/// at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_with_a_scan_and_a_scans_end_putting_the_same_bytes_both_commit() {
    let core = scans_core(Duration::from_secs(30)).await;
    let db = core.test_db.db();
    let root = root_with_two_js(&core).await;
    // one task delays with its scan, which a scanner leases
    run_js_task(&core, "parser").await;
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanner").expect("a client");
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    // the other runs, and its module wrote a file whose bytes are the scan's output's
    let delayer =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "delayer").expect("a client");
    let task = delayer
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the other task");
    let same: &[u8] = b"{\"bytes\": \"the delay's input and the scan's output\"}";
    let sha256 = Sha256(sha2::Sha256::digest(same).into());
    let dir = tempfile::tempdir().expect("a directory");
    let url = delayer
        .upload_url(task.id, &sha256, same.len() as u64)
        .await
        .expect("a URL");
    upload_bytes(&delayer, &url, dir.path(), same).await;
    let url = scanner
        .scan_upload_url(scan.id, &sha256, same.len() as u64)
        .await
        .expect("a URL");
    upload_bytes(&scanner, &url, dir.path(), same).await;

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let delay = tokio::spawn(async move {
        delayer
            .end(task.id, &delay_with_input(same))
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the delay").await;
    let ended = tokio::spawn(async move {
        scanner
            .end_scan(
                scan.id,
                &ace_sdk::scanners::ScanEnd {
                    outcome: ace_sdk::scanners::ScanOutcome::Completed { exit_code: 0 },
                    output: Some(ace_sdk::scanners::ScanOutputRecord {
                        sha256,
                        size: same.len() as u64,
                    }),
                    image_id: None,
                    proxied: None,
                },
            )
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the scan's end").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (delayed, ended) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(delay, ended)
    })
    .await
    .expect("both end");
    assert_eq!(delayed.expect("doesn't panic"), Ok(()));
    assert_eq!(ended.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // the bytes are the root's, once, and the delayed task's scan is queued
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(holds, [("root".to_owned(), root.to_string())]);
    let scans: Vec<(i64, String)> = sqlx::query_as(
        "SELECT task_id, state::text FROM queue.scans WHERE root_id = $1 ORDER BY id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(scans.len(), 2, "{scans:?}");
    assert_eq!(scans[0].1, "completed");
    assert_eq!(scans[1], (task.id, "queued".to_owned()));
}

/// A delay with a scan whose root was cancelled while its task ran ends the task cancelled and
/// queues no scan. The file the module uploaded for the scan is put in the bucket before the root's
/// lock (issue #48), and stays the root's, as a landing's files in a cancelled root do; the upload
/// goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_with_a_scan_in_a_cancelled_root_keeps_its_input_as_the_roots() {
    let core = scans_core(Duration::from_secs(30)).await;
    let db = core.test_db.db();
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the task");
    let extra: &[u8] = b"{\"dom\": \"a cancelled root's\"}";
    let sha256 = Sha256(sha2::Sha256::digest(extra).into());
    let dir = tempfile::tempdir().expect("a directory");
    let url = client
        .upload_url(task.id, &sha256, extra.len() as u64)
        .await
        .expect("a URL");
    upload_bytes(&client, &url, dir.path(), extra).await;
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");

    let delayed = client.end(task.id, &delay_with_input(extra)).await;
    assert!(
        matches!(delayed, Err(ace_pool::client::ClientError::Cancelled(id)) if id == task.id),
        "{delayed:?}"
    );
    assert_eq!(core.tasks(root).await[0].2, "cancelled");
    assert!(
        ace_core::scans::for_root(db, root)
            .await
            .expect("reads")
            .is_empty()
    );
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(holds, [("root".to_owned(), root.to_string())]);
    assert!(
        core.bucket
            .store()
            .exists(ALERT_FILES, &sha256)
            .await
            .expect("asks the bucket")
    );
    let upload = core.bucket.fetch_upload(task.id, &sha256).await.map(|_| ());
    assert!(
        matches!(
            upload,
            Err(ace_core::bucket::BucketError::Store(
                ace_store::StoreError::NotFound { .. }
            ))
        ),
        "{upload:?}"
    );
}

/// A delay with a scan whose lease is lost while it waits for its root ends with the lease lost,
/// and leaves nothing of what it put before the root's lock (issue #48): no row of the file it
/// uploaded for the scan, no hold on it, and no scan. The bytes stay in the bucket, which no row
/// names, as a landing's do when it loses its lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_with_a_scan_that_loses_its_lease_leaves_no_rows_of_its_input() {
    let core = scans_core(Duration::from_secs(30)).await;
    let db = core.test_db.db();
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the task");
    let extra: &[u8] = b"{\"dom\": \"a lost lease's\"}";
    let sha256 = Sha256(sha2::Sha256::digest(extra).into());
    let dir = tempfile::tempdir().expect("a directory");
    let url = client
        .upload_url(task.id, &sha256, extra.len() as u64)
        .await
        .expect("a URL");
    upload_bytes(&client, &url, dir.path(), extra).await;

    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let delay = tokio::spawn(async move { client.end(task.id, &delay_with_input(extra)).await });
    // the delay has put the file and waits for the root
    until_sessions_wait(db, 1, "the delay").await;
    sqlx::query("UPDATE queue.tasks SET lease_owner = 'other' WHERE id = $1")
        .bind(task.id)
        .execute(holder.conn())
        .await
        .expect("takes the lease");
    holder.commit().await.expect("commits");
    // hang guard: the delay goes on once the root's row is let go; this only stops a lost wake
    // hanging the run
    let delayed = tokio::time::timeout(Duration::from_secs(60), delay)
        .await
        .expect("ends")
        .expect("doesn't panic");
    assert!(
        matches!(delayed, Err(ace_pool::client::ClientError::LeaseLost(id)) if id == task.id),
        "{delayed:?}"
    );
    let rows: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM store.objects WHERE pool = $1 AND sha256 = $2),
                (SELECT count(*) FROM store.holds WHERE pool = $1 AND sha256 = $2)",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(rows, (0, 0), "the input's object and holds");
    assert!(
        ace_core::scans::for_root(db, root)
            .await
            .expect("reads")
            .is_empty()
    );
}

/// Counts the statements that update `queue.scans` from now on, whether or not they change a row, in
/// `scan_updates`: what a task's end sends to stop its scans, counted by the database.
async fn count_scan_updates(db: &ace_core::db::Db) {
    for statement in [
        "CREATE TABLE public.scan_updates (n integer NOT NULL)",
        "INSERT INTO public.scan_updates VALUES (0)",
        "CREATE FUNCTION public.count_scan_update() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN UPDATE public.scan_updates SET n = n + 1; RETURN NULL; END $$",
        "CREATE TRIGGER count_scan_updates AFTER UPDATE ON queue.scans
         FOR EACH STATEMENT EXECUTE FUNCTION public.count_scan_update()",
    ] {
        sqlx::query(statement)
            .execute(db.pool())
            .await
            .expect("counts the scans' updates");
    }
}

async fn scan_updates(db: &ace_core::db::Db) -> i32 {
    sqlx::query_scalar("SELECT n FROM public.scan_updates")
        .fetch_one(db.pool())
        .await
        .expect("reads the count")
}

/// Runs a delayed task again now, as when its delay runs out before its scan ends, and leases it.
async fn lease_delayed_js_task(core: &Core, task: i64) -> ace_sdk::wire::LeasedTask {
    sqlx::query("UPDATE queue.tasks SET run_after = now() WHERE id = $1 AND state = 'delayed'")
        .bind(task)
        .execute(core.test_db.db().pool())
        .await
        .expect("runs it now");
    let leased = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser")
        .expect("a client")
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the task");
    assert_eq!(leased.id, task);
    leased
}

/// A root whose analysis has started with one JavaScript file at each of `names`, each the dropper
/// with its name appended, so each is a file and a task of its own.
async fn root_with_js_files(core: &Core, names: &[&str]) -> uuid::Uuid {
    use ace_core::tree;
    let db = core.test_db.db();
    let root = tree::NewRoot::new("file");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let dropper =
        std::fs::read(ace_testkit::manifest_dir().join("../../samples/ace-rs/js/dropper.js"))
            .expect("reads the dropper");
    let mut tx = db.begin().await.expect("begins");
    for name in names {
        let bytes = [dropper.as_slice(), format!("\n// {name}\n").as_bytes()].concat();
        let sha256 = core
            .bucket
            .put_bytes(
                ALERT_FILES,
                &bytes,
                Some(&ace_core::bucket::Hold::root(root.id)),
            )
            .await
            .expect("puts the file")
            .object
            .sha256;
        let observable = tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex()),
        )
        .await
        .expect("adds")
        .id;
        tree::add_file(&mut tx, root.id, observable, name, &[])
            .await
            .expect("records the file");
    }
    core.orchestrator
        .start(&mut tx, root.id)
        .await
        .expect("starts");
    tx.commit().await.expect("commits");
    root.id
}

/// A scan's state and whether its pool was asked to stop it, by the scan's task.
async fn scan_of(
    core: &Core,
    root: uuid::Uuid,
    task: i64,
) -> (ace_core::scans::ScanRowState, bool, Option<String>) {
    let scans = ace_core::scans::for_root(core.test_db.db(), root)
        .await
        .expect("reads");
    let scan = scans
        .iter()
        .find(|s| s.task.0 == task)
        .expect("the task's scan");
    (scan.state, scan.cancel_requested, scan.error.clone())
}

/// The id of the task of each scan of the root, oldest scan first.
async fn scanning_tasks(core: &Core, root: uuid::Uuid) -> Vec<i64> {
    ace_core::scans::for_root(core.test_db.db(), root)
        .await
        .expect("reads")
        .iter()
        .map(|s| s.task.0)
        .collect()
}

/// #29: a task of a module with scanners that never asked for a scan ends without a statement on the
/// scans, which it once sent after every end, two of them, each on a connection of its own; a scan
/// its root's other task waits for doesn't count as its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_with_no_scan_ends_without_a_statement_on_the_scans() {
    let core = scans_core(Duration::from_secs(30)).await;
    let db = core.test_db.db();
    count_scan_updates(db).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");

    // a root with two files: one task waits for its scan, the other is skipped
    let root = root_with_js_files(&core, &["waits.js", "skipped.js"]).await;
    let end = run_js_task(&core, "parser").await;
    assert!(
        matches!(&end, ace_sdk::wire::TaskEnd::Delay { scan: Some(_), .. }),
        "a delay with a scan: {end:?}"
    );
    let [waiting] = scanning_tasks(&core, root).await[..] else {
        panic!("one scan");
    };
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the other task");
    assert_ne!(task.id, waiting);
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "declined".to_owned(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    assert_eq!(
        scan_of(&core, root, waiting).await,
        (ace_core::scans::ScanRowState::Queued, false, None)
    );

    // a root with one file, whose task fails
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "other.js")
        .await;
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a task");
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Failed {
                error: "it broke".to_owned(),
            },
        )
        .await
        .expect("ends");
    assert_eq!(
        common::task_of(&core, root, "javascript_deobfuscation")
            .await
            .0,
        "failed"
    );
    assert_eq!(scan_updates(db).await, 0);
}

/// PLAN.md 7.7: a task whose delay ran out before its scan ended, and that then ends without
/// waiting for it, stops the scan: a queued one ends cancelled and no pool takes it, a running one's
/// pool learns at its next renewal. A delay doesn't stop it, since the module still waits for it,
/// nor does an end whose lease was lost, nor the end of another task of its root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_ends_while_its_scan_waits_or_runs_stops_the_scan() {
    let core = scans_core(Duration::from_secs(30)).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanner").expect("a client");
    let untouched = (ace_core::scans::ScanRowState::Queued, false, None);

    // queued: the task delays again while it waits, then an end that lost its lease comes, then it
    // fails
    let (queued, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    run_js_task(&core, "parser").await;
    let [task_id] = scanning_tasks(&core, queued).await[..] else {
        panic!("one scan");
    };
    let task = lease_delayed_js_task(&core, task_id).await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 60.0,
                state: serde_json::Value::Null,
                scan: None,
                writes: Vec::new(),
            },
        )
        .await
        .expect("delays");
    assert_eq!(scan_of(&core, queued, task_id).await, untouched);
    let task = lease_delayed_js_task(&core, task_id).await;
    let failed = ace_sdk::wire::TaskEnd::Failed {
        error: "it broke".to_owned(),
    };
    let lost = client.as_worker("w2").end(task.id, &failed).await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(scan_of(&core, queued, task_id).await, untouched);
    client.end(task.id, &failed).await.expect("fails");
    assert_eq!(
        scan_of(&core, queued, task_id).await,
        (
            ace_core::scans::ScanRowState::Cancelled,
            true,
            Some("its task ended before a pool took it".to_owned())
        )
    );
    assert!(
        scanner
            .lease_scan(Duration::from_secs(1))
            .await
            .expect("asks")
            .is_none()
    );

    // two tasks of one root: the one whose scan waits is skipped, then the one whose scan runs
    let root = root_with_js_files(&core, &["running.js", "waiting.js"]).await;
    run_js_task(&core, "parser").await;
    run_js_task(&core, "parser").await;
    let [running, waiting] = scanning_tasks(&core, root).await[..] else {
        panic!("two scans");
    };
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    // the oldest scan, the first task's
    assert_eq!(
        ace_core::scans::for_root(core.test_db.db(), root)
            .await
            .expect("reads")[0]
            .id,
        scan.id
    );
    let task = lease_delayed_js_task(&core, waiting).await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "done waiting".to_owned(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    assert_eq!(
        scan_of(&core, root, waiting).await.0,
        ace_core::scans::ScanRowState::Cancelled
    );
    assert_eq!(
        scan_of(&core, root, running).await,
        (ace_core::scans::ScanRowState::Running, false, None)
    );
    let task = lease_delayed_js_task(&core, running).await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "done waiting".to_owned(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    assert_eq!(
        scan_of(&core, root, running).await,
        (ace_core::scans::ScanRowState::Running, true, None)
    );
    assert!(
        scanner
            .renew_scan(scan.id)
            .await
            .expect("renews")
            .cancel_requested
    );

    // a result the core rejects fails the task, which stops its scan too
    let (rejected, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "rejected.js")
        .await;
    run_js_task(&core, "parser").await;
    let [task_id] = scanning_tasks(&core, rejected).await[..] else {
        panic!("one scan");
    };
    let task = lease_delayed_js_task(&core, task_id).await;
    let wrong_type = serde_json::json!({
        "analysis_type": "email_analysis",
        "schema_version": 1,
        "details": {},
    });
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: serde_json::from_value(wrong_type).expect("an envelope"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 422, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(
        common::task_of(&core, rejected, "javascript_deobfuscation")
            .await
            .0,
        "failed"
    );
    assert_eq!(
        scan_of(&core, rejected, task_id).await.0,
        ace_core::scans::ScanRowState::Cancelled
    );
}

/// #32: a result that lands while its task's scan still waits or runs stops the scan, as any other
/// end does: a waiting scan is cancelled, a running one asked to stop. The landing reads whether the
/// task has a scan in its root's lock statement, where its end read it in a statement of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_that_lands_while_its_scan_waits_or_runs_stops_the_scan() {
    let core = scans_core(Duration::from_secs(30)).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanner").expect("a client");
    let result = serde_json::json!({
        "analysis_type": "javascript_deobfuscation_analysis",
        "schema_version": 1,
        "details": {
            "dom_snapshot": false, "dom_snapshot_source": null, "error_type": null,
            "event_count": 0, "exit_code": 0, "extracted_files": [],
            "secondary_script_count": 0, "stderr": "", "stdout": "",
            "webcrack_error": null, "webcrack_status": "applied",
        },
    });
    let land = |task: i64| {
        let client = &client;
        let result = result.clone();
        async move {
            client
                .end(
                    task,
                    &ace_sdk::wire::TaskEnd::Done {
                        result: serde_json::from_value(result).expect("an envelope"),
                        writes: Vec::new(),
                        probes: Default::default(),
                        keep: false,
                        keep_for_seconds: None,
                    },
                )
                .await
                .expect("lands");
        }
    };

    // waiting: cancelled
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "landed.js")
        .await;
    run_js_task(&core, "parser").await;
    let [task_id] = scanning_tasks(&core, root).await[..] else {
        panic!("one scan");
    };
    let task = lease_delayed_js_task(&core, task_id).await;
    land(task.id).await;
    assert_eq!(
        common::task_of(&core, root, "javascript_deobfuscation")
            .await
            .0,
        "done"
    );
    assert_eq!(
        scan_of(&core, root, task_id).await,
        (
            ace_core::scans::ScanRowState::Cancelled,
            true,
            Some("its task ended before a pool took it".to_owned())
        )
    );

    // running: asked to stop, which its scanner hears when it renews
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "landed-running.js")
        .await;
    run_js_task(&core, "parser").await;
    let [task_id] = scanning_tasks(&core, root).await[..] else {
        panic!("one scan");
    };
    let scan = scanner
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a scan");
    assert_eq!(
        scan_of(&core, root, task_id).await,
        (ace_core::scans::ScanRowState::Running, false, None)
    );
    let task = lease_delayed_js_task(&core, task_id).await;
    land(task.id).await;
    assert_eq!(
        common::task_of(&core, root, "javascript_deobfuscation")
            .await
            .0,
        "done"
    );
    assert_eq!(
        scan_of(&core, root, task_id).await,
        (ace_core::scans::ScanRowState::Running, true, None)
    );
    assert!(
        scanner
            .renew_scan(scan.id)
            .await
            .expect("renews")
            .cancel_requested
    );
}

/// PLAN.md 7.7: a scan the module doesn't declare, or past its scanner's limits, fails the task, and
/// a pool that runs no scanner can't lease one.
#[tokio::test]
async fn a_scan_request_outside_the_modules_declaration_fails_its_task() {
    let core = scans_core(Duration::from_secs(30)).await;
    let (root, _, js) = core
        .root_with_file("file", "ace-rs/js/dropper.js", "dropper.js")
        .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let task = client
        .lease(&[], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a task");
    let request = ace_sdk::scanners::ScanRequest::new("phishkit", Duration::from_secs(30)).input(
        ace_sdk::scanners::ScanInput {
            name: "x/dropper.js".to_owned(),
            sha256: js,
            size: 1,
        },
    );
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 10.0,
                state: serde_json::Value::Null,
                scan: Some(request),
                writes: Vec::new(),
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    let (state, error) = common::task_of(&core, root, "javascript_deobfuscation").await;
    assert_eq!(state, "failed");
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("doesn't declare the scanner \"phishkit\"")),
        "{error:?}"
    );

    let other = Core::start(vec![], &["archive"], Duration::from_secs(30)).await;
    let refused = ace_pool::client::LeaseClient::new(&other.url, common::TOKEN, "scanner")
        .expect("a client")
        .lease_scan(Duration::from_secs(1))
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
}

/// A Docker daemon on a Unix socket that answers the calls a scanner pool makes, keeping the
/// containers it creates in memory. A container started with `forever` in its command runs until it's
/// stopped or killed; any other exits at once with 0.
mod fake_docker {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path, Query, State};
    use axum::http::StatusCode;
    use axum::routing::{delete, get, post, put};
    use serde_json::{Value, json};

    #[derive(Debug, Clone, Default)]
    pub struct Container {
        pub labels: BTreeMap<String, String>,
        pub body: Value,
        pub running: bool,
        pub exit_code: Option<i64>,
        pub input: Vec<u8>,
    }

    #[derive(Default)]
    pub struct Daemon {
        pub containers: BTreeMap<String, Container>,
        /// Each call, as `<verb> <container>`.
        pub calls: Vec<String>,
        next: u32,
    }

    pub type Shared = Arc<Mutex<Daemon>>;

    /// Serves the daemon on a socket in `dir` and returns the socket's path.
    pub fn serve(dir: &std::path::Path, daemon: Shared) -> std::path::PathBuf {
        let socket = dir.join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("binds");
        let app = Router::new()
            .route("/containers/create", post(create))
            .route("/containers/json", get(list))
            .route(
                "/containers/{id}/archive",
                put(put_archive).get(get_archive),
            )
            .route("/containers/{id}/json", get(inspect))
            .route("/containers/{id}/start", post(start))
            .route("/containers/{id}/wait", post(wait))
            .route("/containers/{id}/stop", post(stop))
            .route("/containers/{id}/kill", post(kill))
            .route("/containers/{id}/logs", get(logs))
            .route("/containers/{id}", delete(remove))
            .route("/images/{*name}", get(image))
            .with_state(daemon);
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("the fake daemon stopped: {e}");
            }
        });
        socket
    }

    pub fn add(daemon: &Shared, id: &str, labels: &[(&str, &str)]) {
        daemon.lock().expect("a lock").containers.insert(
            id.to_owned(),
            Container {
                labels: labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                running: true,
                ..Default::default()
            },
        );
    }

    fn call(daemon: &Shared, what: &str, id: &str) {
        daemon
            .lock()
            .expect("a lock")
            .calls
            .push(format!("{what} {id}"));
    }

    async fn create(
        State(daemon): State<Shared>,
        Json(body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        let mut d = daemon.lock().expect("a lock");
        d.next += 1;
        let id = format!("c{}", d.next);
        let labels = body["Labels"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect()
            })
            .unwrap_or_default();
        d.containers.insert(
            id.clone(),
            Container {
                labels,
                body,
                ..Default::default()
            },
        );
        d.calls.push(format!("create {id}"));
        axum::Json(json!({"Id": id}))
    }
    use axum::Json;

    async fn put_archive(
        State(daemon): State<Shared>,
        Path(id): Path<String>,
        body: Bytes,
    ) -> StatusCode {
        call(&daemon, "put_archive", &id);
        match daemon.lock().expect("a lock").containers.get_mut(&id) {
            Some(c) => {
                c.input = body.to_vec();
                StatusCode::OK
            }
            None => StatusCode::NOT_FOUND,
        }
    }

    async fn start(State(daemon): State<Shared>, Path(id): Path<String>) -> StatusCode {
        call(&daemon, "start", &id);
        let mut d = daemon.lock().expect("a lock");
        let Some(c) = d.containers.get_mut(&id) else {
            return StatusCode::NOT_FOUND;
        };
        let forever = c.body["Cmd"].as_array().is_some_and(|cmd| {
            cmd.iter()
                .any(|a| a.as_str().is_some_and(|a| a.contains("forever")))
        });
        if forever {
            c.running = true;
        } else {
            c.exit_code = Some(0);
        }
        StatusCode::NO_CONTENT
    }

    async fn wait(State(daemon): State<Shared>, Path(id): Path<String>) -> Json<Value> {
        loop {
            {
                let d = daemon.lock().expect("a lock");
                match d.containers.get(&id) {
                    Some(c) if c.running => {}
                    Some(c) => return Json(json!({"StatusCode": c.exit_code.unwrap_or(0)})),
                    None => return Json(json!({"StatusCode": -1})),
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    fn end(daemon: &Shared, id: &str, what: &str, code: i64) -> StatusCode {
        call(daemon, what, id);
        match daemon.lock().expect("a lock").containers.get_mut(id) {
            Some(c) => {
                c.running = false;
                c.exit_code = Some(code);
                StatusCode::NO_CONTENT
            }
            None => StatusCode::NOT_FOUND,
        }
    }

    async fn stop(State(daemon): State<Shared>, Path(id): Path<String>) -> StatusCode {
        end(&daemon, &id, "stop", 143)
    }

    async fn kill(State(daemon): State<Shared>, Path(id): Path<String>) -> StatusCode {
        end(&daemon, &id, "kill", 137)
    }

    async fn get_archive(State(daemon): State<Shared>, Path(id): Path<String>) -> Vec<u8> {
        call(&daemon, "get_archive", &id);
        let mut builder = tar::Builder::new(Vec::new());
        let bytes = b"// trace\nwindow.location = 'https://x.example/';\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, "output/deobfuscated.js", &bytes[..])
            .expect("appends");
        builder.into_inner().expect("a tar")
    }

    async fn logs(
        State(daemon): State<Shared>,
        Path(id): Path<String>,
        Query(query): Query<BTreeMap<String, String>>,
    ) -> Vec<u8> {
        call(&daemon, "logs", &id);
        let text: &[u8] = if query.contains_key("stdout") {
            br#"{"event_count": 1}"#
        } else {
            b""
        };
        let mut out = vec![1, 0, 0, 0];
        out.extend_from_slice(&(text.len() as u32).to_be_bytes());
        out.extend_from_slice(text);
        out
    }

    async fn remove(State(daemon): State<Shared>, Path(id): Path<String>) -> StatusCode {
        call(&daemon, "remove", &id);
        match daemon.lock().expect("a lock").containers.remove(&id) {
            Some(_) => StatusCode::NO_CONTENT,
            None => StatusCode::NOT_FOUND,
        }
    }

    async fn list(
        State(daemon): State<Shared>,
        Query(query): Query<BTreeMap<String, String>>,
    ) -> Json<Value> {
        let filters: Value =
            serde_json::from_str(query.get("filters").map_or("{}", String::as_str))
                .expect("filters");
        let wanted: Vec<(String, String)> = filters["label"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| {
                l.as_str()?
                    .split_once('=')
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
            })
            .collect();
        let d = daemon.lock().expect("a lock");
        let found: Vec<Value> = d
            .containers
            .iter()
            .filter(|(_, c)| wanted.iter().all(|(k, v)| c.labels.get(k) == Some(v)))
            .map(|(id, c)| json!({"Id": id, "Labels": c.labels}))
            .collect();
        Json(Value::Array(found))
    }

    async fn image() -> Json<Value> {
        Json(json!({"Id": "sha256:fake"}))
    }

    /// A container's image is the one it was made from: `sha256:fake`, as `image` says.
    async fn inspect(State(daemon): State<Shared>, Path(id): Path<String>) -> Json<Value> {
        let known = daemon.lock().expect("a lock").containers.contains_key(&id);
        Json(json!({"Id": id, "Image": known.then_some("sha256:fake")}))
    }
}

/// A scanner pool on the fake daemon, for `scans_core`'s test pool.
fn scanner_pool(core: &Core, socket: &Path, host: &str) -> ace_pool::scanners::ScannerPool {
    let mut config = ace_pool::scanners::ScannerPoolConfig::new(
        "ace-rs-test",
        host,
        &[ace_sdk::scanners::JS_DEOBFUSCATOR],
        &|_| None,
    );
    config.socket = socket.to_owned();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "scanners").expect("a client");
    ace_pool::scanners::ScannerPool::new(client, config)
}

/// Runs the deobfuscator's first run with `settings`, as a pool would, so its scan is queued.
async fn queue_js_scan(core: &Core, settings: serde_json::Value) {
    use ace_pool::modules::{Entry, Modules};
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let task = client
        .lease(&["javascript_deobfuscation".to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a task");
    let modules = std::sync::Arc::new(
        Modules::new().with_parser(
            Entry::<TestJsScanModule>::parser(Some(&settings), &ace_sdk::Secrets::new())
                .expect("builds"),
        ),
    );
    let end = ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    assert!(
        matches!(end, ace_sdk::wire::TaskEnd::Delay { scan: Some(_), .. }),
        "{end:?}"
    );
}

/// Waits until the root's scan is in `state`.
async fn wait_for_scan(core: &Core, root: uuid::Uuid, state: ace_core::scans::ScanRowState) {
    for _ in 0..200 {
        let scans = ace_core::scans::for_root(core.test_db.db(), root)
            .await
            .expect("reads");
        if scans.first().is_some_and(|s| s.state == state) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the scan never became {state:?}");
}

/// PLAN.md 7.7: the scanner pool stops a scanner at its deadline (SIGTERM, then the grace), brings
/// back what it wrote and ends the scan timed out; and removes its container.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scanner_pool_stops_a_scanner_at_its_deadline() {
    let core = scans_core(Duration::from_secs(30)).await;
    let dir = tempfile::tempdir().expect("a directory");
    let daemon = fake_docker::Shared::default();
    let socket = fake_docker::serve(dir.path(), daemon.clone());
    // the sample's name is what makes the fake daemon's container run until it's stopped
    let (root, _) = common::root_with_bytes(&core, "file", b"for(;;){}", "forever.js").await;
    queue_js_scan(&core, serde_json::json!({"scanner_timeout": 1})).await;
    let stop = tokio_util::sync::CancellationToken::new();
    let pool = tokio::spawn(scanner_pool(&core, &socket, "host-a").run(stop.clone()));
    wait_for_scan(&core, root, ace_core::scans::ScanRowState::TimedOut).await;
    let scans = ace_core::scans::for_root(core.test_db.db(), root)
        .await
        .expect("reads");
    assert_eq!(scans[0].exit_code, Some(143));
    // the image its container ran, which the analysis cache keys a scanning module's result on
    let image: Option<String> =
        sqlx::query_scalar("SELECT image_id FROM queue.scans WHERE root_id = $1")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(image.as_deref(), Some("sha256:fake"));
    let calls = daemon.lock().expect("a lock").calls.clone();
    assert_eq!(
        calls,
        [
            "create c1",
            "put_archive c1",
            "start c1",
            "stop c1",
            "get_archive c1",
            "logs c1",
            "logs c1",
            "remove c1"
        ]
    );
    assert!(daemon.lock().expect("a lock").containers.is_empty());
    // its task woke, and its module reads the timeout as ace3's manager reported one
    let end = run_js_task(&core, "parser").await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = &end else {
        panic!("a result: {end:?}");
    };
    assert_eq!(result.details["exit_code"], -1);
    assert_eq!(
        result.details["stderr"],
        "scanner container timed out after 30s"
    );
    stop.cancel();
    pool.await.expect("joins");
}

/// PLAN.md 7.7: a scanner whose root is cancelled is killed and its container removed; and a pool
/// that starts removes the containers its host left, which a crash of the pool leaves, and its sweep
/// those of its stack past their deadline, and nothing that isn't its stack's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scanner_pool_kills_a_cancelled_scanner_and_reaps_what_a_crash_left() {
    let core = scans_core(Duration::from_secs(2)).await;
    let dir = tempfile::tempdir().expect("a directory");
    let daemon = fake_docker::Shared::default();
    let socket = fake_docker::serve(dir.path(), daemon.clone());
    let stack = |host: &str, deadline: &str| {
        vec![
            ("ace-rs.scanner.stack".to_owned(), "ace-rs-test".to_owned()),
            ("ace-rs.scanner.host".to_owned(), host.to_owned()),
            (
                "ace-rs.scanner.name".to_owned(),
                "js-deobfuscator".to_owned(),
            ),
            ("ace-rs.scanner.deadline".to_owned(), deadline.to_owned()),
        ]
    };
    let add = |id: &str, labels: Vec<(String, String)>| {
        let labels: Vec<(&str, &str)> = labels
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        fake_docker::add(&daemon, id, &labels);
    };
    let far = "99999999999";
    add("left-by-a-crash", stack("host-a", far));
    add("another-hosts", stack("host-b", far));
    add("another-hosts-overdue", stack("host-b", "1"));
    add(
        "another-stack",
        vec![
            ("ace-rs.scanner.stack".to_owned(), "ace-rs".to_owned()),
            ("ace-rs.scanner.host".to_owned(), "host-a".to_owned()),
        ],
    );
    add(
        "ace3s-phishkit",
        vec![
            ("phishkit.stack".to_owned(), "ace".to_owned()),
            ("phishkit.job_id".to_owned(), "x".to_owned()),
        ],
    );

    let pool = scanner_pool(&core, &socket, "host-a");
    assert_eq!(pool.reap_own().await.expect("reaps"), 1);
    assert_eq!(pool.sweep().await.expect("sweeps"), 1);
    let left: Vec<String> = daemon
        .lock()
        .expect("a lock")
        .containers
        .keys()
        .cloned()
        .collect();
    assert_eq!(left, ["ace3s-phishkit", "another-hosts", "another-stack"]);

    let (root, _) = common::root_with_bytes(&core, "file", b"for(;;){}", "forever.js").await;
    queue_js_scan(&core, serde_json::json!({})).await;
    let stop = tokio_util::sync::CancellationToken::new();
    let running = tokio::spawn(pool.run(stop.clone()));
    wait_for_scan(&core, root, ace_core::scans::ScanRowState::Running).await;
    let db = core.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    wait_for_scan(&core, root, ace_core::scans::ScanRowState::Cancelled).await;
    let calls = daemon.lock().expect("a lock").calls.clone();
    let scan_calls: Vec<&str> = calls
        .iter()
        .map(String::as_str)
        .filter(|c| c.ends_with(" c1"))
        .collect();
    assert_eq!(
        scan_calls,
        [
            "create c1",
            "put_archive c1",
            "start c1",
            "kill c1",
            "remove c1"
        ]
    );
    stop.cancel();
    running.await.expect("joins");
}

/// A remediation check whose probe answers pending once and then finds the vendor's event, as ace3's
/// probes do for a vendor that acts minutes later.
struct FakeProbe;

static FAKE_PROBE: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::RemediationCheck,
    "fake_vendor",
    "Fake Vendor",
    "Answers pending, then confirms.",
    "email_delivery",
)
.retry(ace_sdk::actions::Retry {
    initial_delay_seconds: 1,
    max_delay_seconds: 1,
    max_attempts: Some(5),
    deadline_seconds: Some(3600),
})
.supersede_grace_seconds(0);

impl ace_sdk::actions::RemediationProbe for FakeProbe {
    fn spec(&self) -> &'static ace_sdk::actions::ActionSpec {
        &FAKE_PROBE
    }

    fn probe<'a>(
        &'a self,
        target: &'a ace_sdk::actions::LeasedAction,
    ) -> ace_sdk::actions::ActionFuture<'a, ace_sdk::actions::ProbeOutcome> {
        Box::pin(async move {
            if target.attempts == 0 {
                return ace_sdk::actions::ProbeOutcome::Pending {
                    message: Some("nothing yet".to_owned()),
                };
            }
            ace_sdk::actions::ProbeOutcome::FoundEvents {
                events: vec![ace_sdk::actions::RemediationEvent {
                    source: "Fake Vendor".to_owned(),
                    event_type: "moved_to_junk".to_owned(),
                    timestamp: chrono::Utc::now(),
                    description: format!("moved {}", target.observable_value),
                    event_time: None,
                    actor: None,
                    target: None,
                    folder: Some("Junk".to_owned()),
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: None,
            }
        })
    }
}

/// A file collector whose host is offline at the first try and gives the file at the second.
struct FakeCollector;

static FAKE_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::FileCollection,
    "fake_edr",
    "Fake EDR",
    "Offline, then collects.",
    "file_location",
)
.retry(ace_sdk::actions::Retry {
    initial_delay_seconds: 1,
    max_delay_seconds: 1,
    max_attempts: Some(3),
    deadline_seconds: Some(3600),
});

impl ace_sdk::actions::FileCollector for FakeCollector {
    fn spec(&self) -> &'static ace_sdk::actions::ActionSpec {
        &FAKE_COLLECTOR
    }

    fn collect<'a>(
        &'a self,
        target: &'a ace_sdk::actions::LeasedAction,
        dir: &'a Path,
    ) -> ace_sdk::actions::ActionFuture<'a, ace_sdk::actions::CollectorResult> {
        Box::pin(async move {
            if target.attempts == 0 {
                return ace_sdk::actions::CollectorResult {
                    status: ace_sdk::actions::CollectorStatus::HostOffline,
                    message: Some("the host is offline".to_owned()),
                    file: None,
                };
            }
            let path = dir.join("evil.ps1");
            std::fs::write(&path, format!("collected from {}", target.observable_value))
                .expect("writes");
            ace_sdk::actions::CollectorResult {
                status: ace_sdk::actions::CollectorStatus::Success,
                message: None,
                file: Some(path),
            }
        })
    }
}

/// The handlers `action_pool` runs: the test remediator, the fake probe and the fake collector.
static POOL_HANDLERS: [&ace_sdk::actions::ActionSpec; 3] = [
    &ace_sdk::actions::TEST_REMEDIATOR,
    &FAKE_PROBE,
    &FAKE_COLLECTOR,
];

/// A core whose test pool lists the handlers of `specs`.
async fn actions_core(
    specs: &[&'static ace_sdk::actions::ActionSpec],
) -> (Core, ace_core::actions::ActionCatalog) {
    let catalog = ace_core::actions::ActionCatalog::new(specs).expect("a catalog");
    let entries: Vec<String> = specs.iter().map(|s| s.pool_entry()).collect();
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let configured = catalog.clone();
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |config| config.actions(configured),
    )
    .await;
    (core, catalog)
}

fn action_pool(core: &Core) -> ace_pool::actions::ActionPool {
    let handlers = ace_pool::actions::Handlers::new()
        .with(ace_pool::actions::Handler::Remediator(std::sync::Arc::new(
            ace_sdk::actions::TestRemediator,
        )))
        .and_then(|h| {
            h.with(ace_pool::actions::Handler::Probe(std::sync::Arc::new(
                FakeProbe,
            )))
        })
        .and_then(|h| {
            h.with(ace_pool::actions::Handler::Collector(std::sync::Arc::new(
                FakeCollector,
            )))
        })
        .expect("handlers");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "actions").expect("a client");
    ace_pool::actions::ActionPool::new(client, std::sync::Arc::new(handlers), 4)
        .lease_wait(Duration::from_secs(1))
}

async fn plain_root(core: &Core) -> uuid::Uuid {
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    root.id
}

/// An action's status, result and tries.
async fn action_state(core: &Core, id: i64) -> (String, Option<String>, i32) {
    sqlx::query_as("SELECT status, result, attempts FROM queue.actions WHERE id = $1")
        .bind(id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads")
}

/// Waits up to 30 seconds for an action to complete, making one that waits for its backoff due at once.
async fn wait_completed(core: &Core, id: i64) -> (String, Option<String>, i32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let state = action_state(core, id).await;
        if state.0 == "COMPLETED" {
            return state;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "action {id} is still {state:?}"
        );
        sqlx::query(
            "UPDATE queue.actions SET run_after = now() WHERE id = $1 AND lease_owner IS NULL",
        )
        .bind(id)
        .execute(core.test_db.db().pool())
        .await
        .expect("updates");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// ace3's aaeef15e: a remediator that resolves its key to another target (an alias to the mailbox that
/// owns it) asks whether that target's own removal covers the message, and its result names what it
/// acted on, which the try's history keeps. Only the remediation's own worker may ask, only of a
/// remediation, and the answer is its own handler's latest remediation of the key, of the same type.
#[tokio::test]
async fn a_remediator_asks_what_another_removal_covers_and_names_what_it_acted_on() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let remove = |value: &'static str| ace_core::actions::NewRemediation {
        handler: "test",
        observable_type: "test",
        observable_value: value,
        action: ace_sdk::actions::RemediationAction::Remove,
        restore_key: None,
        requested_by: &analyst,
        user: None,
    };
    let mut tx = db.begin().await.expect("begins");
    let alias = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("alias"))
        .await
        .expect("queues");
    let owner = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("owner"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("an action");
    assert_eq!(leased.id, alias);
    // the owner's removal is queued and not yet tried: it covers the message
    assert!(
        client
            .removal_covers(alias, "owner")
            .await
            .expect("answers")
    );
    assert!(
        !client
            .removal_covers(alias, "nobody")
            .await
            .expect("answers")
    );
    // only the action's own worker may ask, and only with a key
    assert!(matches!(
        client.as_worker("w2").removal_covers(alias, "owner").await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));
    assert!(matches!(
        client.removal_covers(alias, "").await,
        Err(ace_pool::client::ClientError::Api { status: 400, .. })
    ));
    client
        .end_action(
            alias,
            &ace_sdk::actions::ActionEnd::Remediation {
                result: ace_sdk::actions::RemediatorResult::new(
                    ace_sdk::actions::RemediatorStatus::NotFound,
                    "left to the owner's own removal",
                )
                .resolved_to("owner"),
            },
        )
        .await
        .expect("ends");
    let (result, resolved): (String, Option<String>) = sqlx::query_as(
        "SELECT result, resolved_target FROM queue.action_attempts WHERE action_id = $1",
    )
    .bind(alias)
    .fetch_one(db.pool())
    .await
    .expect("its try");
    assert_eq!(
        (result.as_str(), resolved.as_deref()),
        ("NOT_FOUND", Some("owner"))
    );

    // ace3's cases: a finished removal covers only when it removed the message or found it gone, and a
    // restore uncovers it
    for (status, result, covers) in [
        ("IN_PROGRESS", Some("DELAYED"), true),
        ("COMPLETED", Some("SUCCESS"), true),
        ("COMPLETED", Some("NOT_FOUND"), true),
        ("COMPLETED", Some("FAILED"), false),
        ("COMPLETED", Some("ERROR"), false),
        ("COMPLETED", Some("CANCELLED"), false),
    ] {
        sqlx::query(
            "UPDATE queue.actions SET status = $2, result = $3,
                 lease_owner = NULL, lease_expires_at = NULL WHERE id = $1",
        )
        .bind(owner)
        .bind(status)
        .bind(result)
        .execute(db.pool())
        .await
        .expect("updates");
        assert_eq!(
            ace_core::actions::removal_covers(db.pool(), "test", "test", "owner")
                .await
                .expect("answers"),
            covers,
            "{status} {result:?}"
        );
    }
    sqlx::query("UPDATE queue.actions SET result = 'SUCCESS' WHERE id = $1")
        .bind(owner)
        .execute(db.pool())
        .await
        .expect("updates");
    let mut tx = db.begin().await.expect("begins");
    let restore = ace_core::actions::queue_remediation(
        &mut tx,
        &catalog,
        &ace_core::actions::NewRemediation {
            action: ace_sdk::actions::RemediationAction::Restore,
            ..remove("owner")
        },
    )
    .await
    .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS' WHERE id = $1")
        .bind(restore)
        .execute(db.pool())
        .await
        .expect("restored");
    assert!(
        !ace_core::actions::removal_covers(db.pool(), "test", "test", "owner")
            .await
            .expect("answers"),
        "the latest action put it back"
    );
    // another remediator's row for the key, or another type's, isn't this target's
    assert!(
        !ace_core::actions::removal_covers(db.pool(), "other", "test", "alias")
            .await
            .expect("answers")
    );
}

/// PLAN.md 7.9's Done check: a remediation, a remediation check and a file collection each run from the
/// queue, through the lease API, on a pool that holds only its token. Two alerts that ask for one file
/// share one collection, which belongs to each of them (#1101).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remediation_checks_and_file_collections_run_from_the_queue() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let (first, second) = (plain_root(&core).await, plain_root(&core).await);
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let mut tx = db.begin().await.expect("begins");
    let remediation = ace_core::actions::queue_remediation(
        &mut tx,
        &catalog,
        &ace_core::actions::NewRemediation {
            handler: "test",
            observable_type: "test",
            observable_value: "SUCCESS",
            action: ace_sdk::actions::RemediationAction::Remove,
            restore_key: None,
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("queues");
    let context = serde_json::json!({"recipient": "bob@example.com"});
    let (check, new) = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_check(
            &mut locked,
            &catalog,
            &ace_core::actions::NewCheck {
                handler: "fake_vendor",
                observable_type: "email_delivery",
                observable_value: "<m@example.com>|bob@example.com",
                context: Some(&context),
            },
        )
        .await
        .expect("queues")
    };
    assert!(new);
    let collection = || ace_core::actions::NewCollection {
        handler: "fake_edr",
        observable_type: "file_location",
        observable_value: "host1@C:\\Users\\bob\\evil.ps1",
        requested_by: None,
        user: None,
    };
    let queued = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("queues")
    };
    let joined = {
        let mut locked = ace_core::queue::lock_root(&mut tx, second)
            .await
            .expect("locks");
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("joins")
    };
    assert!(matches!(queued, ace_core::actions::Requested::Queued(_)));
    assert_eq!(
        joined,
        ace_core::actions::Requested::Joined(queued.id()),
        "the second alert joins the first's collection"
    );
    // a pending check for the same alert and target isn't queued twice
    let (again, new) = {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        ace_core::actions::request_check(
            &mut locked,
            &catalog,
            &ace_core::actions::NewCheck {
                handler: "fake_vendor",
                observable_type: "email_delivery",
                observable_value: "<m@example.com>|bob@example.com",
                context: None,
            },
        )
        .await
        .expect("finds it")
    };
    assert_eq!((again, new), (check, false));
    // a handler this server hasn't, or a type its handler doesn't act on, is refused
    {
        let mut locked = ace_core::queue::lock_root(&mut tx, first)
            .await
            .expect("locks");
        assert!(
            ace_core::actions::request_collection(
                &mut locked,
                &catalog,
                &ace_core::actions::NewCollection {
                    observable_type: "ipv4",
                    ..collection()
                }
            )
            .await
            .is_err()
        );
    }
    tx.commit().await.expect("commits");

    let stop = tokio_util::sync::CancellationToken::new();
    let pool = action_pool(&core);
    let running = {
        let stop = stop.clone();
        tokio::spawn(async move { pool.run(stop).await })
    };
    assert_eq!(
        wait_completed(&core, remediation).await,
        ("COMPLETED".to_owned(), Some("SUCCESS".to_owned()), 1)
    );
    assert_eq!(
        wait_completed(&core, check).await,
        ("COMPLETED".to_owned(), Some("CONFIRMED".to_owned()), 2)
    );
    assert_eq!(
        wait_completed(&core, queued.id()).await,
        ("COMPLETED".to_owned(), Some("SUCCESS".to_owned()), 2)
    );
    stop.cancel();
    let stats = running.await.expect("joins");
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(stats.ended, 5, "{stats:?}");

    // each try is recorded, as ace3's history tables record them
    let attempts: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT action_id, status, result FROM queue.action_attempts ORDER BY action_id, id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        attempts,
        [
            (remediation, "COMPLETED".to_owned(), "SUCCESS".to_owned()),
            (check, "NEW".to_owned(), "PENDING".to_owned()),
            (check, "COMPLETED".to_owned(), "CONFIRMED".to_owned()),
            (
                queued.id(),
                "IN_PROGRESS".to_owned(),
                "HOST_OFFLINE".to_owned()
            ),
            (queued.id(), "COMPLETED".to_owned(), "SUCCESS".to_owned()),
        ]
    );
    let events: serde_json::Value =
        sqlx::query_scalar("SELECT events FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(events[0]["source"], "Fake Vendor");
    assert_eq!(events[0]["folder"], "Junk");

    // the collected file is in the bucket, held by the collection and by both alerts
    let (sha256, size, name): (String, i64, String) =
        sqlx::query_as("SELECT file_sha256, file_size, file_name FROM queue.actions WHERE id = $1")
            .bind(queued.id())
            .fetch_one(db.pool())
            .await
            .expect("reads");
    let expected = "collected from host1@C:\\Users\\bob\\evil.ps1".to_owned();
    assert_eq!(sha256, hex(&sha2::Sha256::digest(expected.as_bytes())));
    assert_eq!((size, name.as_str()), (expected.len() as i64, "evil.ps1"));
    let mut holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(&sha256)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    holds.sort();
    let mut expected_holds = vec![
        ("file_collection".to_owned(), queued.id().to_string()),
        ("root".to_owned(), first.to_string()),
        ("root".to_owned(), second.to_string()),
    ];
    expected_holds.sort();
    assert_eq!(holds, expected_holds);
    // the upload is gone once the core moved it into the pool
    let uploads = core
        .bucket
        .store()
        .list("uploads/actions/")
        .await
        .expect("lists");
    assert!(!uploads.iter().any(|k| k.ends_with(&sha256)), "{uploads:?}");
    // the first alert going leaves the second's collection as it was (#1101)
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("deletes");
    let roots: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT root_id FROM queue.action_roots WHERE action_id = $1")
            .bind(queued.id())
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert_eq!(roots, [second]);
    // the second alert asking again gets its own collection back
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, second)
        .await
        .expect("locks");
    assert_eq!(
        ace_core::actions::request_collection(&mut locked, &catalog, &collection())
            .await
            .expect("finds it"),
        ace_core::actions::Requested::Collected(queued.id())
    );
    drop(locked);
    tx.rollback().await.expect("rolls back");

    // a prune lets go of the collection's own hold once its retention passed; the alert's stays
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::prune_collections_in(&mut tx, Duration::from_secs(3600))
            .await
            .expect("prunes")
            .is_empty()
    );
    let pruned = ace_core::actions::prune_collections_in(&mut tx, Duration::ZERO)
        .await
        .expect("prunes");
    tx.commit().await.expect("commits");
    assert_eq!(
        pruned.iter().map(|p| p.id).collect::<Vec<_>>(),
        [queued.id()]
    );
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2
         ORDER BY holder_kind, holder_id",
    )
    .bind(ALERT_FILES)
    .bind(&sha256)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert!(
        holds.contains(&("root".to_owned(), second.to_string())),
        "{holds:?}"
    );
    assert!(
        !holds.iter().any(|(kind, _)| kind == "file_collection"),
        "{holds:?}"
    );
    let sha: Sha256 = sha256.parse().expect("a sha256");
    core.bucket
        .store()
        .delete(ALERT_FILES, &sha)
        .await
        .expect("deletes");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A delayed remediation runs again until it completes, a cancel stops one between tries, and a check past
/// its deadline or confirmed by ACE's own removal ends without a try, as ace3's worker finalizes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_retries_cancels_expires_and_supersedes_actions() {
    let (core, catalog) = actions_core(&POOL_HANDLERS).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let remove = |value: &'static str| ace_core::actions::NewRemediation {
        handler: "test",
        observable_type: "test",
        observable_value: value,
        action: ace_sdk::actions::RemediationAction::Remove,
        restore_key: None,
        requested_by: &analyst,
        user: None,
    };
    let delivery = "<n@example.com>|carol@example.com";
    let mut tx = db.begin().await.expect("begins");
    let delayed = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("DELAYED"))
        .await
        .expect("queues");
    let check = |value| ace_core::actions::NewCheck {
        handler: "fake_vendor",
        observable_type: "email_delivery",
        observable_value: value,
        context: None,
    };
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (expired, _) = ace_core::actions::request_check(&mut locked, &catalog, &check(delivery))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(expired)
        .execute(db.pool())
        .await
        .expect("updates");

    // a pool gets the remediation, and the next ask ends the expired check without giving it out
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("a client");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("an action");
    assert_eq!(leased.id, delayed);
    assert!(
        client
            .as_worker("w2")
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    assert_eq!(
        action_state(&core, expired).await,
        ("COMPLETED".to_owned(), Some("EXPIRED".to_owned()), 0)
    );
    // another worker can't end or renew it
    let other = client.as_worker("x");
    let end = ace_sdk::actions::ActionEnd::Remediation {
        result: ace_sdk::actions::RemediatorResult::new(
            ace_sdk::actions::RemediatorStatus::Delayed,
            "later",
        ),
    };
    assert!(matches!(
        other.end_action(delayed, &end).await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));
    // a check's end isn't a remediation's
    let wrong = ace_sdk::actions::ActionEnd::RemediationCheck {
        outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
    };
    assert!(matches!(
        client.end_action(delayed, &wrong).await,
        Err(ace_pool::client::ClientError::Api { status: 400, .. })
    ));
    let ending = std::time::Instant::now();
    client.end_action(delayed, &end).await.expect("ends");
    assert_eq!(
        action_state(&core, delayed).await,
        ("IN_PROGRESS".to_owned(), Some("DELAYED".to_owned()), 1)
    );
    let wait: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions WHERE id = $1",
    )
    .bind(delayed)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    // the delay is 60 s from the end, less the time since, which `since` measures from before it.
    // Postgres's clock and this process's are different clocks, and Postgres's can step while the
    // test runs, so allow `CLOCKS` on both ends; 1 s is far less than the 60 s delay.
    const CLOCKS: f64 = 1.0;
    let since = ending.elapsed().as_secs_f64();
    assert!(
        wait <= 60.0 + CLOCKS && wait >= 60.0 - since - CLOCKS,
        "{wait}, {since} s since the end"
    );
    // a cancel while it waits completes it, and a pool holding it learns at its renewal
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::cancel_in(&mut tx, delayed, "cancelled by alice")
            .await
            .expect("cancels")
    );
    assert!(
        !ace_core::actions::cancel_in(&mut tx, delayed, "again")
            .await
            .expect("cancels")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, delayed).await,
        ("COMPLETED".to_owned(), Some("CANCELLED".to_owned()), 1)
    );
    // a retry queues it again as it was
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::retry_in(&mut tx, &catalog, delayed)
            .await
            .expect("retries")
    );
    tx.commit().await.expect("commits");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the retry");
    assert_eq!(leased.id, delayed);
    let mut tx = db.begin().await.expect("begins");
    ace_core::actions::cancel_in(&mut tx, delayed, "cancelled by alice")
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    let renewal = client.renew_action(delayed).await.expect("renews");
    assert!(renewal.cancelled);
    assert!(matches!(
        client.end_action(delayed, &end).await,
        Err(ace_pool::client::ClientError::LeaseLost(_))
    ));

    // what an action acts on doesn't change once it's queued
    let mut tx = db.begin().await.expect("begins");
    let removal = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("SUCCESS"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE queue.actions SET observable_type = 'email_delivery' WHERE id = $1")
        .bind(removal)
        .execute(db.pool())
        .await
        .expect_err("an action's target doesn't change");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the removal");
    assert_eq!(leased.id, removal);
    client
        .end_action(
            removal,
            &ace_sdk::actions::ActionEnd::Remediation {
                result: ace_sdk::actions::RemediatorResult::new(
                    ace_sdk::actions::RemediatorStatus::Success,
                    "removed",
                ),
            },
        )
        .await
        .expect("ends");
    // a check of an email_delivery ACE removed a minute ago, past the probe's grace of none
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result, updated_at)
         VALUES ('remediation', 'test', 'email_delivery', $1, 'remove', 'COMPLETED', 'SUCCESS', now() - interval '1 minute')",
    )
    .bind(delivery)
    .execute(db.pool())
    .await
    .expect("inserts");
    let mut tx = db.begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (fresh, new) = ace_core::actions::request_check(&mut locked, &catalog, &check(delivery))
        .await
        .expect("queues");
    assert!(new, "the expired one completed, so a new one is queued");
    tx.commit().await.expect("commits");
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    let (status, result, _) = action_state(&core, fresh).await;
    assert_eq!(
        (status.as_str(), result.as_deref()),
        ("COMPLETED", Some("SUPERSEDED"))
    );
    let message: String =
        sqlx::query_scalar("SELECT result_message FROM queue.actions WHERE id = $1")
            .bind(fresh)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        ace_core::actions::superseding_source(Some(&message)).as_deref(),
        Some("ACE")
    );

    // a lease that lapses is taken back and given again
    let mut tx = db.begin().await.expect("begins");
    let lost = ace_core::actions::queue_remediation(&mut tx, &catalog, &remove("SUCCESS"))
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| a.id),
        Some(lost)
    );
    sqlx::query(
        "UPDATE queue.actions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(lost)
    .execute(db.pool())
    .await
    .expect("updates");
    assert_eq!(ace_core::actions::reap_actions(db).await.expect("reaps"), 1);
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| (a.id, a.attempts)),
        Some((lost, 0))
    );
}

// ---- a check's transient errors and a vendor's rate limit (ace3 29d57ba6, bd7e0c0f, 7c5e11b9) ----

/// A probe on ace3's default backoff, 60 s doubling to an hour, allowed 3 tries, whose tries the tests
/// end by hand.
static FLAKY_PROBE: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::RemediationCheck,
    "flaky_vendor",
    "Flaky Vendor",
    "Ended by the test.",
    "email_delivery",
)
.retry(ace_sdk::actions::Retry {
    initial_delay_seconds: 60,
    max_delay_seconds: 3600,
    max_attempts: Some(3),
    deadline_seconds: Some(3600),
})
.supersede_grace_seconds(0);

async fn queue_check(
    core: &Core,
    catalog: &ace_core::actions::ActionCatalog,
    handler: &str,
    root: uuid::Uuid,
    value: &str,
) -> i64 {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let mut locked = ace_core::queue::lock_root(&mut tx, root)
        .await
        .expect("locks");
    let (id, new) = ace_core::actions::request_check(
        &mut locked,
        catalog,
        &ace_core::actions::NewCheck {
            handler,
            observable_type: "email_delivery",
            observable_value: value,
            context: None,
        },
    )
    .await
    .expect("queues");
    assert!(new);
    tx.commit().await.expect("commits");
    id
}

/// Makes an action waiting for its backoff due now.
async fn make_due(core: &Core, id: i64) {
    sqlx::query("UPDATE queue.actions SET run_after = now() WHERE id = $1")
        .bind(id)
        .execute(core.test_db.db().pool())
        .await
        .expect("updates");
}

/// A check's transient errors in a row, and how long after its last try it's due again.
async fn streak_and_wait(core: &Core, id: i64) -> (i32, f64) {
    sqlx::query_as(
        "SELECT error_streak, extract(epoch FROM run_after - updated_at)::float8
         FROM queue.actions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads")
}

async fn tries_on_history(core: &Core, id: i64) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM queue.action_attempts WHERE action_id = $1")
        .bind(id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads")
}

fn check_end(outcome: ace_sdk::actions::ProbeOutcome) -> ace_sdk::actions::ActionEnd {
    ace_sdk::actions::ActionEnd::RemediationCheck { outcome }
}

fn transient() -> ace_sdk::actions::ProbeOutcome {
    ace_sdk::actions::ProbeOutcome::TransientError {
        error: "503 Service Unavailable".to_owned(),
        message: None,
    }
}

fn rate_limited(seconds: f64) -> ace_sdk::actions::ProbeOutcome {
    ace_sdk::actions::ProbeOutcome::RateLimited {
        seconds,
        message: Some("429 Too Many Requests".to_owned()),
    }
}

/// ace3 29d57ba6: the vendor didn't answer a try that failed, so it isn't one of the check's tries. It
/// leaves the check's tries and its place on its backoff as they were and is tried again after the
/// initial delay, doubling with each error in a row; an answer ends the streak; and `max_attempts`
/// errors in a row end the check ERROR. A module's own answer follows the same rule, and a retry
/// starts the check over.
#[tokio::test]
async fn a_checks_transient_errors_back_off_on_their_own_and_spend_no_tries() {
    // the core serves on this test's one thread, so its log is caught here too
    let logs = ace_testkit::LogCapture::this_thread();
    let (core, catalog) = actions_core(&[&FLAKY_PROBE, &FAKE_PROBE]).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let check = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<1@example.com>|bob@example.com",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w").expect("a client");
    let pending = || ace_sdk::actions::ProbeOutcome::Pending { message: None };
    // the outcome, then the check's tries, its errors in a row and the wait before it's due again
    let mut tries_before = 0;
    for (outcome, tries, streak, wait) in [
        (transient(), 0, 1, 60.0),
        (transient(), 0, 2, 120.0),
        // an answer after two errors: its first try, so its backoff's second step
        (pending(), 1, 0, 120.0),
        (transient(), 1, 1, 60.0),
        (transient(), 1, 2, 120.0),
    ] {
        let leased = client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .expect("the check");
        assert_eq!((leased.id, leased.attempts), (check, tries_before));
        client
            .end_action(check, &check_end(outcome.clone()))
            .await
            .expect("ends");
        assert_eq!(
            action_state(&core, check).await,
            ("NEW".to_owned(), None, i32::try_from(tries).expect("small")),
            "after {outcome:?}"
        );
        assert_eq!(
            streak_and_wait(&core, check).await,
            (streak, wait),
            "after {outcome:?}"
        );
        tries_before = tries;
        make_due(&core, check).await;
    }
    // the third error in a row ends it, with one try spent
    client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    client
        .end_action(check, &check_end(transient()))
        .await
        .expect("ends");
    assert_eq!(
        action_state(&core, check).await,
        ("COMPLETED".to_owned(), Some("ERROR".to_owned()), 1)
    );
    let (message, last_error): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT result_message, last_error FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        (message.as_deref(), last_error.as_deref()),
        (
            Some("3 transient errors in a row"),
            Some("503 Service Unavailable")
        )
    );
    // each error is logged at WARN with its streak, and the give-up at ERROR
    let text = logs.text();
    let failed: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("probe failed") && line.contains(&format!("action={check}")))
        .collect();
    assert_eq!(failed.len(), 5, "{text}");
    assert!(
        failed
            .iter()
            .all(|line| line.contains("handler=flaky_vendor")),
        "{text}"
    );
    assert!(
        failed[..4]
            .iter()
            .all(|line| line.contains("WARN") && line.contains("in a row): 503")),
        "{text}"
    );
    assert!(
        failed[4].contains(" ERROR ")
            && failed[4].contains(
                "failed 3 times in a row, giving up: the check ends ERROR: 503 Service Unavailable"
            ),
        "{}",
        failed[4]
    );
    // every try is on its history, answered or not
    assert_eq!(tries_on_history(&core, check).await, 6);
    // a retry starts it over, with no tries and no errors
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::retry_in(&mut tx, &catalog, check)
            .await
            .expect("retries")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, check).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, check).await.0, 0);

    // a module's own try that failed is no try either
    let asked = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<2@example.com>|bob@example.com",
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::record_outcome(&mut tx, &catalog, asked, &transient())
            .await
            .expect("records")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, asked).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, asked).await, (1, 60.0));

    // a module's own rate limit is no try either, and pauses the probe for every pool, where ace3's
    // module path only releases the check
    assert_eq!(paused_until(&core, "flaky_vendor").await, None);
    let mut tx = db.begin().await.expect("begins");
    assert!(
        ace_core::actions::record_outcome(&mut tx, &catalog, asked, &rate_limited(30.0))
            .await
            .expect("records")
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        action_state(&core, asked).await,
        ("NEW".to_owned(), None, 0)
    );
    assert_eq!(streak_and_wait(&core, asked).await, (1, 60.0));
    assert_eq!(tries_on_history(&core, asked).await, 1);
    assert!(paused_until(&core, "flaky_vendor").await.is_some());
    make_due(&core, asked).await;
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
}

/// The pause a rate limit set on a handler, from the database's clock.
async fn paused_until(core: &Core, handler: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    sqlx::query_scalar(
        "SELECT paused_until FROM queue.action_pauses
         WHERE kind = 'remediation_check' AND handler = $1",
    )
    .bind(handler)
    .fetch_optional(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// ace3 bd7e0c0f and 7c5e11b9: a vendor's rate limit isn't a try. The check goes back to the queue with
/// its tries, its errors and its schedule as they were, and nothing on its history; no check of that
/// probe goes to any pool until the pause the vendor asked for ends, at most 240 seconds later, while
/// another probe's still do; a pause is never shortened; a check whose deadline passes during it ends
/// EXPIRED without a try; and the pause is logged at INFO with the probe and the check.
#[tokio::test]
async fn a_rate_limit_pauses_its_probe_everywhere_without_spending_a_try() {
    // the core serves on this test's one thread, so its log is caught here too
    let logs = ace_testkit::LogCapture::this_thread();
    let (core, catalog) = actions_core(&[&FLAKY_PROBE, &FAKE_PROBE]).await;
    let db = core.test_db.db();
    let root = plain_root(&core).await;
    let first = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<1@example.com>|bob@example.com",
    )
    .await;
    let second = queue_check(
        &core,
        &catalog,
        "flaky_vendor",
        root,
        "<2@example.com>|bob@example.com",
    )
    .await;
    let other = queue_check(
        &core,
        &catalog,
        "fake_vendor",
        root,
        "<3@example.com>|bob@example.com",
    )
    .await;
    // a check with an error behind it, to show a rate limit leaves its streak and schedule alone
    sqlx::query("UPDATE queue.actions SET error_streak = 2 WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("updates");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let other_pool = client.as_worker("w2");
    let mut leased = Vec::new();
    for pool in [&client, &other_pool] {
        leased.push(
            pool.lease_action(Duration::ZERO)
                .await
                .expect("leases")
                .expect("a check")
                .id,
        );
    }
    assert_eq!(leased, [first, second]);
    let run_after: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT run_after FROM queue.actions WHERE id = $1")
            .bind(first)
            .fetch_one(db.pool())
            .await
            .expect("reads");

    let ending = std::time::Instant::now();
    client
        .end_action(first, &check_end(rate_limited(1000.0)))
        .await
        .expect("ends");
    assert_eq!(
        action_state(&core, first).await,
        ("NEW".to_owned(), None, 0)
    );
    let row: (
        i32,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT error_streak, updated_at, run_after, result_message, lease_owner IS NULL
             FROM queue.actions WHERE id = $1",
    )
    .bind(first)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        row,
        (
            2,
            None,
            run_after,
            Some("429 Too Many Requests".to_owned()),
            true
        )
    );
    assert_eq!(tries_on_history(&core, first).await, 0);
    // the vendor's 1000 seconds, capped at 240 from the end, less the time since, which `since`
    // measures from before it. Postgres's clock and this process's are different clocks, and
    // Postgres's can step while the test runs, so allow `CLOCKS` on both ends; 1 s is far less
    // than the 240 s cap.
    const CLOCKS: f64 = 1.0;
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM paused_until - now())::float8 FROM queue.action_pauses
         WHERE kind = 'remediation_check' AND handler = 'flaky_vendor'",
    )
    .fetch_one(db.pool())
    .await
    .expect("a pause");
    let since = ending.elapsed().as_secs_f64();
    assert!(
        left <= 240.0 + CLOCKS && left >= 240.0 - since - CLOCKS,
        "{left}, {since} s since the end"
    );
    let pause = paused_until(&core, "flaky_vendor").await;

    // another pool's try that was in flight is refused too, and its shorter pause leaves the longer one
    other_pool
        .end_action(second, &check_end(rate_limited(5.0)))
        .await
        .expect("ends");
    assert_eq!(paused_until(&core, "flaky_vendor").await, pause);
    assert_eq!(
        action_state(&core, second).await,
        ("NEW".to_owned(), None, 0)
    );

    // the other probe's check still goes out, and neither of the paused probe's does, to any pool
    assert_eq!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .map(|a| a.id),
        Some(other)
    );
    for pool in [&client, &other_pool] {
        assert!(
            pool.lease_action(Duration::ZERO)
                .await
                .expect("leases")
                .is_none()
        );
    }

    // a check whose deadline passed during the pause ends without a try
    sqlx::query("UPDATE queue.actions SET deadline_at = now() - interval '1 second' WHERE id = $1")
        .bind(second)
        .execute(db.pool())
        .await
        .expect("updates");
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none()
    );
    assert_eq!(
        action_state(&core, second).await,
        ("COMPLETED".to_owned(), Some("EXPIRED".to_owned()), 0)
    );

    // once the pause is over the check goes out again, its tries as they were
    sqlx::query("UPDATE queue.action_pauses SET paused_until = now() - interval '1 second'")
        .execute(db.pool())
        .await
        .expect("updates");
    let again = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!((again.id, again.attempts), (first, 0));

    // a pause that isn't one is refused, and the check stays leased, with the pause where it was
    let pause = paused_until(&core, "flaky_vendor").await;
    for seconds in [0.0, -1.0] {
        assert!(
            matches!(
                client
                    .end_action(first, &check_end(rate_limited(seconds)))
                    .await,
                Err(ace_pool::client::ClientError::Api { status: 400, .. })
            ),
            "{seconds}"
        );
        let owner: Option<String> =
            sqlx::query_scalar("SELECT lease_owner FROM queue.actions WHERE id = $1")
                .bind(first)
                .fetch_one(db.pool())
                .await
                .expect("reads");
        // the pool `test`'s worker w1
        assert_eq!(owner.as_deref(), Some("test/w1"), "{seconds}");
        assert_eq!(
            paused_until(&core, "flaky_vendor").await,
            pause,
            "{seconds}"
        );
    }

    let text = logs.text();
    let paused = text
        .lines()
        .find(|line| line.contains("rate limit") && line.contains(&format!("action={first}")))
        .unwrap_or_else(|| panic!("no pause logged: {text}"));
    assert!(
        paused.contains("INFO") && paused.contains("handler=flaky_vendor"),
        "{paused}"
    );
    // the in-flight try that didn't move the pause doesn't log one
    assert!(
        !text
            .lines()
            .any(|line| line.contains("rate limit") && line.contains(&format!("action={second}"))),
        "{text}"
    );
}

// ---- a site module's remediation-check write (PLAN.md decision 32) ----

/// Lookups that declare `remediation-check`, which no module of ace-rs's does: the first alone, the
/// second with `smtp-log` too, so a test can send a write that may not come with a delay, and the
/// third declaring the immediate `remediation-check` read.
mod checks {
    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::reads::{Read, ReadKind, RemediationCheck as RemediationCheckRead};
    use ace_sdk::writes::{RemediationCheck, SmtpLog, Write, WriteKind};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    pub struct AsksForACheck;

    impl Module for AsksForACheck {
        const NAME: &'static str = "test_remediation_check";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::EmailDelivery];
        const WRITES: &'static [Write] = &[RemediationCheck::WRITE];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(AsksForACheck)
        }
    }

    impl Lookup for AsksForACheck {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }

    pub struct AlsoLogs;

    impl Module for AlsoLogs {
        const NAME: &'static str = "test_remediation_check_and_log";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::EmailDelivery];
        const WRITES: &'static [Write] = &[RemediationCheck::WRITE, SmtpLog::WRITE];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(AlsoLogs)
        }
    }

    impl Lookup for AlsoLogs {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }

    pub struct ReadsACheck;

    impl Module for ReadsACheck {
        const NAME: &'static str = "test_remediation_check_read";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::EmailDelivery];
        const READS: &'static [Read] = &[RemediationCheckRead::READ];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(ReadsACheck)
        }
    }

    impl Lookup for ReadsACheck {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            let outcome = match ctx.delayed() {
                None => ace_sdk::actions::ProbeOutcome::Pending {
                    message: Some("initial check".to_owned()),
                },
                Some(_) => ace_sdk::actions::ProbeOutcome::NotFound {
                    message: Some("safe verdict".to_owned()),
                },
            };
            let answer = ctx
                .read::<RemediationCheckRead>(&ace_sdk::reads::RemediationCheckRequest {
                    probe: "fake_vendor".to_owned(),
                    context: None,
                    outcome: Some(outcome),
                    create_if_missing: ctx.delayed().is_none(),
                })
                .await?;
            if !answer.recorded && answer.check.as_ref().is_some_and(|c| c.leased) {
                return Ok(Outcome::Delay(
                    ace_sdk::Delay::new(
                        std::time::Duration::ZERO,
                        std::time::Duration::from_secs(3600),
                    )
                    .with_state(&serde_json::json!({"retrying": true}))?,
                ));
            }
            if ctx.delayed().is_none() {
                return Ok(Outcome::Delay(
                    ace_sdk::Delay::new(
                        std::time::Duration::ZERO,
                        std::time::Duration::from_secs(3600),
                    )
                    .with_state(&serde_json::json!({"queued": true}))?,
                ));
            }
            Ok(Outcome::Skipped(format!("recorded={}", answer.recorded)))
        }
    }
}

/// A core whose catalog has the test modules that ask for a check and the fake probe.
async fn check_core() -> Core {
    let names = [
        "test_remediation_check",
        "test_remediation_check_and_log",
        "test_remediation_check_read",
        "archive",
    ];
    let mut entries: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    entries.push(FAKE_PROBE.pool_entry());
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_PROBE, &ace_sdk::actions::TEST_REMEDIATOR])
            .expect("a catalog");
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<checks::AsksForACheck>(),
            ace_sdk::Manifest::lookup::<checks::AlsoLogs>(),
            ace_sdk::Manifest::lookup::<checks::ReadsACheck>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                names.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config.actions(catalog)
        },
    )
    .await
}

/// The checks of a root: id, status, result, tries, context and events.
async fn checks_of(
    core: &Core,
    root: uuid::Uuid,
) -> Vec<(
    i64,
    String,
    Option<String>,
    i32,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
)> {
    sqlx::query_as(
        "SELECT a.id, a.status, a.result, a.attempts, a.context, a.events FROM queue.actions a
         JOIN queue.action_roots r ON r.action_id = a.id
         WHERE r.root_id = $1 AND a.kind = 'remediation_check' ORDER BY a.id",
    )
    .bind(root)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

const DELIVERY: &str = "<m@example.com>|bob@example.com";

fn check_write(body: serde_json::Value) -> ace_sdk::writes::WireWrite {
    ace_sdk::writes::WireWrite {
        write: "remediation-check".to_owned(),
        body,
    }
}

/// PLAN.md decision 32: a module's `remediation-check` queues a check of its own observable for its
/// root, with its context, and records its answer as a try, with a delay as with a skip; the next run
/// finds the pending check again rather than queueing a second, as ace3's module does, and its answer
/// is the check's next try.
#[tokio::test]
async fn a_module_s_remediation_check_is_queued_once_and_its_answers_are_tries() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let context = serde_json::json!({"event_time": "2026-11-20T10:00:00+00:00"});
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 0.0,
                state: serde_json::json!({"attempts": 1}),
                scan: None,
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "context": context,
                    "outcome": {"outcome": "pending", "message": "nothing yet"},
                }))],
            },
        )
        .await
        .expect("the delay lands with its write");
    assert_eq!(
        common::task_of(&core, root, "test_remediation_check")
            .await
            .0,
        "delayed"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    let (check, status, result, attempts, kept, _) = checks[0].clone();
    assert_eq!((status.as_str(), result, attempts), ("NEW", None, 1));
    assert_eq!(kept, Some(context));
    let (handler, value): (String, String) =
        sqlx::query_as("SELECT handler, observable_value FROM queue.actions WHERE id = $1")
            .bind(check)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(
        (handler.as_str(), value.as_str()),
        ("fake_vendor", DELIVERY)
    );

    // the next run finds the pending check and records its answer as the next try
    let task = lease_one(&client, "test_remediation_check").await;
    let event = serde_json::json!({
        "source": "Fake Vendor", "event_type": "moved", "timestamp": "2026-11-20T10:05:00Z",
        "description": "Moved", "target": "bob@example.com",
    });
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "later"},
                    "outcome": {"outcome": "found_events", "events": [event]},
                }))],
            },
        )
        .await
        .expect("ends");
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1, "one check for the probe, target and alert");
    let (again, status, result, attempts, kept, events) = checks[0].clone();
    assert_eq!(again, check);
    assert_eq!(
        (status.as_str(), result.as_deref(), attempts),
        ("COMPLETED", Some("CONFIRMED"), 2)
    );
    assert_eq!(
        kept.expect("kept")["event_time"],
        "2026-11-20T10:00:00+00:00",
        "the pending check keeps its own"
    );
    assert_eq!(events.expect("events")[0]["event_type"], "moved");
    let tries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM queue.action_attempts WHERE action_id = $1")
            .bind(check)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts");
    assert_eq!(tries, 2);

    // with the check ended, another root's module queues one of its own, for that root alone
    let other = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({"probe": "fake_vendor"}))],
            },
        )
        .await
        .expect("ends");
    let theirs = checks_of(&core, other).await;
    assert_eq!(theirs.len(), 1);
    assert_ne!(theirs[0].0, check);
    assert_eq!(
        (theirs[0].1.as_str(), theirs[0].3),
        ("NEW", 0),
        "queued, no answer recorded"
    );
    assert_eq!(checks_of(&core, root).await.len(), 1);
}

/// A pool holding the check decides its try: a module's answer then queues nothing new and records
/// nothing.
#[tokio::test]
async fn a_module_s_answer_leaves_a_check_a_pool_holds() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 0.0,
                state: serde_json::Value::Null,
                scan: None,
                writes: vec![check_write(serde_json::json!({"probe": "fake_vendor"}))],
            },
        )
        .await
        .expect("delays");
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    let task = lease_one(&client, "test_remediation_check").await;
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "asked".to_owned(),
                writes: vec![check_write(serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                }))],
            },
        )
        .await
        .expect("ends");
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        (checks[0].0, checks[0].1.as_str(), checks[0].3),
        (leased.id, "NEW", 0)
    );
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("the pool's try ends");
    assert_eq!(checks_of(&core, root).await[0].3, 1);
}

/// A `remediation-check` is refused, failing the task with nothing written, from a module that
/// doesn't declare it (403), with a body that doesn't read (400), naming a probe the core hasn't or a
/// handler that isn't a probe (403), with a context past its bound (403), with a rate limit that
/// pauses 0 seconds or less (403), asking twice for one probe (403), or beside a write that can't come
/// with a delay (403).
#[tokio::test]
async fn a_remediation_check_is_refused_as_the_contract_says() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let big = "x".repeat(ace_sdk::writes::MAX_CHECK_CONTEXT_BYTES);
    let probe = |body| check_write(body);
    let skip = |writes| ace_sdk::wire::TaskEnd::Skipped {
        reason: "asked".to_owned(),
        writes,
    };
    let delay = |writes| ace_sdk::wire::TaskEnd::Delay {
        after_seconds: 0.0,
        state: serde_json::Value::Null,
        scan: None,
        writes,
    };
    let refusals = [
        (
            "archive",
            skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": 5}))]),
            400,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(
                serde_json::json!({"probe": "fake_vendor", "context": [1]}),
            )]),
            400,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": "no_such_vendor"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({"probe": "test"}))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(
                serde_json::json!({"probe": "fake_vendor", "context": {"big": big}}),
            )]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": 0},
            }))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![probe(serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": -1.5},
            }))]),
            403,
        ),
        (
            "test_remediation_check",
            skip(vec![
                probe(serde_json::json!({"probe": "fake_vendor"})),
                probe(serde_json::json!({"probe": "fake_vendor"})),
            ]),
            403,
        ),
        (
            "test_remediation_check_and_log",
            delay(vec![
                probe(serde_json::json!({"probe": "fake_vendor"})),
                ace_sdk::writes::WireWrite {
                    write: "smtp-log".to_owned(),
                    body: serde_json::json!({"rows": []}),
                },
            ]),
            403,
        ),
    ];
    for (module, end, expected) in refusals {
        let root = root_of(
            &core,
            ace_results::ObservableKind::EmailDelivery,
            &[DELIVERY],
            module,
        )
        .await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &end).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert!(
            checks_of(&core, root).await.is_empty(),
            "{module}: nothing written"
        );
    }
    // a probe of another type than the task's observable's is refused too
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let refused = client
        .end(
            task.id,
            &skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert!(checks_of(&core, root).await.is_empty());
    // a lease lost before the end writes nothing
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check").await;
    let lost = client
        .as_worker("w2")
        .end(
            task.id,
            &skip(vec![probe(serde_json::json!({"probe": "fake_vendor"}))]),
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert!(checks_of(&core, root).await.is_empty());
}

/// Ticket #69: a module calling the immediate `remediation-check` read learns whether the core
/// queued a check, recorded its outcome, or refused the try because a probe pool holds the lease
/// or the check already ended.
#[tokio::test]
async fn a_remediation_check_read_answers_whether_the_try_was_recorded_and_why() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    // With create_if_missing = false and no check yet, nothing is queued.
    let missing: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("missing check read succeeds"),
    )
    .expect("parses");
    assert_eq!(
        missing,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    // Creating a check with outcome = None queues it with 0 tries and frozen context.
    let context = serde_json::json!({"event_time": "2026-12-10T10:00:00+00:00"});
    let queued: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": context,
                }),
                false,
            )
            .await
            .expect("queue-only read succeeds"),
    )
    .expect("parses");
    assert!(queued.created);
    assert!(!queued.recorded);
    let check = queued.check.expect("a check");
    assert_eq!(check.status, "NEW");
    assert_eq!(check.result, None);
    assert_eq!(check.attempts, 0);
    assert_eq!(check.max_attempts, Some(5));
    assert!(!check.leased);

    // A second call in the same task reuses the pending check, keeps its original context, and
    // records a Pending outcome as try 1.
    let first_try: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "later"},
                    "outcome": {"outcome": "pending", "message": "not seen yet"},
                }),
                false,
            )
            .await
            .expect("first try succeeds"),
    )
    .expect("parses");
    assert!(!first_try.created);
    assert!(first_try.recorded);
    let state = first_try.check.expect("the check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.result, None);
    assert_eq!(state.result_message.as_deref(), Some("not seen yet"));
    assert_eq!(state.attempts, 1);
    assert!(!state.leased);
    assert_eq!(
        checks_of(&core, root).await[0].4,
        Some(context),
        "pending check keeps its original context"
    );

    // TransientError and RateLimited are recorded without spending a try, and RateLimited pauses
    // the handler.
    let transient: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {
                        "outcome": "transient_error",
                        "error": "503",
                        "message": "vendor down",
                    },
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("transient error succeeds"),
    )
    .expect("parses");
    assert!(transient.recorded);
    let state = transient.check.expect("the check");
    assert_eq!((state.status.as_str(), state.attempts), ("NEW", 1));
    assert_eq!(streak_and_wait(&core, check.id).await.0, 1);

    let limited: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {
                        "outcome": "rate_limited",
                        "seconds": 30.0,
                        "message": "429",
                    },
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("rate limit succeeds"),
    )
    .expect("parses");
    assert!(limited.recorded);
    let state = limited.check.expect("the check");
    assert_eq!((state.status.as_str(), state.attempts), ("NEW", 1));
    assert_eq!(state.result_message.as_deref(), Some("429"));
    let paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM queue.action_pauses
                        WHERE kind = 'remediation_check' AND handler = 'fake_vendor'
                          AND paused_until > now())",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads pause");
    assert!(paused, "rate limit pauses the probe");
    // Clear the pause and make the check due so the probe pool can lease it.
    sqlx::query("DELETE FROM queue.action_pauses WHERE handler = 'fake_vendor'")
        .execute(core.test_db.db().pool())
        .await
        .expect("clears pause");
    make_due(&core, check.id).await;

    // A probe pool leases the check: the module's verdict is refused with leased = true.
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!(leased.id, check.id);

    let refused: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "safe verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("refused try still answers 200 with recorded=false"),
    )
    .expect("parses");
    assert!(!refused.created);
    assert!(!refused.recorded);
    let state = refused.check.expect("the leased check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.result, None);
    assert_eq!(state.attempts, 1);
    assert!(state.leased);

    // An expired lease does not block recording: simulate an expired lease, then restore active
    // lease behavior by letting a fresh lease end first.
    sqlx::query(
        "UPDATE queue.actions SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(check.id)
    .execute(core.test_db.db().pool())
    .await
    .expect("expires action lease");
    let after_expiry: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "after expired lease"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("expired lease allows recording"),
    )
    .expect("parses");
    assert!(after_expiry.recorded);
    let state = after_expiry.check.expect("the check");
    assert_eq!(state.attempts, 2);
    assert!(!state.leased);

    // Probe leases again and finishes with Pending (try 3), then the module records NotFound (try 4).
    make_due(&core, check.id).await;
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("probe ends");
    let retried: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "safe verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("retry succeeds"),
    )
    .expect("parses");
    assert!(!retried.created);
    assert!(retried.recorded);
    let state = retried.check.expect("the completed check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "COMPLETED");
    assert_eq!(state.result.as_deref(), Some("NOT_FOUND"));
    assert_eq!(state.attempts, 4);
    assert!(!state.leased);

    // A late verdict with create_if_missing = false leaves the ended check alone and queues no
    // second check.
    let late: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found", "message": "late verdict"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("late read succeeds"),
    )
    .expect("parses");
    assert!(!late.created);
    assert!(!late.recorded);
    let state = late.check.expect("the ended check");
    assert_eq!(state.id, check.id);
    assert_eq!(state.status, "COMPLETED");
    assert_eq!(state.result.as_deref(), Some("NOT_FOUND"));
    assert_eq!(state.attempts, 4);
    assert!(!state.leased);
    assert_eq!(checks_of(&core, root).await.len(), 1);

    // With create_if_missing = true after completion, a new check is queued (matching request_check).
    let fresh: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "create_if_missing": true,
                }),
                false,
            )
            .await
            .expect("fresh check succeeds"),
    )
    .expect("parses");
    assert!(fresh.created);
    assert!(!fresh.recorded);
    let fresh_id = fresh.check.expect("new check").id;
    assert_ne!(fresh_id, check.id);
    assert_eq!(checks_of(&core, root).await.len(), 2);

    // With both a completed check and a newer unfinished check in the same root, both replay
    // (`latest_check`) and `create_if_missing: false` (`record_check_try`) select the unfinished
    // check (`fresh_id`), not the older completed check.
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("replay read succeeds"),
    )
    .expect("parses");
    assert!(!replayed.created);
    assert!(!replayed.recorded);
    let replayed_state = replayed.check.expect("replayed check");

    let on_fresh: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "on fresh"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("retry on fresh check succeeds"),
    )
    .expect("parses");
    assert!(!on_fresh.created);
    let on_fresh_state = on_fresh.check.expect("selected check");
    assert_eq!(
        (
            replayed_state.id,
            replayed_state.status.as_str(),
            on_fresh.recorded,
            on_fresh_state.id,
            on_fresh_state.status.as_str(),
            on_fresh_state.attempts,
        ),
        (fresh_id, "NEW", true, fresh_id, "NEW", 1),
        "replay and create_if_missing=false must pick the active check over the completed one"
    );

    // Another root on the same DELIVERY observable does not see or reuse the first root's pending
    // check: create_if_missing = false and replay return check = None, and create_if_missing = true
    // queues a distinct check attached only to the second root.
    let other_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let other_task = lease_one(&client, "test_remediation_check_read").await;
    let other_missing: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": false,
                }),
                false,
            )
            .await
            .expect("second root create_if_missing=false succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_missing,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    let other_replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("second root replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, other_root).await.is_empty());

    let other_created: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "create_if_missing": true,
                }),
                false,
            )
            .await
            .expect("second root create_if_missing=true succeeds"),
    )
    .expect("parses");
    assert!(other_created.created);
    assert!(!other_created.recorded);
    let other_check_id = other_created.check.expect("distinct check").id;
    assert_ne!(other_check_id, check.id);
    assert_ne!(other_check_id, fresh_id);
    let other_checks = checks_of(&core, other_root).await;
    assert_eq!(other_checks.len(), 1);
    assert_eq!(other_checks[0].0, other_check_id);
    assert_eq!(
        checks_of(&core, root).await.len(),
        2,
        "second root's check is not attached to the first root"
    );
}

/// Ticket #69 end-to-end: a lookup module calling `TaskContext::read::<RemediationCheck>` delays
/// when a probe pool holds the check's lease and records its verdict once the probe releases it.
#[tokio::test]
async fn a_lookup_module_retries_a_refused_remediation_check_verdict_until_the_probe_releases_it() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let modules = ace_pool::modules::Modules::new().with_lookup(
        ace_pool::modules::Entry::<checks::ReadsACheck>::lookup(None, &ace_sdk::Secrets::new())
            .expect("the module"),
    );
    let run_once = || {
        let client = client.clone();
        let modules = &modules;
        async move {
            let task = lease_one(&client, "test_remediation_check_read").await;
            let dir = tempfile::tempdir().expect("tempdir");
            let outputs = std::sync::Arc::new(
                ace_sdk::LocalFileStore::new(dir.path().join("outputs")).expect("store"),
            );
            let run = ace_pool::modules::Run {
                task: &task,
                input: None,
                email_parts: &[],
                tree_files: None,
                outputs,
                cancel: tokio_util::sync::CancellationToken::new(),
                contained: false,
                reader: Some(std::sync::Arc::new(client.reads())),
                tools: None,
                scan_output: None,
                task_dir: None,
            };
            let end = modules
                .lookup("test_remediation_check_read")
                .expect("module")
                .run(run)
                .await
                .end;
            client.end(task.id, &end).await.expect("ends task");
            end
        }
    };

    // Run 1: queues the check with Pending and delays.
    let end1 = run_once().await;
    assert!(
        matches!(end1, ace_sdk::wire::TaskEnd::Delay { .. }),
        "{end1:?}"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    let check_id = checks[0].0;
    assert_eq!((checks[0].1.as_str(), checks[0].3), ("NEW", 1));

    // Probe leases the check.
    make_due(&core, check_id).await;
    let probe = client.as_worker("probe");
    let leased = probe
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("the check");
    assert_eq!(leased.id, check_id);

    // Run 2: module sees recorded=false, leased=true and delays to retry.
    let end2 = run_once().await;
    assert!(
        matches!(end2, ace_sdk::wire::TaskEnd::Delay { .. }),
        "{end2:?}"
    );
    assert_eq!(checks_of(&core, root).await[0].3, 1);

    // Probe releases its lease with Pending (try 2).
    probe
        .end_action(
            leased.id,
            &ace_sdk::actions::ActionEnd::RemediationCheck {
                outcome: ace_sdk::actions::ProbeOutcome::Pending { message: None },
            },
        )
        .await
        .expect("probe ends");

    // Run 3: module retries, records NotFound (try 3), and finishes.
    let end3 = run_once().await;
    assert!(
        matches!(&end3, ace_sdk::wire::TaskEnd::Skipped { reason, .. } if reason == "recorded=true"),
        "{end3:?}"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        (
            checks[0].0,
            checks[0].1.as_str(),
            checks[0].2.as_deref(),
            checks[0].3
        ),
        (check_id, "COMPLETED", Some("NOT_FOUND"), 3)
    );
}

/// The `remediation-check` read obeys the read contract's refusals (401, 409, 400, 403) and
/// validates probe, observable type, context size, event count, and rate-limit pause, writing
/// nothing on any refusal.
#[tokio::test]
async fn a_remediation_check_read_is_refused_as_the_contract_says() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let undeclared_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "archive",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;
    let undeclared = lease_one(&client, "archive").await;

    assert_refusals(
        &core,
        task.id,
        "remediation-check",
        serde_json::json!({"probe": "fake_vendor", "create_if_missing": false}),
        serde_json::json!({"probe": "no_such_vendor"}),
        undeclared.id,
    )
    .await;
    assert!(checks_of(&core, root).await.is_empty());
    assert!(checks_of(&core, undeclared_root).await.is_empty());

    // Fresh task for body and bound refusals.
    let root2 = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task2 = lease_one(&client, "test_remediation_check_read").await;
    let big = "x".repeat(ace_sdk::writes::MAX_CHECK_CONTEXT_BYTES);
    let too_many_events: Vec<serde_json::Value> = (0..=ace_sdk::actions::MAX_EVENTS)
        .map(|i| {
            serde_json::json!({
                "source": "Fake Vendor",
                "event_type": "moved",
                "timestamp": "2026-12-10T10:00:00Z",
                "description": format!("e{i}"),
                "target": "bob@example.com",
            })
        })
        .collect();
    let refusals = [
        (serde_json::json!({"probe": 5}), 400),
        (
            serde_json::json!({"probe": "fake_vendor", "context": [1]}),
            400,
        ),
        (
            serde_json::json!({"probe": "fake_vendor", "unknown": true}),
            400,
        ),
        (serde_json::json!({"probe": "test"}), 403),
        (
            serde_json::json!({"probe": "fake_vendor", "context": {"big": big}}),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "found_events", "events": too_many_events},
            }),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": 0},
            }),
            403,
        ),
        (
            serde_json::json!({
                "probe": "fake_vendor",
                "outcome": {"outcome": "rate_limited", "seconds": -1.5},
            }),
            403,
        ),
    ];
    for (body, expected) in refusals {
        let got = status(
            &client
                .read(task2.id, "remediation-check", &body, false)
                .await,
        );
        assert_eq!(got, Some(expected), "{body}");
    }
    assert!(checks_of(&core, root2).await.is_empty());

    // Wrong observable type is refused (403).
    let fqdn_root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_remediation_check_read",
    )
    .await;
    let fqdn_task = lease_one(&client, "test_remediation_check_read").await;
    assert_eq!(
        status(
            &client
                .read(
                    fqdn_task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor"}),
                    false,
                )
                .await
        ),
        Some(403)
    );
    assert!(checks_of(&core, fqdn_root).await.is_empty());

    // A missing root is refused cleanly as ActionError::Invalid rather than a foreign-key error.
    let catalog = ace_core::actions::ActionCatalog::new(&[&FAKE_PROBE]).expect("catalog");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let err = ace_core::actions::record_check_try(
        &mut tx,
        &catalog,
        uuid::Uuid::new_v4(),
        &ace_core::actions::NewCheck {
            handler: "fake_vendor",
            observable_type: "email_delivery",
            observable_value: DELIVERY,
            context: None,
        },
        None,
        true,
    )
    .await
    .expect_err("missing root is refused");
    assert!(
        matches!(err, ace_core::actions::ActionError::Invalid(_)),
        "{err:?}"
    );
    tx.rollback().await.expect("rolls back");
}

/// On `ace task replay` (`/api/admin/v1/tasks/{id}/reads/remediation-check`), validation still
/// runs, but no check is created, updated, or paused; the root's current check state is returned
/// read-only with `created = false` and `recorded = false`.
#[tokio::test]
async fn a_remediation_check_read_skips_mutations_on_replay_and_validates_requests() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    // Without admin token, the replay route returns 401.
    assert_eq!(
        status(
            &client
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor"}),
                    true,
                )
                .await
        ),
        Some(401)
    );

    // Replay with no existing check and create_if_missing = true mutates nothing.
    let empty: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"event_time": "2026-12-10T10:00:00+00:00"},
                    "outcome": {"outcome": "not_found"},
                    "create_if_missing": true,
                }),
                true,
            )
            .await
            .expect("replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        empty,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    // Replay still validates bad bodies (400) and bad probes / bounds (403).
    assert_eq!(
        status(
            &admin
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "no_such_vendor"}),
                    true,
                )
                .await
        ),
        Some(403)
    );
    assert_eq!(
        status(
            &admin
                .read(
                    task.id,
                    "remediation-check",
                    &serde_json::json!({"probe": "fake_vendor", "unknown": 1}),
                    true,
                )
                .await
        ),
        Some(400)
    );

    // Create a real check via the worker route, then replay a RateLimited and a NotFound outcome:
    // neither updates the row, writes an attempt, nor pauses the handler.
    let created: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                false,
            )
            .await
            .expect("creates check"),
    )
    .expect("parses");
    let check_id = created.check.expect("check").id;

    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "rate_limited", "seconds": 60.0, "message": "429"},
                }),
                true,
            )
            .await
            .expect("replay succeeds"),
    )
    .expect("parses");
    assert!(!replayed.created);
    assert!(!replayed.recorded);
    let state = replayed.check.expect("existing check");
    assert_eq!(state.id, check_id);
    assert_eq!(state.status, "NEW");
    assert_eq!(state.attempts, 0);
    assert!(!state.leased);
    assert_eq!(tries_on_history(&core, check_id).await, 0);
    let paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM queue.action_pauses WHERE handler = 'fake_vendor')",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads pauses");
    assert!(!paused, "replay must not pause the probe");

    // A second root on the same DELIVERY observable sees check = None on replay rather than the
    // first root's pending check.
    let other_root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let other_task = lease_one(&client, "test_remediation_check_read").await;
    let other_replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(
                other_task.id,
                "remediation-check",
                &serde_json::json!({"probe": "fake_vendor"}),
                true,
            )
            .await
            .expect("second root replay succeeds"),
    )
    .expect("parses");
    assert_eq!(
        other_replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, other_root).await.is_empty());
}

/// Issue #54 lock order: `remediation-check` read locks the root (`FOR KEY SHARE`) before
/// `lock_target`, matching a task end landing a `remediation-check` write in the same root, so the
/// two never deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remediation_check_read_and_a_landing_in_the_same_root_both_commit() {
    let core = check_core().await;
    let db = core.test_db.db();
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    // Also queue a task of `test_remediation_check` on the same root and observable.
    let obs_id: i64 =
        sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1 AND value = $2")
            .bind(root)
            .bind(DELIVERY)
            .fetch_one(db.pool())
            .await
            .expect("reads observable");
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(
        &mut tx,
        root,
        ace_core::tree::ObservableId(obs_id),
        "test_remediation_check",
    )
    .await
    .expect("queues second module");
    tx.commit().await.expect("commits");

    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let read_task = lease_one(&client, "test_remediation_check_read").await;
    let write_task = lease_one(&client, "test_remediation_check").await;

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;

    let write_client = client.clone();
    let write_fut = tokio::spawn(async move {
        write_client
            .end(
                write_task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "asked".to_owned(),
                    writes: vec![check_write(serde_json::json!({
                        "probe": "fake_vendor",
                        "outcome": {"outcome": "pending", "message": "from write"},
                    }))],
                },
            )
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the task end").await;

    let read_client = client.clone();
    let read_fut = tokio::spawn(async move {
        read_client
            .read(
                read_task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "outcome": {"outcome": "pending", "message": "from read"},
                }),
                false,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the remediation-check read").await;

    holder.rollback().await.expect("releases root lock");
    // hang guard: both go on once the root's row is released, or Postgres's deadlock detector
    // aborts one within deadlock_timeout; this only stops a lost wake hanging the run
    let (read_res, write_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(read_fut, write_fut)
    })
    .await
    .expect("both end");
    assert_eq!(read_res.expect("doesn't panic"), Ok(()));
    assert_eq!(write_res.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1, "both operated on the single check");
}

/// R1-1: NUL bytes in a `remediation-check` read's `context` and `FoundEvents` are replaced with
/// U+FFFD before Postgres writes JSONB, matching `remediation-check` writes.
#[tokio::test]
async fn a_remediation_check_read_strips_nul_bytes_from_context_and_events() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    let answer: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(
                task.id,
                "remediation-check",
                &serde_json::json!({
                    "probe": "fake_vendor",
                    "context": {"sub\0ject": "hello\0world"},
                    "outcome": {
                        "outcome": "found_events",
                        "message": "found\0one",
                        "events": [{
                            "source": "Fake\0Vendor",
                            "event_type": "moved",
                            "timestamp": "2026-12-10T10:00:00Z",
                            "description": "moved\0it",
                            "target": "bob\0@example.com",
                        }],
                    },
                }),
                false,
            )
            .await
            .expect("NUL bytes in remediation-check read are stripped"),
    )
    .expect("parses");
    assert!(answer.created);
    assert!(answer.recorded);
    let check = answer.check.expect("a check");
    assert_eq!(check.status, "COMPLETED");
    assert_eq!(check.result.as_deref(), Some("CONFIRMED"));
    assert_eq!(check.result_message.as_deref(), Some("found\u{fffd}one"));

    let checks = checks_of(&core, root).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(
        checks[0].4,
        Some(serde_json::json!({"sub\u{fffd}ject": "hello\u{fffd}world"}))
    );
    let events: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT events FROM queue.actions WHERE id = $1")
            .bind(check.id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads events");
    let events = events.expect("events stored");
    assert_eq!(events[0]["source"], "Fake\u{fffd}Vendor");
    assert_eq!(events[0]["description"], "moved\u{fffd}it");
    assert_eq!(events[0]["target"], "bob\u{fffd}@example.com");
}

/// R1-2: both the worker and admin replay read routes accept a `FoundEvents` body larger than
/// Axum's 2 MiB default, up to `MAX_ACTION_END_BYTES` (8 MiB), matching `end_action`.
#[tokio::test]
async fn a_remediation_check_read_accepts_large_found_events_up_to_action_end_limit() {
    let core = check_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin");
    let root = root_of(
        &core,
        ace_results::ObservableKind::EmailDelivery,
        &[DELIVERY],
        "test_remediation_check_read",
    )
    .await;
    let task = lease_one(&client, "test_remediation_check_read").await;

    let padding = "x".repeat(3000);
    let events: Vec<serde_json::Value> = (0..900)
        .map(|i| {
            serde_json::json!({
                "source": "Fake Vendor",
                "event_type": "moved",
                "timestamp": "2026-12-10T10:00:00Z",
                "description": format!("e{i}-{padding}"),
                "target": "bob@example.com",
            })
        })
        .collect();
    let body = serde_json::json!({
        "probe": "fake_vendor",
        "outcome": {
            "outcome": "found_events",
            "events": events,
            "message": "confirmed",
        },
    });
    let encoded_len = serde_json::to_vec(&body).expect("encodes").len();
    assert!(
        encoded_len > 2 * 1024 * 1024,
        "payload must exceed Axum's 2 MiB default ({encoded_len} bytes)"
    );

    let replayed: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        admin
            .read(task.id, "remediation-check", &body, true)
            .await
            .expect("replay route accepts >2 MiB FoundEvents"),
    )
    .expect("parses");
    assert_eq!(
        replayed,
        ace_sdk::reads::RemediationCheckAnswer {
            check: None,
            created: false,
            recorded: false,
        }
    );
    assert!(checks_of(&core, root).await.is_empty());

    let answer: ace_sdk::reads::RemediationCheckAnswer = serde_json::from_value(
        client
            .read(task.id, "remediation-check", &body, false)
            .await
            .expect("worker route accepts >2 MiB FoundEvents"),
    )
    .expect("parses");
    assert!(answer.created);
    assert!(answer.recorded);
    let check = answer.check.expect("a check");
    assert_eq!(check.status, "COMPLETED");
    assert_eq!(check.result.as_deref(), Some("CONFIRMED"));
    assert_eq!(checks_of(&core, root).await.len(), 1);
}

// ---- svs_yara_sample_capture: the svs-capture-state read and the svs-capture write (PLAN.md 7.10
// batch 2) ----

const SVS_RULE: &str = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";

/// A core whose pools run SVS's capture and archive, which declares no read or write.
async fn svs_core() -> Core {
    let modules = ["svs_yara_sample_capture", "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([ace_mod_svs::MANIFEST, ace_mod_archive::MANIFEST]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await
}

/// An alert of `disposition` with a file the bucket holds for it at `dir/invoice.doc`, the YARA module's
/// result and its detection of `SVS_RULE` on the file, and a task of `module` on it. Returns the root and
/// the file's sha256.
async fn svs_root(core: &Core, module: &str, disposition: &str) -> (uuid::Uuid, String) {
    use ace_core::tree;
    let db = core.test_db.db();
    let root = tree::NewRoot::new("dispositioned");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let bytes = format!("svs sample {}", uuid::Uuid::new_v4()).into_bytes();
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            &bytes,
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the file")
        .object
        .sha256
        .to_hex();
    let mut tx = db.begin().await.expect("begins");
    let id = tree::upsert_observable(
        &mut tx,
        root.id,
        &ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.clone()),
    )
    .await
    .expect("adds")
    .id;
    tree::add_file(
        &mut tx,
        root.id,
        id,
        "dir/invoice.doc",
        &["source=email".to_owned()],
    )
    .await
    .expect("records the file");
    let scan: ace_results::types::yara::ScanResult = serde_json::from_value(serde_json::json!({
        "rule": "svs_rule", "namespace": "unittest", "meta": {"uuid": SVS_RULE},
        "tags": [], "commit": "c", "target": "dir/invoice.doc", "strings": [],
        "context": [], "match_context": [],
    }))
    .expect("a scan result");
    let yara = ace_results::ResultEnvelope::new(ace_results::types::yara::YaraScanResults {
        scan_results: vec![scan],
    })
    .to_raw()
    .expect("JSON");
    tree::insert_result(&mut tx, root.id, id, "yara_scanner_v3_4", &yara)
        .await
        .expect("the YARA result");
    sqlx::query(
        "INSERT INTO analysis.detections
             (root_id, observable_id, description, details, signature_uuid, signature_version,
              signature_family)
         VALUES ($1, $2, 'dir/invoice.doc matched yara rule svs_rule', $3, $4, 'c', 'yara')",
    )
    .bind(root.id)
    .bind(id.0)
    .bind(serde_json::json!({
        "sha256": sha256, "rule": "svs_rule", "namespace": "unittest", "rule_uuid": SVS_RULE,
    }))
    .bind(SVS_RULE)
    .execute(tx.conn())
    .await
    .expect("a detection");
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now(), disposition = $2,
             dispositioned_by = '{\"kind\": \"internal\", \"id\": \"test\"}'
         WHERE id = $1",
    )
    .bind(root.id)
    .bind(disposition)
    .execute(tx.conn())
    .await
    .expect("dispositions it");
    ace_core::queue::enqueue(&mut tx, root.id, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    (root.id, sha256)
}

/// `svs-capture-state` answers what ace3's capture reads of its database, for the task's own file only:
/// the disposition and its class, the unreviewed run, the file's paths and detections, the deletion and
/// what's captured; past its bound it says it cut the detections; and the refusals every read makes.
#[tokio::test]
async fn svs_capture_state_answers_for_the_task_s_own_file_and_refuses_the_rest() {
    let core = svs_core().await;
    let (root, sha256) = svs_root(&core, "svs_yara_sample_capture", "DELIVERY").await;
    let (_, elsewhere) = svs_root(&core, "archive", "DELIVERY").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["svs_yara_sample_capture".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    let answer = client
        .read(task.id, "svs-capture-state", &serde_json::json!({}), false)
        .await
        .expect("answers");
    assert_eq!(answer["alert"], true);
    assert_eq!(answer["disposition"], "DELIVERY");
    assert_eq!(answer["classified"], true);
    assert_eq!(answer["unreviewed_run"], false);
    assert_eq!(
        answer["paths"],
        serde_json::json!([{"path": "dir/invoice.doc", "yara_meta": ["source=email"]}])
    );
    assert_eq!(answer["detections"][0]["signature_uuid"], SVS_RULE);
    assert_eq!(answer["detections"][0]["details"]["rule"], "svs_rule");
    assert_eq!(answer["detections_truncated"], false);
    assert_eq!(answer["deleted"], false);
    assert_eq!(answer["captures"], serde_json::json!([]));

    // an unclassified disposition, a deletion and a capture show
    let db = core.test_db.db();
    sqlx::query("UPDATE analysis.roots SET disposition = 'REVIEWED' WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("dispositions it");
    sqlx::query(
        "INSERT INTO svs.yara_captures
             (root_id, sha256, rule_uuid, rule_name, signature_version, file_path, state,
              missing_reason)
         VALUES ($1, $2, $3, 'svs_rule', 'c', 'dir/invoice.doc', 'missing', 'file')",
    )
    .bind(root)
    .bind(&sha256)
    .bind(SVS_RULE)
    .execute(db.pool())
    .await
    .expect("a capture");
    sqlx::query(
        "INSERT INTO svs.sample_deletions (sha256, deleted_by, reason, rule_uuids, capture_count)
         VALUES ($1, '{\"kind\": \"internal\", \"id\": \"test\"}', 'privacy', '{}', 0)",
    )
    .bind(&sha256)
    .execute(db.pool())
    .await
    .expect("a deletion");
    let answer = client
        .read(task.id, "svs-capture-state", &serde_json::json!({}), false)
        .await
        .expect("answers");
    assert_eq!(answer["classified"], false);
    assert_eq!(answer["deleted"], true);
    assert_eq!(
        answer["captures"],
        serde_json::json!([{"rule_uuid": SVS_RULE, "state": "missing", "missing_reason": "file"}])
    );

    // past the bound, the first MAX_SVS_DETECTIONS, said to be cut
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, description)
         SELECT $1, o.id, 'more ' || n FROM analysis.observables o, generate_series(1, $2) n
         WHERE o.root_id = $1",
    )
    .bind(root)
    .bind(i32::try_from(ace_sdk::reads::MAX_SVS_DETECTIONS).expect("small"))
    .execute(db.pool())
    .await
    .expect("inserts");
    let answer = client
        .read(task.id, "svs-capture-state", &serde_json::json!({}), false)
        .await
        .expect("answers");
    assert_eq!(
        answer["detections"].as_array().expect("detections").len(),
        ace_sdk::reads::MAX_SVS_DETECTIONS
    );
    assert_eq!(answer["detections_truncated"], true);

    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_refusals(
        &core,
        task.id,
        "svs-capture-state",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "file", "value": elsewhere}}),
        archive_task.id,
    )
    .await;
}

/// The capture run as the lookups pool runs it: its read goes through the pool's client, its write lands
/// with its skip, the file is copied into the `svs_samples` pool held by its capture, and no result is
/// stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sample_capture_runs_through_the_lease_api() {
    let core = svs_core().await;
    let (root, sha256) = svs_root(&core, "svs_yara_sample_capture", "DELIVERY").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_svs::YaraSampleCapture>::lookup(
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
        matches!(&end, ace_sdk::wire::TaskEnd::Skipped { writes, .. } if writes.len() == 1),
        "{end:?}"
    );
    let db = core.test_db.db();
    let row: (
        uuid::Uuid,
        String,
        String,
        Vec<String>,
        String,
        Option<serde_json::Value>,
    ) = sqlx::query_as(
        "SELECT root_id, rule_uuid, file_path, yara_meta_tags, state, record
             FROM svs.yara_captures WHERE sha256 = $1",
    )
    .bind(&sha256)
    .fetch_one(db.pool())
    .await
    .expect("a capture");
    assert_eq!(row.0, root);
    assert_eq!(row.1, SVS_RULE);
    assert_eq!(row.2, "dir/invoice.doc");
    assert_eq!(row.3, ["source=email"]);
    assert_eq!(row.4, "stored");
    assert_eq!(row.5.expect("a record")["rule"], "svs_rule");
    let parsed: ace_results::Sha256 = sha256.parse().expect("a sha256");
    assert!(
        core.bucket
            .object(ace_core::svs::samples::SVS_SAMPLES, &parsed)
            .await
            .expect("reads")
            .is_some()
    );
    let results: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM analysis.results WHERE root_id = $1 AND module = 'svs_yara_sample_capture'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(results, 0);
    let (state, _) = common::task_of(&core, root, "svs_yara_sample_capture").await;
    assert_eq!(state, "done");
}

/// The write is refused, failing the task with nothing written, from a module that doesn't declare it,
/// with a body that doesn't read (400), naming another file, a rule no detection on the file is of, a
/// path that isn't the file's, a rule twice, past its bound, or twice in one end (403); a lost lease
/// writes nothing.
#[tokio::test]
async fn the_capture_write_is_refused_unless_it_s_the_task_s_own_file_s_matches() {
    let core = svs_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let write = |body: serde_json::Value| ace_sdk::writes::WireWrite {
        write: "svs-capture".to_owned(),
        body,
    };
    let candidate = |sha256: &str, rule: &str, path: &str| {
        serde_json::json!({
            "sha256": sha256, "rule_uuid": rule, "rule_name": "svs_rule", "namespace": "unittest",
            "signature_version": "c", "file_path": path, "yara_meta_tags": [], "match_record": null,
        })
    };
    let skipped = |writes| ace_sdk::wire::TaskEnd::Skipped {
        reason: "captured".to_owned(),
        writes,
    };
    let rows = |core: &Core| {
        let pool = core.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM svs.yara_captures")
                .fetch_one(&pool)
                .await
                .expect("counts")
        }
    };
    // archive declares no write, and a body that doesn't read
    for (module, expected) in [("archive", 403), ("svs_yara_sample_capture", 400)] {
        let (root, sha256) = svs_root(&core, module, "DELIVERY").await;
        let task = client
            .lease(&[module.to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let body = if module == "archive" {
            serde_json::json!({"captures": [candidate(&sha256, SVS_RULE, "dir/invoice.doc")]})
        } else {
            serde_json::json!({"captures": 5})
        };
        let refused = client.end(task.id, &skipped(vec![write(body)])).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert_eq!(rows(&core).await, 0, "{module}: nothing written");
    }
    type Bodies<'a> = Box<dyn Fn(&str) -> Vec<serde_json::Value> + 'a>;
    let refusals: Vec<Bodies> = vec![
        // another file
        Box::new(|_| {
            vec![
                serde_json::json!({"captures": [candidate(&"ab".repeat(32), SVS_RULE, "dir/invoice.doc")]}),
            ]
        }),
        // a rule no detection on the file is of
        Box::new(|s| {
            vec![serde_json::json!({"captures": [candidate(s, "another-rule", "dir/invoice.doc")]})]
        }),
        // a path that isn't the file's
        Box::new(|s| {
            vec![serde_json::json!({"captures": [candidate(s, SVS_RULE, "elsewhere.doc")]})]
        }),
        // a rule twice
        Box::new(|s| {
            vec![serde_json::json!({"captures": [
                candidate(s, SVS_RULE, "dir/invoice.doc"), candidate(s, SVS_RULE, "dir/invoice.doc"),
            ]})]
        }),
        // past the bound
        Box::new(|s| {
            vec![
                serde_json::json!({"captures": (0..=ace_sdk::writes::MAX_SVS_CAPTURES)
                .map(|_| candidate(s, SVS_RULE, "dir/invoice.doc")).collect::<Vec<_>>()}),
            ]
        }),
        // twice in one end
        Box::new(|s| {
            let one = serde_json::json!({"captures": [candidate(s, SVS_RULE, "dir/invoice.doc")]});
            vec![one.clone(), one]
        }),
    ];
    for (index, body) in refusals.iter().enumerate() {
        let (root, sha256) = svs_root(&core, "svs_yara_sample_capture", "DELIVERY").await;
        let task = client
            .lease(&["svs_yara_sample_capture".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let writes = body(&sha256).into_iter().map(write).collect();
        let refused = client.end(task.id, &skipped(writes)).await;
        assert!(
            matches!(
                &refused,
                Err(ace_pool::client::ClientError::Api { status: 403, .. })
            ),
            "case {index}: {refused:?}"
        );
        let (state, _) = common::task_of(&core, root, "svs_yara_sample_capture").await;
        assert_eq!(state, "failed", "case {index}");
        assert_eq!(rows(&core).await, 0, "case {index}: nothing written");
    }
    // a lease lost before the end writes nothing, and its own worker's end lands it
    let (_, sha256) = svs_root(&core, "svs_yara_sample_capture", "DELIVERY").await;
    let task = client
        .lease(&["svs_yara_sample_capture".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let good = || {
        vec![write(
            serde_json::json!({"captures": [candidate(&sha256, SVS_RULE, "dir/invoice.doc")]}),
        )]
    };
    let lost = client.as_worker("w2").end(task.id, &skipped(good())).await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(rows(&core).await, 0);
    client.end(task.id, &skipped(good())).await.expect("ends");
    assert_eq!(rows(&core).await, 1);
}

/// A task of a module that runs last is held back while another module's task is left in its root,
/// for 32 seconds at once. The end of the last of them makes it due and wakes the
/// pool waiting for it, so the rest of its wait isn't sat out. The module never hears of the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_that_runs_last_is_leased_when_the_last_other_task_ends() {
    let core = Core::start(
        vec![ace_mod_brocess::thread::MANIFEST, ace_mod_archive::MANIFEST],
        &["email_thread_analyzer", "archive"],
        Duration::from_secs(30),
    )
    .await;
    let message_id = "<a@example.com>";
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &[message_id],
        "email_thread_analyzer",
    )
    .await;
    common::enqueue(&core, root, message_id, "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let thread = ["email_thread_analyzer".to_owned()];
    assert!(
        client
            .lease(&thread, Duration::ZERO)
            .await
            .expect("leases")
            .is_none(),
        "held back: the archive task is left"
    );
    // the whole wait at once, for the others' end to cut short
    let wait: (Option<String>, f64) = sqlx::query_as(
        "SELECT held_back_by, EXTRACT(EPOCH FROM run_after - updated_at)::float8
         FROM queue.tasks
         WHERE root_id = $1 AND module = 'email_thread_analyzer' AND state = 'delayed'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(wait, (Some("others".to_owned()), 32.0));
    let archive = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("the archive task");
    // a pool with a free slot waits for the held task
    let waiting = tokio::spawn({
        let client = client.clone();
        async move { client.lease(&thread, Duration::from_secs(20)).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !waiting.is_finished(),
        "still held back while the archive task runs"
    );
    let ended = std::time::Instant::now();
    client
        .end(
            archive.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "nothing to do".into(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    let task = waiting
        .await
        .expect("joins")
        .expect("leases")
        .expect("the held task");
    // hang guard: the waiting lease would wait 20 s; 5 s tells a wake on the end from that
    assert!(
        ended.elapsed() < Duration::from_secs(5),
        "leased {:?} after the archive task ended: it sat out its wait",
        ended.elapsed()
    );
    assert_eq!(task.module, "email_thread_analyzer");
    assert!(task.delayed.is_none(), "a hold isn't a module's delay");
}

/// What a task's row says of its runs and its module's delays: runs, run seconds, delays, whether
/// it has a first delay, its delay state, attempts and state.
type RunRecord = (i32, f64, i32, bool, Option<serde_json::Value>, i32, String);

async fn run_record(core: &Core, root: uuid::Uuid, module: &str) -> RunRecord {
    sqlx::query_as(
        "SELECT runs, run_seconds, delays, first_delayed_at IS NOT NULL, delay_state, attempts,
                state::text
         FROM queue.tasks WHERE root_id = $1 AND module = $2",
    )
    .bind(root)
    .bind(module)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the task's row")
}

/// A root with a task of email_thread_analyzer, which runs last, and an archive task that holds it
/// back, on a core whose lease the thread task has just been held back by.
async fn held_back_thread(core: &Core) -> (uuid::Uuid, ace_pool::client::LeaseClient) {
    let message_id = "<held@example.com>";
    let root = root_of(
        core,
        ace_results::ObservableKind::MessageId,
        &[message_id],
        "email_thread_analyzer",
    )
    .await;
    common::enqueue(core, root, message_id, "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    assert!(
        client
            .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .is_none(),
        "held back: the archive task is left"
    );
    (root, client)
}

/// The core holding back a task that runs last isn't a run of its module, nor its module's delay: no
/// pool saw it. Its run count, run time and delay record stay as they were, and the claim isn't an
/// attempt, so once it runs and ends it has run once, and its module's metrics event says one run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn holding_back_a_task_that_runs_last_is_not_a_run() {
    let core = Core::start(
        vec![ace_mod_brocess::thread::MANIFEST, ace_mod_archive::MANIFEST],
        &["email_thread_analyzer", "archive"],
        Duration::from_secs(30),
    )
    .await;
    let (root, client) = held_back_thread(&core).await;
    assert_eq!(
        run_record(&core, root, "email_thread_analyzer").await,
        (0, 0.0, 0, false, None, 0, "delayed".to_owned()),
        "a hold counts nothing and leaves the module's delay alone"
    );
    let archive = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("the archive task");
    client.end(archive.id, &skipped()).await.expect("ends");
    let task = client
        .lease(
            &["email_thread_analyzer".to_owned()],
            Duration::from_secs(10),
        )
        .await
        .expect("leases")
        .expect("the held task");
    assert_eq!(task.attempts, 1, "the hold's claim wasn't an attempt");
    assert!(task.delayed.is_none(), "its module never asked for a delay");
    client.end(task.id, &skipped()).await.expect("ends");
    let (runs, _, delays, delayed, _, _, state) =
        run_record(&core, root, "email_thread_analyzer").await;
    assert_eq!(
        (runs, delays, delayed, state.as_str()),
        (1, 0, false, "done")
    );
    let metrics = ace_core::metrics::read_last_pass(core.test_db.db(), root)
        .await
        .expect("reads")
        .expect("the pass completed");
    let thread = metrics
        .modules
        .iter()
        .find(|m| m.module == "email_thread_analyzer")
        .expect("the module's event");
    assert_eq!(thread.exec_count, 1);
}

/// A task that runs last and asks for a delay of its own after the core held it back gets that
/// delay's whole timeout, which counts from its own first delay, and sees only its own state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_held_back_to_run_last_keeps_its_own_delay() {
    let core = Core::start(
        vec![ace_mod_brocess::thread::MANIFEST, ace_mod_archive::MANIFEST],
        &["email_thread_analyzer", "archive"],
        Duration::from_secs(30),
    )
    .await;
    let (_, client) = held_back_thread(&core).await;
    let archive = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("the archive task");
    client.end(archive.id, &skipped()).await.expect("ends");
    let thread = ["email_thread_analyzer".to_owned()];
    let task = client
        .lease(&thread, Duration::from_secs(10))
        .await
        .expect("leases")
        .expect("the held task");
    let asked: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads the clock");
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Delay {
                after_seconds: 0.0,
                state: serde_json::json!({"asked": 1}),
                scan: None,
                writes: Vec::new(),
            },
        )
        .await
        .expect("delays");
    let again = client
        .lease(&thread, Duration::from_secs(10))
        .await
        .expect("leases")
        .expect("the delayed task");
    let delayed = again.delayed.expect("its own delay");
    assert_eq!(
        (delayed.delays, &delayed.state),
        (1, &serde_json::json!({"asked": 1})),
        "one delay, its own"
    );
    assert!(
        delayed.first_delayed_at >= asked,
        "its timeout counts from {}, before it asked at {asked}",
        delayed.first_delayed_at
    );
}

/// A task's state, attempts, error, delay state, and whether a module ever delayed it.
type TaskState = (String, i32, Option<String>, Option<serde_json::Value>, bool);
/// `TaskState` after the task's observable value and module.
type TaskRow = (
    String,
    String,
    String,
    i32,
    Option<String>,
    Option<serde_json::Value>,
    bool,
);

/// The states of a root's tasks by observable value and module.
async fn task_rows(
    core: &Core,
    root: uuid::Uuid,
) -> std::collections::BTreeMap<(String, String), TaskState> {
    let rows: Vec<TaskRow> = sqlx::query_as(
        "SELECT o.value, t.module, t.state::text, t.attempts, t.error, t.delay_state,
                t.first_delayed_at IS NOT NULL
         FROM queue.tasks t JOIN analysis.observables o ON o.id = t.observable_id
         WHERE t.root_id = $1",
    )
    .bind(root)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("the root's tasks");
    rows.into_iter()
        .map(|(value, module, state, attempts, error, delay, delayed)| {
            ((value, module), (state, attempts, error, delay, delayed))
        })
        .collect()
}

/// An observable in `root` with a task of `module`, in the caller's transaction.
async fn observable_with_task(
    tx: &mut ace_core::db::Tx<'_>,
    root: uuid::Uuid,
    kind: ace_results::ObservableKind,
    value: &str,
    module: &str,
) -> (ace_core::tree::ObservableId, i64) {
    let observable =
        ace_core::tree::upsert_observable(tx, root, &ace_results::NewObservable::new(kind, value))
            .await
            .expect("adds")
            .id;
    let task = ace_core::queue::enqueue(tx, root, observable, module)
        .await
        .expect("queues")
        .expect("a new task");
    (observable, task.0)
}

fn skipped() -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Skipped {
        reason: "nothing to do".into(),
        writes: Vec::new(),
    }
}

/// A request for several tasks is answered task by task. Seven are claimed together here, and each
/// lease is decided as when it is claimed alone: a task that runs last is held back for the others
/// and marked for their wake, a file's first task is held for its path while something nearer the
/// root is pending, a file that isn't in the bucket fails its task, and the other four are leased,
/// oldest first, each with what is its own: its observable, its file and download, its delay's
/// state, its attempt. A task that isn't due and one of a cancelled root aren't claimed at all. So
/// one task held back, failed or cancelled keeps no other from being leased. Then the held tasks
/// are leased in their turn, the one that runs last once the rest of its root is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_for_several_tasks_decides_each_lease_alone() {
    use ace_results::ObservableKind as Kind;
    let mut manifests = ace_pool::testing::test_manifests();
    manifests.push(ace_mod_brocess::thread::MANIFEST);
    let core = Core::start(
        manifests,
        &["test_counted", "test_spin", "email_thread_analyzer"],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let root = root.id;
    let hold = ace_core::bucket::Hold::root(root);
    let mut stored = Vec::new();
    for bytes in [&b"at the root"[..], &b"below the root"[..]] {
        stored.push(
            core.bucket
                .put_bytes(ALERT_FILES, bytes, Some(&hold))
                .await
                .expect("puts the bytes")
                .object
                .sha256
                .to_hex(),
        );
    }
    let (at_root, below) = (stored[0].clone(), stored[1].clone());
    let missing = hex(&sha2::Sha256::digest(b"never stored"));
    let message_id = "<several@example.com>";

    let mut tx = db.begin().await.expect("begins");
    let (_, delayed) = observable_with_task(
        &mut tx,
        root,
        Kind::Fqdn,
        "delayed.example.com",
        "test_counted",
    )
    .await;
    for host in ["one.example.com", "two.example.com"] {
        observable_with_task(&mut tx, root, Kind::Fqdn, host, "test_counted").await;
    }
    observable_with_task(
        &mut tx,
        root,
        Kind::MessageId,
        message_id,
        "email_thread_analyzer",
    )
    .await;
    let mut deep = None;
    for (value, path) in [
        (&at_root, "at-root.txt"),
        (&missing, "missing.txt"),
        (&below, "below.txt"),
    ] {
        let (observable, _) =
            observable_with_task(&mut tx, root, Kind::File, value, "test_spin").await;
        ace_core::tree::add_file(&mut tx, root, observable, path, &[])
            .await
            .expect("records the file");
        deep = Some(observable);
    }
    tx.commit().await.expect("commits");
    // the last file is one level down, so a path nearer the root could still be added for it
    sqlx::query("UPDATE analysis.observables SET depth = 1 WHERE id = $1")
        .bind(deep.expect("the file below").0)
        .execute(db.pool())
        .await
        .expect("moves the file down");
    // a module delayed this one, and its delay is over
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() - interval '1 minute',
                delay_state = '{\"asked\": 1}', first_delayed_at = now(), delays = 1
         WHERE id = $1",
    )
    .bind(delayed)
    .execute(db.pool())
    .await
    .expect("delays it");
    // a root whose task isn't due for an hour, and a cancelled root
    let later =
        common::root_with_tasks(&core, &["later.example.com".to_owned()], "test_counted").await;
    sqlx::query("UPDATE queue.tasks SET run_after = now() + interval '1 hour' WHERE root_id = $1")
        .bind(later)
        .execute(db.pool())
        .await
        .expect("puts it off");
    let cancelled =
        common::root_with_tasks(&core, &["cancelled.example.com".to_owned()], "test_counted").await;
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, cancelled)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");

    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let leased = client
        .lease_up_to(&[], Duration::ZERO, 20)
        .await
        .expect("leases");
    let got: Vec<(&str, &str)> = leased
        .iter()
        .map(|task| (task.observable.value.as_str(), task.module.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("delayed.example.com", "test_counted"),
            ("one.example.com", "test_counted"),
            ("two.example.com", "test_counted"),
            (at_root.as_str(), "test_spin"),
        ],
        "the four that can run now, oldest first"
    );
    for task in &leased {
        assert_eq!((task.root, task.attempts), (root, 1));
    }
    let delay = leased[0].delayed.as_ref().expect("its delay");
    assert_eq!(
        (delay.delays, &delay.state),
        (1, &serde_json::json!({"asked": 1}))
    );
    assert!(leased[1..].iter().all(|task| task.delayed.is_none()));
    assert!(
        leased[..3]
            .iter()
            .all(|task| task.observable.file.is_none())
    );
    let file = leased[3].observable.file.as_ref().expect("its file");
    assert_eq!(
        (file.path.as_str(), file.sha256.to_hex(), file.size),
        ("at-root.txt", at_root.clone(), 11)
    );
    // test_spin is a parser, so it gets the download
    let download = file.download.as_ref().expect("a parser's download");
    let bytes = reqwest::get(&download.url)
        .await
        .expect("downloads")
        .bytes()
        .await
        .expect("the bytes");
    assert_eq!(&bytes[..], b"at the root");

    let rows = task_rows(&core, root).await;
    let row = |value: &str, module: &str| rows[&(value.to_owned(), module.to_owned())].clone();
    for (value, module) in &got {
        assert_eq!(row(value, module).0, "running", "{value}");
    }
    // held back for the other modules, and marked so their end wakes it, which its module never
    // hears of
    let (state, attempts, _, delay, delayed) = row(message_id, "email_thread_analyzer");
    assert_eq!(
        (state.as_str(), attempts, delay, delayed),
        ("delayed", 0, None, false)
    );
    let mark: (Option<String>, Option<i32>) = sqlx::query_as(
        "SELECT held_back_by, held_back_step FROM queue.tasks
         WHERE root_id = $1 AND module = 'email_thread_analyzer'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(mark, (Some("others".to_owned()), Some(0)));
    // held for its path, which its module never hears of
    let (state, attempts, error, delay, delayed) = row(&below, "test_spin");
    assert_eq!(
        (state.as_str(), attempts, error, delay, delayed),
        ("delayed", 0, None, None, false)
    );
    let (state, _, error, _, _) = row(&missing, "test_spin");
    assert_eq!(state, "failed");
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("isn't in the bucket")),
        "{error:?}"
    );
    assert_eq!(
        task_rows(&core, later).await[&("later.example.com".to_owned(), "test_counted".to_owned())]
            .0,
        "queued"
    );
    assert_eq!(
        task_rows(&core, cancelled).await[&(
            "cancelled.example.com".to_owned(),
            "test_counted".to_owned()
        )]
            .0,
        "cancelled"
    );

    // the four end, and the file below is leased once its hold is over: nothing nearer the root
    // is pending but the task that runs last, which waits for it
    for task in &leased {
        client.end(task.id, &skipped()).await.expect("ends");
    }
    let next = client
        .lease_up_to(&[], Duration::from_secs(10), 20)
        .await
        .expect("leases");
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(
        (next[0].observable.value.as_str(), next[0].module.as_str()),
        (below.as_str(), "test_spin")
    );
    let file = next[0].observable.file.as_ref().expect("its file");
    assert_eq!(file.path.as_str(), "below.txt");
    assert!(next[0].delayed.is_none(), "a hold isn't a module's delay");
    client.end(next[0].id, &skipped()).await.expect("ends");
    // and then the one that runs last
    let last = client
        .lease_up_to(&[], Duration::from_secs(10), 20)
        .await
        .expect("leases");
    assert_eq!(last.len(), 1, "{last:?}");
    assert_eq!(last[0].module, "email_thread_analyzer");
    assert!(last[0].delayed.is_none(), "a hold isn't a module's delay");
}

/// The answer holds no more tasks than the request asks for, one when it doesn't say, and no more
/// than the core's own limit whatever it asks. It holds what is due now and doesn't wait for more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_request_is_answered_with_no_more_than_it_asks_for() {
    let most = usize::try_from(ace_sdk::wire::MAX_LEASED_AT_ONCE).expect("fits");
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &["test_counted"],
        Duration::from_secs(30),
    )
    .await;
    let values: Vec<String> = (0..most + 6)
        .map(|i| format!("host{i}.example.com"))
        .collect();
    let root = common::root_with_tasks(&core, &values, "test_counted").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");

    // a request that names no number, as the wire had it before a request could
    let response = reqwest::Client::new()
        .post(format!("{}{}", core.url, ace_sdk::wire::paths::LEASE))
        .bearer_auth(common::TOKEN)
        .header("content-type", "application/json")
        .body(r#"{"worker": "pool"}"#)
        .send()
        .await
        .expect("answers");
    assert_eq!(response.status(), 200);
    let one: Vec<ace_sdk::wire::LeasedTask> =
        serde_json::from_str(&response.text().await.expect("a body")).expect("a list of tasks");
    assert_eq!(one.len(), 1);

    let three = client
        .lease_up_to(&[], Duration::ZERO, 3)
        .await
        .expect("leases");
    assert_eq!(three.len(), 3);
    let limit = client
        .lease_up_to(&[], Duration::ZERO, 1000)
        .await
        .expect("leases");
    assert_eq!(limit.len(), most, "the core's limit");
    // two are left: the answer is those two, at once, though it may wait and asked for more
    let asked = std::time::Instant::now();
    let rest = client
        .lease_up_to(&[], Duration::from_secs(10), 1000)
        .await
        .expect("leases");
    assert_eq!(rest.len(), 2);
    // hang guard: the lease may wait 10 s; 5 s tells an answer at once from that
    assert!(
        asked.elapsed() < Duration::from_secs(5),
        "{:?}",
        asked.elapsed()
    );
    assert!(
        client
            .lease_up_to(&[], Duration::ZERO, 1000)
            .await
            .expect("leases")
            .is_empty()
    );

    // every task once, in the order they were queued
    let ids: Vec<i64> = one
        .iter()
        .chain(&three)
        .chain(&limit)
        .chain(&rest)
        .map(|task| task.id)
        .collect();
    let queued: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM queue.tasks WHERE root_id = $1 ORDER BY id")
            .bind(root)
            .fetch_all(core.test_db.db().pool())
            .await
            .expect("the tasks");
    assert_eq!(ids, queued);
    let leased: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue.tasks
         WHERE root_id = $1 AND state = 'running' AND lease_owner = 'test/pool' AND attempts = 1",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("counts");
    assert_eq!(usize::try_from(leased).expect("fits"), most + 6);
}

/// A lease request that ends before its answer gives its tasks back. The request here claims three
/// tasks. The first's lease is decided, the second's waits on a row this test has locked, the
/// third's hasn't begun, and then the pool goes away, as when it is stopped or killed while it
/// asks. No pool heard of any of them. The core queues the first and the third again at once with
/// the claim uncounted, so they don't wait out a lease nobody renews. The one whose lease was
/// being decided keeps its lease until it runs out, as a request's one task did before: a request
/// that ends there may have ended because that decision panicked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_request_dropped_before_its_answer_gives_its_tasks_back() {
    use ace_results::ObservableKind as Kind;
    use tokio::io::AsyncWriteExt as _;
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &["test_counted", "test_spin"],
        Duration::from_secs(600),
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let root = root.id;
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"a file",
            Some(&ace_core::bucket::Hold::root(root)),
        )
        .await
        .expect("puts the bytes")
        .object
        .sha256
        .to_hex();
    let mut tx = db.begin().await.expect("begins");
    observable_with_task(
        &mut tx,
        root,
        Kind::Fqdn,
        "first.example.com",
        "test_counted",
    )
    .await;
    let (file, _) = observable_with_task(&mut tx, root, Kind::File, &sha256, "test_spin").await;
    ace_core::tree::add_file(&mut tx, root, file, "file.txt", &[])
        .await
        .expect("records the file");
    observable_with_task(
        &mut tx,
        root,
        Kind::Fqdn,
        "third.example.com",
        "test_counted",
    )
    .await;
    tx.commit().await.expect("commits");

    // the file's lease settles its path under this row's lock, so it waits here
    let mut locked = db.pool().begin().await.expect("begins");
    sqlx::query("SELECT id FROM analysis.observables WHERE id = $1 FOR UPDATE")
        .bind(file.0)
        .execute(&mut *locked)
        .await
        .expect("locks the file's row");

    let body = r#"{"worker": "pool", "max": 8}"#;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", core.port))
        .await
        .expect("connects");
    stream
        .write_all(
            format!(
                "POST {} HTTP/1.1\r\nHost: core\r\nAuthorization: Bearer {}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                ace_sdk::wire::paths::LEASE,
                common::TOKEN,
                body.len(),
            )
            .as_bytes(),
        )
        .await
        .expect("sends the request");
    // each task's state and attempts, by its observable
    let states = || async {
        let rows = task_rows(&core, root).await;
        let state = |value: &str, module: &str| {
            let (state, attempts, ..) = rows[&(value.to_owned(), module.to_owned())].clone();
            (state, attempts)
        };
        [
            state("first.example.com", "test_counted"),
            state(&sha256, "test_spin"),
            state("third.example.com", "test_counted"),
        ]
    };
    let running = ("running".to_owned(), 1);
    let queued = ("queued".to_owned(), 0);
    let started = std::time::Instant::now();
    while states().await != [running.clone(), running.clone(), running.clone()] {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the request never claimed its tasks"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // the request decides the leases one at a time, so once a session waits on the locked row, the
    // second's has begun and the first's is decided; the answer waits for the second
    until_sessions_wait(db, 1, "the second task's lease").await;
    assert_eq!(
        states().await,
        [running.clone(), running.clone(), running.clone()]
    );
    drop(stream);

    let started = std::time::Instant::now();
    while states().await != [queued.clone(), running.clone(), queued.clone()] {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the tasks weren't given back: {:?}",
            states().await
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("given back {:?} after the request ended", started.elapsed());
    locked.rollback().await.expect("lets the row go");

    // the next request leases the two, and the third still has the lease the request left it
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let leased = client
        .lease_up_to(&[], Duration::from_secs(10), 8)
        .await
        .expect("leases");
    let got: Vec<(&str, i32)> = leased
        .iter()
        .map(|task| (task.observable.value.as_str(), task.attempts))
        .collect();
    assert_eq!(got, [("first.example.com", 1), ("third.example.com", 1)]);
    assert_eq!(states().await[1], running);
}

/// One decision that waits keeps the answer of the tasks decided before it, and their leases began
/// at the claim. Here a file's lease waits on a row this test has locked for longer than a lease
/// lasts, and the reaper takes all three claimed tasks back meanwhile. The request doesn't hand
/// the pool tasks it no longer holds: it leaves them out, claims again and answers with the three
/// on their second claim, each with a whole lease ahead of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_outlasts_its_leases_answers_only_with_tasks_it_holds() {
    use ace_results::ObservableKind as Kind;
    let lease = Duration::from_secs(2);
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &["test_counted", "test_spin"],
        lease,
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let root = root.id;
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"a file",
            Some(&ace_core::bucket::Hold::root(root)),
        )
        .await
        .expect("puts the bytes")
        .object
        .sha256
        .to_hex();
    let mut tx = db.begin().await.expect("begins");
    observable_with_task(
        &mut tx,
        root,
        Kind::Fqdn,
        "first.example.com",
        "test_counted",
    )
    .await;
    let (file, _) = observable_with_task(&mut tx, root, Kind::File, &sha256, "test_spin").await;
    ace_core::tree::add_file(&mut tx, root, file, "file.txt", &[])
        .await
        .expect("records the file");
    observable_with_task(
        &mut tx,
        root,
        Kind::Fqdn,
        "third.example.com",
        "test_counted",
    )
    .await;
    tx.commit().await.expect("commits");

    let mut locked = db.pool().begin().await.expect("begins");
    sqlx::query("SELECT id FROM analysis.observables WHERE id = $1 FOR UPDATE")
        .bind(file.0)
        .execute(&mut *locked)
        .await
        .expect("locks the file's row");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let asking = tokio::spawn({
        let client = client.clone();
        async move { client.lease_up_to(&[], Duration::from_secs(10), 8).await }
    });
    // the request has claimed the three once it waits on the row, since it decides their leases
    // after the claim
    until_sessions_wait(db, 1, "the request").await;
    // past the three leases, by the database's clock, however late the request claimed them: the
    // reaper takes the three back, and then the row is let go (issue #43)
    let started = std::time::Instant::now();
    loop {
        let expired: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM queue.tasks
             WHERE root_id = $1 AND state = 'running' AND lease_expires_at < now()",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("counts");
        if expired == 3 {
            break;
        }
        // hang guard: the leases run out a lease after the claim; this only keeps leases that never
        // do from hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{expired} of the three leases ran out"
        );
        // polls the leases, the state this waits for
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // the second claims come after the reaper takes the tasks back
    let reaping = chrono::Utc::now();
    let reaped = ace_core::queue::reap_expired_leases(db, None)
        .await
        .expect("reaps");
    assert_eq!(reaped.requeued.len(), 3, "{reaped:?}");
    assert!(!asking.is_finished(), "the request still waits on the row");
    locked.rollback().await.expect("lets the row go");

    let leased = asking.await.expect("joins").expect("leases");
    let got: Vec<(&str, i32)> = leased
        .iter()
        .map(|task| (task.observable.value.as_str(), task.attempts))
        .collect();
    assert_eq!(
        got,
        [
            ("first.example.com", 2),
            (sha256.as_str(), 2),
            ("third.example.com", 2)
        ],
        "each on the claim made after the reaper took it back"
    );
    // each lease runs a whole lease from its second claim, which came between the reap and now;
    // `clocks` allows for the database's clock against the test's
    let now = chrono::Utc::now();
    let whole = chrono::Duration::from_std(lease).expect("a lease in range");
    let clocks = chrono::Duration::seconds(1);
    for task in &leased {
        assert!(
            task.lease_expires_at >= reaping + whole - clocks
                && task.lease_expires_at <= now + whole + clocks,
            "{}'s lease ends at {}, claimed between {reaping} and {now}",
            task.observable.value,
            task.lease_expires_at
        );
    }
    let owned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue.tasks
         WHERE root_id = $1 AND state = 'running' AND lease_owner = 'test/pool' AND attempts = 2",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(owned, 3);
}

/// `file_type`'s stand-in: the core ends it itself where the bytes have a kept type. With `TESTS`
/// it lists a type test, which a kept type must then hold to serve.
struct TypeStep<const TESTS: bool>;

static STARTS_WITH_X: ace_sdk::takes::TypeTest = ace_sdk::takes::TypeTest {
    name: "test_starts_with_x",
    test: |data| data.starts_with(b"x"),
};

impl<const TESTS: bool> ace_sdk::Module for TypeStep<TESTS> {
    const NAME: &'static str = "file_type";
    const INPUTS: &'static [ace_results::ObservableKind] = &[ace_results::ObservableKind::File];
    const TYPE_TESTS: &'static [&'static ace_sdk::takes::TypeTest] =
        if TESTS { &[&STARTS_WITH_X] } else { &[] };
    type Output = ace_results::types::file_type::TypeFacts;
    type Settings = ();
    fn init(_: &()) -> Result<Self, ace_sdk::ModuleError> {
        Ok(TypeStep)
    }
}

impl<const TESTS: bool> ace_sdk::Parser for TypeStep<TESTS> {
    fn analyze(
        &self,
        _: &ace_sdk::TaskContext<()>,
    ) -> Result<ace_sdk::Outcome<ace_results::types::file_type::TypeFacts>, ace_sdk::ModuleError>
    {
        Ok(ace_sdk::Outcome::Skipped("a stub".to_owned()))
    }
}

/// PLAN.md decision 25: a file's type step whose bytes were typed meanwhile, in another root, is
/// leased as any file's first task is, its path settled, and then ended by the core on the kept
/// type: no pool is handed it. Kept from a name that didn't ask about JavaScript, the type doesn't
/// answer a `.js` path, and that step is handed to the pool to run.
#[tokio::test]
async fn a_type_step_on_bytes_typed_meanwhile_ends_in_the_core() {
    let core = Core::start(
        vec![ace_sdk::Manifest::parser::<TypeStep<false>>()],
        &["file_type"],
        Duration::from_secs(30),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let (root, sha256) = common::root_with_bytes(&core, "analysis", b"some text", "a.txt").await;
    assert_eq!(common::task_of(&core, root, "file_type").await.0, "queued");
    let facts = ace_results::types::file_type::TypeFacts {
        description: "ASCII text, with no line terminators".to_owned(),
        mime: "text/plain".to_owned(),
        ..Default::default()
    };
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, &sha256.to_hex(), &facts)
        .await
        .expect("keeps");
    tx.commit().await.expect("commits");
    let leased = client
        .lease(&["file_type".to_owned()], Duration::ZERO)
        .await
        .expect("leases");
    assert!(leased.is_none(), "{leased:?}");
    assert_eq!(common::task_of(&core, root, "file_type").await.0, "done");
    let shown: bool = sqlx::query_scalar(
        "SELECT type_result FROM analysis.observables WHERE root_id = $1 AND type = 'file'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads");
    assert!(
        shown,
        "ace3's file_type result shows, as after a step the pool ran"
    );

    let (root, _) = common::root_with_bytes(&core, "analysis", b"some text", "b.js").await;
    let task = lease_one(&client, "file_type").await;
    assert_eq!(task.root, root);
}

/// PLAN.md decision 25: a kept type that lacks a type test the catalog's modules list, typed before
/// migration 0096 or before a module added the test, doesn't end the step in the core: the pool
/// runs it, and its type then holds the test. One that holds the test does end it there.
#[tokio::test]
async fn a_type_step_on_a_kept_type_lacking_a_test_goes_to_the_pool() {
    let core = Core::start(
        vec![ace_sdk::Manifest::parser::<TypeStep<true>>()],
        &["file_type"],
        Duration::from_secs(30),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let keep = |sha256: String, tests: &[(&str, bool)]| {
        let facts = ace_results::types::file_type::TypeFacts {
            description: "ASCII text, with no line terminators".to_owned(),
            mime: "text/plain".to_owned(),
            tests: tests.iter().map(|(n, v)| ((*n).to_owned(), *v)).collect(),
            ..Default::default()
        };
        let db = core.test_db.db().clone();
        async move {
            let mut tx = db.begin().await.expect("begins");
            ace_core::type_step::store_facts(&mut tx, &sha256, &facts)
                .await
                .expect("keeps");
            tx.commit().await.expect("commits");
        }
    };

    let (root, sha256) = common::root_with_bytes(&core, "analysis", b"some text", "a.txt").await;
    keep(sha256.to_hex(), &[]).await;
    let task = lease_one(&client, "file_type").await;
    assert_eq!(
        task.root, root,
        "the pool runs the step that makes the test"
    );

    let (root, sha256) = common::root_with_bytes(&core, "analysis", b"more text", "b.txt").await;
    keep(sha256.to_hex(), &[(STARTS_WITH_X.name, false)]).await;
    let leased = client
        .lease(&["file_type".to_owned()], Duration::ZERO)
        .await
        .expect("leases");
    assert!(leased.is_none(), "{leased:?}");
    assert_eq!(common::task_of(&core, root, "file_type").await.0, "done");
}

/// Lookups that read the root's event time and where their observable came from, and one whose
/// declaration alone reads that and the mode.
mod lineage {
    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::takes::{Condition, Takes};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    pub struct ReadsLineage;

    impl Module for ReadsLineage {
        const NAME: &'static str = "test_reads_lineage";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const READS_EVENT_TIME: bool = true;
        const READS_ADDED_BY: bool = true;
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(ReadsLineage)
        }
    }

    impl Lookup for ReadsLineage {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Ok(Outcome::Skipped(String::new()))
        }
    }

    pub struct Gated;

    impl Module for Gated {
        const NAME: &'static str = "test_gated";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Gated)
        }
        fn takes(_: &()) -> Takes {
            Takes::everything()
                .and(Condition::AtRoot, "not at the root")
                .and(Condition::Mode("analysis".to_owned()), "not analysis")
                .and(
                    Condition::directive_from(
                        "upload_to_scanner",
                        &[ace_sdk::directives::DirectiveSource::Analyst],
                    ),
                    "no analyst asked",
                )
        }
    }

    impl Lookup for Gated {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Ok(Outcome::Skipped(String::new()))
        }
    }
}

/// A leased task carries the root's event time and where it came from to a module that reads it,
/// whether its observable came with the submission to one that reads where it came from, and to a
/// module whose declaration alone reads those, the mode and where its directives came from
/// (PLAN.md decision 44), only the gate, which its `analyze` never sees.
#[tokio::test]
async fn a_lease_carries_the_event_time_and_the_gate_only_to_what_reads_them() {
    use ace_sdk::directives::{DirectiveSource, SourcedDirective};
    use ace_sdk::wire::{EventTimeSource, Gate, RootEventTime};
    let names = ["test_reads_lineage", "test_gated"];
    let core = Core::start(
        vec![
            ace_sdk::Manifest::lookup::<lineage::ReadsLineage>(),
            ace_sdk::Manifest::lookup::<lineage::Gated>(),
        ],
        &names,
        Duration::from_secs(60),
    )
    .await;
    let db = core.test_db.db();
    let when = chrono::DateTime::parse_from_rfc3339("2026-11-18T09:30:00Z")
        .expect("a time")
        .to_utc();
    let root = ace_core::tree::NewRoot {
        event_time: ace_core::tree::EventTime::Event(when),
        ..ace_core::tree::NewRoot::new("analysis")
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    let stamped = ace_results::NewObservable {
        directives: vec!["upload_to_scanner".to_owned()],
        ..ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "a.example")
    };
    let id = ace_core::tree::upsert_observable(&mut tx, root.id, &stamped)
        .await
        .expect("adds")
        .id;
    for from in [
        ace_core::tree::DirectivesFrom::hunt("splunk/hunt"),
        ace_core::tree::DirectivesFrom::analyst("user:1"),
        ace_core::tree::DirectivesFrom::analyst("user:2"),
    ] {
        ace_core::tree::record_directive_sources(&mut tx, root.id, id, &stamped.directives, from)
            .await
            .expect("records");
    }
    for module in names {
        ace_core::queue::enqueue(&mut tx, root.id, id, module)
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let reads = lease_one(&client, "test_reads_lineage").await;
    assert_eq!(
        reads.event_time,
        Some(RootEventTime {
            time: Some(when),
            source: EventTimeSource::Event,
        })
    );
    assert!(reads.at_root, "a submitted observable is at the root");
    assert!(reads.gate.is_empty(), "it declares nothing");
    let gated = lease_one(&client, "test_gated").await;
    assert_eq!(
        gated.gate,
        Gate {
            mode: Some("analysis".to_owned()),
            added_by: Vec::new(),
            at_root: true,
            // each source once, whoever added it
            directive_sources: vec![
                SourcedDirective::new("upload_to_scanner", DirectiveSource::Analyst),
                SourcedDirective::new("upload_to_scanner", DirectiveSource::Hunt),
            ],
        }
    );
    assert!(!gated.at_root && gated.event_time.is_none() && gated.tree.is_none());
}

/// PLAN.md decision 28: the core claims an action only for a handler its catalog has. A remediator
/// the overlay leaves off isn't in `ace serve`'s catalog, so an action queued for it while it was on
/// waits, even for a pool that still lists it; and a pool whose handlers are all off is refused.
#[tokio::test]
async fn an_action_of_a_handler_the_catalog_leaves_out_is_never_claimed() {
    let catalog = ace_core::actions::ActionCatalog::new(&[&ace_sdk::actions::TEST_REMEDIATOR])
        .expect("a catalog");
    let configured = catalog.clone();
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
        &["@remediation/test", "@remediation/off_mailbox"],
        Duration::from_secs(30),
        move |config| config.actions(configured),
    )
    .await;
    let db = core.test_db.db();
    let insert =
        |handler: &'static str| {
            sqlx::query_scalar::<_, i64>(
            "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action)
             VALUES ('remediation', $1, $2, 'SUCCESS', 'remove') RETURNING id",
        )
        .bind(handler)
        .bind(if handler == "test" { "test" } else { "email_delivery" })
        .fetch_one(db.pool())
        };
    let off = insert("off_mailbox").await.expect("inserts");
    let test = insert("test").await.expect("inserts");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "actions").expect("a client");
    let leased = client
        .lease_action(Duration::ZERO)
        .await
        .expect("leases")
        .expect("an action");
    assert_eq!(leased.id, test);
    assert!(
        client
            .lease_action(Duration::ZERO)
            .await
            .expect("leases")
            .is_none(),
        "the off handler's action isn't claimed"
    );
    let (status,): (String,) = sqlx::query_as("SELECT status FROM queue.actions WHERE id = $1")
        .bind(off)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(status, "NEW");

    // a pool whose every handler is off is refused
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([]),
        ace_core::modes::Modes::ace3(),
        &["@remediation/off_mailbox"],
        Duration::from_secs(30),
        move |config| config.actions(catalog),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "actions").expect("a client");
    let refused = client
        .lease_action(Duration::ZERO)
        .await
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("no action handler this server has on"),
        "{refused}"
    );
}

// ---- PLAN.md decision 34: an incomplete end ----

/// A task's incomplete end (`TaskEnd::Incomplete`) lands its result as a `Done` does, its error
/// and all, and leaves the task done and marked incomplete. The root's mode doesn't run this test's
/// module, so nothing runs it again, as ace3 reruns only what the mode runs.
#[tokio::test]
async fn an_incomplete_end_lands_its_result_and_marks_the_task() {
    let names = ["test_recorded_message_ids"];
    let core = Core::start(
        vec![ace_sdk::Manifest::lookup::<recorded::AsksTheStore>()],
        &names,
        Duration::from_secs(30),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["<incomplete@example.com>"],
        "test_recorded_message_ids",
    )
    .await;
    let task = lease_one(&client, "test_recorded_message_ids").await;
    let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 4,
        first_line: ace_results::Bytes::from(b"line".to_vec()),
        truncated: false,
    })
    .with_summary("as far as it goes")
    .with_error("the vendor answered 503")
    .to_raw()
    .expect("raw");
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Incomplete {
                result,
                writes: Vec::new(),
                probes: Default::default(),
            },
        )
        .await
        .expect("lands");
    let (state, incomplete): (String, bool) =
        sqlx::query_as("SELECT state::text, incomplete FROM queue.tasks WHERE id = $1")
            .bind(task.id)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!((state.as_str(), incomplete), ("done", true));
    let (summary, error): (String, String) =
        sqlx::query_as("SELECT summary, error FROM analysis.results WHERE root_id = $1")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("its result");
    assert_eq!(
        (summary.as_str(), error.as_str()),
        ("as far as it goes", "the vendor answered 503")
    );
}

/// PLAN.md decision 45: the core sends a file's download to a lookup that reads its input file
/// (`Module::READS_INPUT_FILE`) and to no other lookup, which gets the file's record alone.
#[tokio::test]
async fn only_a_lookup_that_reads_its_file_gets_its_download() {
    let modules = ["test_reads_file", "test_file_record"];
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &modules,
        Duration::from_secs(60),
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"to a vendor",
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the bytes")
        .object
        .sha256;
    let mut tx = db.begin().await.expect("begins");
    let id = ace_core::tree::upsert_observable(
        &mut tx,
        root.id,
        &ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex()),
    )
    .await
    .expect("adds")
    .id;
    ace_core::tree::add_file(&mut tx, root.id, id, "to-vendor.bin", &[])
        .await
        .expect("records the file");
    for module in modules {
        ace_core::queue::enqueue(&mut tx, root.id, id, module)
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let reads = lease_one(&client, "test_reads_file").await;
    let file = reads.observable.file.as_ref().expect("its file");
    let download = file.download.as_ref().expect("its download");
    let bytes = reqwest::get(&download.url)
        .await
        .expect("downloads")
        .bytes()
        .await
        .expect("the bytes");
    assert_eq!(&bytes[..], b"to a vendor");
    let record = lease_one(&client, "test_file_record").await;
    let file = record.observable.file.as_ref().expect("its record");
    assert_eq!(
        (file.path.as_str(), file.sha256, file.download.is_none()),
        ("to-vendor.bin", sha256, true)
    );
}

/// A cacheable lookup, for decision 47's end through the lease API.
mod not_kept {
    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    pub struct Cached;

    impl Module for Cached {
        const NAME: &'static str = "test_kept_or_not";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const CACHE: Option<ace_sdk::cache::Cache> = Some(ace_sdk::cache::Cache::new(
            1,
            std::time::Duration::from_secs(3600),
        ));
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Cached)
        }
    }

    impl Lookup for Cached {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Ok(Outcome::Skipped(String::new()))
        }
    }
}

/// PLAN.md decision 47: a `Done` end that says not to keep its result lands the result and leaves
/// the analysis cache without it; the same end without the flag is kept.
#[tokio::test]
async fn a_done_end_that_says_not_to_keep_is_landed_and_not_kept() {
    let core = Core::start(
        vec![ace_sdk::Manifest::lookup::<not_kept::Cached>()],
        &["test_kept_or_not"],
        Duration::from_secs(60),
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    for value in ["unknown.example", "known.example"] {
        let id = ace_core::tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, value),
        )
        .await
        .expect("adds")
        .id;
        ace_core::queue::enqueue(&mut tx, root.id, id, "test_kept_or_not")
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let kept_rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM cache.results")
            .fetch_one(db.pool())
            .await
            .expect("counts")
    };
    for _ in 0..2 {
        let task = lease_one(&client, "test_kept_or_not").await;
        let keep = task.observable.value == "known.example";
        let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
            lines: 1,
            longest_line: 1,
            first_line: ace_results::Bytes::new(b"x".to_vec()),
            truncated: false,
        })
        .to_raw()
        .expect("raw");
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Done {
                    result,
                    writes: Vec::new(),
                    probes: Default::default(),
                    keep,
                    keep_for_seconds: None,
                },
            )
            .await
            .expect("ends");
        assert_eq!(
            kept_rows().await,
            i64::from(keep),
            "{}",
            task.observable.value
        );
    }
    let landed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM analysis.results WHERE root_id = $1 AND module = 'test_kept_or_not'",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(landed, 2, "both land in their root");
}

/// `Outcome::DoneKeptFor`: a `Done` end that says how long to keep its result is kept for the shorter
/// of that and its module's time to live, an hour here: ten minutes for one, the hour for one that
/// asks for a day.
#[tokio::test]
async fn a_done_end_kept_for_less_is_kept_for_the_shorter_time() {
    let core = Core::start(
        vec![ace_sdk::Manifest::lookup::<not_kept::Cached>()],
        &["test_kept_or_not"],
        Duration::from_secs(60),
    )
    .await;
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    for value in ["unknown.example", "known.example"] {
        let id = ace_core::tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, value),
        )
        .await
        .expect("adds")
        .id;
        ace_core::queue::enqueue(&mut tx, root.id, id, "test_kept_or_not")
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    for _ in 0..2 {
        let task = lease_one(&client, "test_kept_or_not").await;
        let seconds = if task.observable.value == "unknown.example" {
            600
        } else {
            86_400
        };
        let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
            lines: 1,
            longest_line: 1,
            first_line: ace_results::Bytes::new(b"x".to_vec()),
            truncated: false,
        })
        .to_raw()
        .expect("raw");
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Done {
                    result,
                    writes: Vec::new(),
                    probes: Default::default(),
                    keep: true,
                    keep_for_seconds: Some(seconds),
                },
            )
            .await
            .expect("ends");
    }
    let lives: Vec<(String, f64)> = sqlx::query_as(
        "SELECT observable_value, extract(epoch FROM expires_at - created_at)::float8
         FROM cache.results ORDER BY observable_value",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let lives: Vec<(String, i64)> = lives
        .into_iter()
        .map(|(value, seconds)| (value, (seconds / 60.0).round() as i64))
        .collect();
    assert_eq!(
        lives,
        [
            ("known.example".to_owned(), 60),
            ("unknown.example".to_owned(), 10)
        ],
        "minutes each is kept"
    );
}

// ---- a module's file collections and sandbox submissions (PLAN.md decisions 49 and 50) ----

mod asks {
    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::reads::{FileCollectionState, Read, ReadKind, SandboxSubmissionState};
    use ace_sdk::writes::{
        FileCollection, FileCollectionRelease, SandboxSubmission, Write, WriteKind,
    };
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    /// A stand-in for a site's endpoint file collector, whose tasks the tests end themselves.
    pub struct AsksForAFile;

    impl Module for AsksForAFile {
        const NAME: &'static str = "test_file_collection";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::FileLocation];
        const READS: &'static [Read] = &[FileCollectionState::READ];
        const WRITES: &'static [Write] = &[FileCollection::WRITE, FileCollectionRelease::WRITE];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(AsksForAFile)
        }
    }

    impl Lookup for AsksForAFile {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }

    #[derive(
        Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct SandboxNote {}

    impl ace_results::AnalysisType for SandboxNote {
        const NAME: &'static str = "test_sandbox_note";
        const VERSION: u32 = 1;
        const MODULE: &'static str = "test_sandbox";
    }

    /// A stand-in for a site's sandbox module.
    pub struct Sandboxes;

    impl Module for Sandboxes {
        const NAME: &'static str = "test_sandbox";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::File, ObservableKind::Fqdn];
        const READS: &'static [Read] = &[SandboxSubmissionState::READ];
        const WRITES: &'static [Write] = &[SandboxSubmission::WRITE];
        type Output = SandboxNote;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Sandboxes)
        }
    }

    impl Lookup for Sandboxes {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<SandboxNote>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }
}

/// A core whose catalog has the test modules that ask for a file and record a sandbox submission,
/// archive, which declares neither, and the fake collector; a second pool's token for the reads'
/// refusals.
async fn asks_core() -> Core {
    let names = ["test_file_collection", "test_sandbox", "archive"];
    let mut entries: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    entries.push(FAKE_COLLECTOR.pool_entry());
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let modules: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<asks::AsksForAFile>(),
            ace_sdk::Manifest::lookup::<asks::Sandboxes>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules,
            ));
            config.actions(catalog)
        },
    )
    .await
}

const LOCATION: &str = "host1@C:\\Users\\bob\\evil.ps1";

fn write(name: &str, body: serde_json::Value) -> ace_sdk::writes::WireWrite {
    ace_sdk::writes::WireWrite {
        write: name.to_owned(),
        body,
    }
}

fn delay_with(writes: Vec<ace_sdk::writes::WireWrite>) -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Delay {
        after_seconds: 0.0,
        state: serde_json::Value::Null,
        scan: None,
        writes,
    }
}

fn skip_with(writes: Vec<ace_sdk::writes::WireWrite>) -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Skipped {
        reason: "asked".to_owned(),
        writes,
    }
}

/// The collections of the fake collector: id, status, result and the roots each is for.
async fn collections(core: &Core) -> Vec<(i64, String, Option<String>, Vec<uuid::Uuid>)> {
    sqlx::query_as(
        "SELECT a.id, a.status, a.result,
                array(SELECT r.root_id FROM queue.action_roots r WHERE r.action_id = a.id
                      ORDER BY r.created_at, r.root_id)
         FROM queue.actions a WHERE a.handler = 'fake_edr' ORDER BY a.id",
    )
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// A task of `module` on `value` in `root`, which it adds to the root if it isn't there.
async fn queue_on(
    core: &Core,
    root: uuid::Uuid,
    kind: ace_results::ObservableKind,
    value: &str,
    module: &str,
) {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let id = ace_core::tree::upsert_observable(
        &mut tx,
        root,
        &ace_results::NewObservable::new(kind, value),
    )
    .await
    .expect("adds")
    .id;
    ace_core::queue::enqueue(&mut tx, root, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
}

/// PLAN.md decision 49: a module's `file-collection` queues a collection of its own observable for
/// its root, with a delay as with a skip, and another root's joins it; the `file-collection` read
/// says where the root's stands; `file-collection-release` takes a root off it, cancelling it only
/// once nobody else waits, a person who asked included; and a collected file, which the root holds,
/// is added with no upload. One task is pending at a time, so each lease is the one meant.
#[tokio::test]
async fn a_module_asks_for_a_file_reads_its_collection_and_lets_go_of_it() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let ask = || {
        write(
            "file-collection",
            serde_json::json!({"collector": "fake_edr"}),
        )
    };
    let read = serde_json::json!({"collector": "fake_edr"});
    let release = |value: &str| {
        write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr",
                               "observables": [{"type": "file_location", "value": value}]}),
        )
    };
    let on_location = serde_json::json!({"collector": "fake_edr",
                                         "subject": {"type": "file_location", "value": LOCATION}});

    let first = root_of(&core, kind, &[LOCATION], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "file-collection", &read, false)
            .await
            .expect("answers"),
        serde_json::json!({"collection": null}),
        "nothing asked yet"
    );
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("the delay lands with its write");
    let queued = collections(&core).await;
    assert_eq!(queued.len(), 1);
    let (id, state, _, roots) = queued[0].clone();
    assert_eq!((state.as_str(), roots.as_slice()), ("NEW", &[first][..]));
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "file-collection", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["collection"]["id"], id);
    assert_eq!(answer["collection"]["status"], "NEW");
    assert_eq!(answer["collection"]["file"], serde_json::Value::Null);
    // asking again on the next run is the same collection
    client
        .end(task.id, &skip_with(vec![ask()]))
        .await
        .expect("ends");
    assert_eq!(collections(&core).await.len(), 1);

    // another root's module joins it
    let second = root_of(&core, kind, &[LOCATION], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, second);
    client
        .end(task.id, &skip_with(vec![ask()]))
        .await
        .expect("ends");
    assert_eq!(collections(&core).await[0].3, [first, second]);

    // the first lets go of it: the second still waits, so it isn't cancelled, and the first reads
    // nothing
    queue_on(&core, first, kind, "release1@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, first);
    client
        .end(task.id, &skip_with(vec![release(LOCATION)]))
        .await
        .expect("ends");
    let after = collections(&core).await;
    assert_eq!(
        (after[0].1.as_str(), after[0].3.as_slice()),
        ("NEW", &[second][..])
    );
    queue_on(&core, first, kind, "read1@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "file-collection", &on_location, false)
            .await
            .expect("answers"),
        serde_json::json!({"collection": null})
    );
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");

    // a person joins it through the API: when the second lets go, it isn't cancelled either
    let db = core.test_db.db();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let mut tx = db.begin().await.expect("begins");
    let (joined, _) = ace_core::actions::ask_for_collection(
        &mut tx,
        &catalog,
        &ace_core::actions::CollectionRequest {
            handler: "fake_edr",
            observable_type: "file_location",
            observable_value: LOCATION,
            roots: &[],
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("joins");
    tx.commit().await.expect("commits");
    assert_eq!(joined, ace_core::actions::Requested::Joined(id));
    queue_on(&core, second, kind, "release2@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, second);
    client
        .end(task.id, &skip_with(vec![release(LOCATION)]))
        .await
        .expect("ends");
    let after = collections(&core).await;
    assert_eq!(
        (after[0].1.as_str(), after[0].3.len()),
        ("NEW", 0),
        "the person still waits"
    );

    // nobody waits on a module's own collection once its root lets go: it's cancelled
    let other = "host2@C:\\x.ps1";
    let third = root_of(&core, kind, &[other], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, third);
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("delays");
    let task = lease_one(&client, module).await;
    client
        .end(task.id, &skip_with(vec![release(other)]))
        .await
        .expect("ends");
    let cancelled = collections(&core).await;
    assert_eq!(
        (cancelled[1].1.as_str(), cancelled[1].2.as_deref()),
        ("COMPLETED", Some("CANCELLED"))
    );

    // a collected file the root holds: the read gives it, and the result adds it with no upload
    let fourth = root_of(&core, kind, &["host3@C:\\y.ps1"], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, fourth);
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("delays");
    let held = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"collected from host3",
            Some(&ace_core::bucket::Hold::root(fourth)),
        )
        .await
        .expect("puts")
        .object;
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS', file_sha256 = $1,
                file_size = $2, file_name = 'y.ps1'
         WHERE handler = 'fake_edr' AND observable_value = 'host3@C:\\y.ps1'",
    )
    .bind(held.sha256.to_hex())
    .bind(i64::try_from(held.size).expect("a size"))
    .execute(db.pool())
    .await
    .expect("collects it");
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "file-collection", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["collection"]["result"], "SUCCESS");
    assert_eq!(
        answer["collection"]["file"],
        serde_json::json!({"sha256": held.sha256.to_hex(), "size": held.size, "name": "y.ps1"})
    );
    let mut result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 20,
        first_line: ace_results::Bytes::new(b"collected from host3".to_vec()),
        truncated: false,
    });
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("y.ps1").expect("a path"),
        held.sha256,
        held.size,
    ));
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result.to_raw().expect("JSON"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await
        .expect("the collected file lands with no upload");
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
        .bind(fourth)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(files, 1);

    // the read's refusals: a collector the core hasn't, a subject of another type or another root
    root_of(&core, kind, &["host9@C:\\z.ps1"], module).await;
    root_of(&core, kind, &["host9@C:\\z.ps1"], "archive").await;
    let task = lease_one(&client, module).await;
    let archive_task = lease_one(&client, "archive").await;
    for refused in [
        serde_json::json!({"collector": "no_such_edr"}),
        serde_json::json!({"collector": "fake_vendor"}),
    ] {
        assert_eq!(
            status(
                &client
                    .read(task.id, "file-collection", &refused, false)
                    .await
            ),
            Some(403),
            "{refused}"
        );
    }
    assert_refusals(
        &core,
        task.id,
        "file-collection",
        read,
        on_location,
        archive_task.id,
    )
    .await;
}

/// A `Done` end of a `test_file_collection` task with a `file-collection` write.
fn done_asking() -> ace_sdk::wire::TaskEnd {
    let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 5,
        first_line: ace_results::Bytes::new(b"asked".to_vec()),
        truncated: false,
    });
    ace_sdk::wire::TaskEnd::Done {
        result: result.to_raw().expect("JSON"),
        writes: vec![write(
            "file-collection",
            serde_json::json!({"collector": "fake_edr"}),
        )],
        probes: Default::default(),
        keep: true,
        keep_for_seconds: None,
    }
}

/// Holds `root`'s row until the returned transaction ends, as a landing's lock does.
async fn hold_root(db: &ace_core::db::Db, root: uuid::Uuid) -> ace_core::db::Tx<'static> {
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    holder
}

/// Issue #54: two landings in one root, each with a `file-collection` write on a location of its
/// own. A landing applied its writes before it locked the root, so the write's `queue.action_roots`
/// row took a key-share lock on the root through its foreign key, and the landing's own lock then
/// asked for `FOR UPDATE` on the row: with both holding the key share, each waited on the other's
/// upgrade, and Postgres aborted one (40P01), which `Db::transaction` ran again. The root's row is
/// held while both start, so both reach their first wait on it before either goes on. A landing
/// now locks the root before its writes, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_landings_asking_for_files_in_one_root_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let other = "host1@C:\\Users\\bob\\other.ps1";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    queue_on(&core, root, kind, other, module).await;
    let first =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let second =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("a client");
    let one = lease_one(&first, module).await;
    let two = lease_one(&second, module).await;

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let landed_one = tokio::spawn(async move {
        first
            .end(one.id, &done_asking())
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the first landing").await;
    let landed_two = tokio::spawn(async move {
        second
            .end(two.id, &done_asking())
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the second landing").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (landed_one, landed_two) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(landed_one, landed_two)
    })
    .await
    .expect("both end");
    assert_eq!(landed_one.expect("doesn't panic"), Ok(()));
    assert_eq!(landed_two.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let asked = collections(&core).await;
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked
            .iter()
            .all(|(_, status, _, roots)| status == "NEW" && roots == &[root])
    );
}

/// Issue #54: a request for a collection for several alerts, from the GUI or the service, and a
/// delay asking for the same file in one of them. The request took the target's lock and then the
/// roots' key-share locks, through `queue.action_roots`'s foreign key; a delay locks its root and
/// then the target, so the two waited in a cycle. The delay reaches the root's row first and the
/// request second, while a holder keeps it. The request now takes its roots' key-share locks, in
/// order, before the target's, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_several_alerts_and_a_delay_asking_for_the_same_file_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    let other = root_of(&core, kind, &["host2@C:\\x.ps1"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, root);

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let delayed = tokio::spawn(async move {
        client
            .end(
                task.id,
                &delay_with(vec![write(
                    "file-collection",
                    serde_json::json!({"collector": "fake_edr"}),
                )]),
            )
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the delay").await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![other, root]));
    until_sessions_wait(db, 2, "the request").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (delayed, requested) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(delayed, requested)
    })
    .await
    .expect("both end");
    assert_eq!(delayed.expect("doesn't panic"), Ok(()));
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let asked = collections(&core).await;
    assert_eq!(
        asked.len(),
        1,
        "one collection, which both joined: {asked:?}"
    );
    let mut roots = asked[0].3.clone();
    roots.sort();
    let mut both = vec![root, other];
    both.sort();
    assert_eq!(roots, both);
}

/// An analyst's request for the fake collector's collection of `LOCATION` for `roots`, in a
/// transaction of its own, as the service makes it.
async fn ask_for(db: ace_core::db::Db, roots: Vec<uuid::Uuid>) -> Result<(), String> {
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4()});
    let (catalog, analyst, roots) = (&catalog, &analyst, &roots);
    db.transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
        Box::pin(async move {
            ace_core::actions::ask_for_collection(
                tx,
                catalog,
                &ace_core::actions::CollectionRequest {
                    handler: "fake_edr",
                    observable_type: "file_location",
                    observable_value: LOCATION,
                    roots,
                    requested_by: analyst,
                    user: None,
                },
            )
            .await
        })
    })
    .await
    .map(|_| ())
    .map_err(|e| format!("{e:#}"))
}

/// Issue #54, review round 85: a request for several alerts locks them in id order, as a
/// transaction that locks several roots for update does (`svs_association`'s closing of a
/// maintenance window's alerts). The holder keeps the lower root while the closer waits for it,
/// with the higher still free, and the request, naming the higher first, waits too. Had the
/// request taken the higher root's key share first, the closer, once it had the lower, would wait
/// for the higher while the request waited for the lower.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_several_alerts_locks_them_in_the_order_others_do() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let mut roots = [
        root_of(&core, kind, &["host2@C:\\a.ps1"], "archive").await,
        root_of(&core, kind, &["host2@C:\\b.ps1"], "archive").await,
    ];
    roots.sort();
    let (lower, higher) = (roots[0], roots[1]);

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, lower).await;
    let closer = db.clone();
    let closed = tokio::spawn(async move {
        let mut tx = closer.begin().await.map_err(|e| format!("{e:#}"))?;
        sqlx::query("SELECT id FROM analysis.roots WHERE id = ANY ($1) ORDER BY id FOR UPDATE")
            .bind(vec![lower, higher])
            .execute(tx.conn())
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the closer").await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![higher, lower]));
    until_sessions_wait(db, 2, "the request").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (closed, requested) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(closed, requested)
    })
    .await
    .expect("both end");
    assert_eq!(closed.expect("doesn't panic"), Ok(()));
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
}

/// Issue #54, review round 85: a landing with a `file-collection-release` write, and a request for
/// the same file for its root. The release takes the target's lock; had the landing taken it
/// before the root's, the request, holding the root's key share, would wait for the target while
/// the landing waited for the root. With `FOR NO KEY UPDATE` (issue #59), the request's key share
/// and the landing's root lock no longer conflict with each other, so once the `FOR UPDATE` holder
/// rolls back they serialize on the target lock in either order, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landing_releasing_a_file_and_a_request_for_it_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, module).await;
    let mut end = done_asking();
    if let ace_sdk::wire::TaskEnd::Done { writes, .. } = &mut end {
        *writes = vec![write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr",
                               "observables": [{"type": "file_location", "value": LOCATION}]}),
        )];
    }

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![root]));
    until_sessions_wait(db, 1, "the request").await;
    let landed = tokio::spawn(async move {
        client
            .end(task.id, &end)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the landing").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (requested, landed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(requested, landed)
    })
    .await
    .expect("both end");
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(landed.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // The analyst's collection stands in either target-lock order: if the request ran first, the
    // release detached `root` leaving `[]`; if the release ran first, the request attached `[root]`.
    let asked = collections(&core).await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].1.as_str(), "NEW");
    assert!(
        asked[0].3.is_empty() || asked[0].3.as_slice() == [root],
        "unexpected attached roots: {:?}",
        asked[0].3
    );
}

/// The file collection writes are refused, failing the task with nothing written, from a module
/// that doesn't declare them (403), with a body that doesn't read (400), naming a collector the core
/// hasn't or a handler that isn't a collector (403), twice in one end (403), past the release's
/// bound or naming another type (403), and for an observable of another type than the collector's
/// (403).
#[tokio::test]
async fn the_file_collection_writes_are_refused_as_the_contract_says() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let ask = |collector: serde_json::Value| {
        write(
            "file-collection",
            serde_json::json!({"collector": collector}),
        )
    };
    let release = |observables: serde_json::Value| {
        write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr", "observables": observables}),
        )
    };
    let many: Vec<serde_json::Value> = (0..=ace_sdk::writes::MAX_RELEASED)
        .map(|n| serde_json::json!({"type": "file_location", "value": format!("h{n}@c:\\x")}))
        .collect();
    let refusals = [
        ("archive", vec![ask(serde_json::json!("fake_edr"))], 403),
        ("test_file_collection", vec![ask(serde_json::json!(5))], 400),
        (
            "test_file_collection",
            vec![ask(serde_json::json!("no_such_edr"))],
            403,
        ),
        (
            "test_file_collection",
            vec![ask(serde_json::json!("fake_vendor"))],
            403,
        ),
        (
            "test_file_collection",
            vec![
                ask(serde_json::json!("fake_edr")),
                ask(serde_json::json!("fake_edr")),
            ],
            403,
        ),
        (
            "test_file_collection",
            vec![release(serde_json::json!(many))],
            403,
        ),
        (
            "test_file_collection",
            vec![release(
                serde_json::json!([{"type": "fqdn", "value": "example.com"}]),
            )],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let root = root_of(
            &core,
            ace_results::ObservableKind::FileLocation,
            &[LOCATION],
            module,
        )
        .await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &delay_with(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert!(collections(&core).await.is_empty(), "{module}");
    }
    // a collector of another type than the task's observable's
    let root = root_of(
        &core,
        ace_results::ObservableKind::Hostname,
        &["host1"],
        "test_file_collection",
    )
    .await;
    let task = lease_one(&client, "test_file_collection").await;
    let refused = client
        .end(
            task.id,
            &delay_with(vec![ask(serde_json::json!("fake_edr"))]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(
        common::task_of(&core, root, "test_file_collection").await.0,
        "failed"
    );
    assert!(collections(&core).await.is_empty());
}

/// A root whose file, `bytes`, the bucket holds for it, with a task of `module` on it.
async fn sandbox_root(core: &Core, bytes: &[u8], module: &str) -> uuid::Uuid {
    use ace_core::tree;
    let db = core.test_db.db();
    let root = tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            bytes,
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the file")
        .object
        .sha256;
    let mut tx = db.begin().await.expect("begins");
    let observable =
        ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex());
    let id = tree::upsert_observable(&mut tx, root.id, &observable)
        .await
        .expect("adds")
        .id;
    tree::add_file(&mut tx, root.id, id, "sample.exe", &[])
        .await
        .expect("records the file");
    ace_core::queue::enqueue(&mut tx, root.id, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    root.id
}

/// PLAN.md decision 50: `sandbox-submission` records the task's own file for a sandbox once, from
/// any root, its verdict later, and the read gives the row and how many files were sent today, a
/// file the sandbox already knew not counted; the read and the write refuse what the contract says.
/// One task of the module is pending at a time, so each lease is the one meant.
#[tokio::test]
async fn a_sandbox_submission_is_recorded_once_and_counts_only_what_was_sent() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let module = "test_sandbox";
    let (sent, known) = (
        b"a sample to send".as_slice(),
        b"a sample the sandbox knows".as_slice(),
    );
    let record = |body: serde_json::Value| write("sandbox-submission", body);
    let read = serde_json::json!({"sandbox_type": "example_sandbox"});

    sandbox_root(&core, sent, module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "sandbox-submission", &read, false)
            .await
            .expect("answers"),
        serde_json::json!({"submission": null, "submitted_today": 0})
    );
    client
        .end(
            task.id,
            &delay_with(vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "external_id": "7001", "submitted": true}),
            )]),
        )
        .await
        .expect("the delay lands with its write");
    let task = lease_one(&client, module).await;
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");
    // another root with the same file reads the row, and its verdict lands on it
    sandbox_root(&core, sent, module).await;
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "sandbox-submission", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["submitted_today"], 1);
    assert_eq!(answer["submission"]["external_id"], "7001");
    assert_eq!(answer["submission"]["verdict"], serde_json::Value::Null);
    assert_eq!(answer["submission"]["submitted"], true);
    client
        .end(
            task.id,
            &skip_with(vec![record(serde_json::json!({
                "sandbox_type": "example_sandbox", "external_id": "9999", "submitted": false,
                "verdict": "malicious", "score": 87,
            }))]),
        )
        .await
        .expect("ends");
    let row: (Option<String>, bool, Option<String>, Option<i32>, bool) = sqlx::query_as(
        "SELECT external_id, submitted, verdict, score, completed_at IS NOT NULL
         FROM analysis.sandbox_submissions WHERE sha256 = $1 AND sandbox_type = 'example_sandbox'",
    )
    .bind(
        sha2::Sha256::digest(sent)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(
        row,
        (
            Some("7001".to_owned()),
            true,
            Some("malicious".to_owned()),
            Some(87),
            true
        ),
        "the first record's row, with the verdict"
    );
    // a file the sandbox already knew is recorded and not counted; another sandbox counts apart
    sandbox_root(&core, known, module).await;
    let task = lease_one(&client, module).await;
    client
        .end(
            task.id,
            &skip_with(vec![record(serde_json::json!({
                "sandbox_type": "example_sandbox", "external_id": "7002", "submitted": false,
                "verdict": "clean", "score": 0,
            }))]),
        )
        .await
        .expect("ends");
    sandbox_root(&core, known, module).await;
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "sandbox-submission", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["submitted_today"], 1);
    assert_eq!(answer["submission"]["submitted"], false);
    assert_eq!(
        client
            .read(
                task.id,
                "sandbox-submission",
                &serde_json::json!({"sandbox_type": "other"}),
                false
            )
            .await
            .expect("answers")["submitted_today"],
        0
    );
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");

    // the write's refusals, each failing its task with nothing written
    let rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM analysis.sandbox_submissions")
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts")
    };
    let before = rows().await;
    let long = "x".repeat(257);
    let refusals = [
        (
            "archive",
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox"}),
            )],
            400,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "Example_Sandbox", "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "external_id": long, "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![
                record(serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true})),
                record(serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true})),
            ],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let root = sandbox_root(&core, b"a sample refused", module).await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &skip_with(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        assert_eq!(common::task_of(&core, root, module).await.0, "failed");
        assert_eq!(rows().await, before, "{module}: nothing written");
    }
    // about anything but a file
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        module,
    )
    .await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        status(
            &client
                .read(task.id, "sandbox-submission", &read, false)
                .await
        ),
        Some(403)
    );
    let refused = client
        .end(
            task.id,
            &skip_with(vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true}),
            )]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(common::task_of(&core, root, module).await.0, "failed");
    assert_eq!(rows().await, before);

    // the read's shared refusals, last, since they end the lease
    sandbox_root(&core, known, module).await;
    sandbox_root(&core, b"for the archive", "archive").await;
    let task = lease_one(&client, module).await;
    let archive_task = lease_one(&client, "archive").await;
    assert_refusals(
        &core,
        task.id,
        "sandbox-submission",
        read,
        serde_json::json!({"sandbox_type": "Not A Name"}),
        archive_task.id,
    )
    .await;
}

/// #41: a lease waiting up to 600 s for a task claims one whose notification was lost, once the
/// core's listener reconnects after its connection was ended: the listener's `Notice::Missed` sends
/// the lease to claim again. The task's notification is switched off, so only that can find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_lease_claims_again_when_the_listener_reconnects() {
    let module = "test_recorded_message_ids";
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new(vec![ace_sdk::Manifest::lookup::<
            recorded::AsksTheStore,
        >()]),
        ace_core::modes::Modes::ace3(),
        &[module],
        Duration::from_secs(30),
        |mut config| {
            config.max_wait = Duration::from_secs(600);
            config
        },
    )
    .await;
    let db = core.test_db.db();
    sqlx::query("ALTER TABLE queue.tasks DISABLE TRIGGER tasks_notify")
        .execute(db.pool())
        .await
        .expect("switches the task notifications off");
    let waits = core.waits();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let lease = tokio::spawn(async move {
        client
            .lease(&[module.to_owned()], Duration::from_secs(600))
            .await
    });
    // the lease found nothing and waits, for its 600 s with nothing due, so the task queued next is
    // found only by a wakeup
    let wait = waits.until(|_| true, "the lease never waited").await;
    assert_eq!(
        (wait.worker.as_str(), wait.due),
        ("test/w1", false),
        "{wait:?}"
    );
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        module,
    )
    .await;
    let pids: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the backends");
    assert_eq!(pids.len(), 1, "{pids:?}");
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pids[0])
        .execute(db.pool())
        .await
        .expect("terminates");
    // hang guard: the reconnect is immediate; this only stops a lease that waits out its 600 s from
    // hanging the run
    let leased = tokio::time::timeout(Duration::from_secs(60), lease)
        .await
        .expect("the lease answers")
        .expect("joins")
        .expect("leases")
        .expect("a task");
    assert_eq!(leased.module, module);
}

/// #50: a lease request for a worker whose only task is delayed waits only until the delay ends,
/// and its wait's event, logged once it has read when that is, says so. The listener test above
/// relies on the event coming after that read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leases_wait_for_a_delayed_task_ends_when_the_delay_does() {
    let module = "test_counted";
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &[module],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let holder = ace_core::queue::Worker::new(
        db.clone(),
        "holder",
        vec![module.to_owned()],
        Duration::from_secs(30),
    );
    let waits = core.waits();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    // the task's run_after is the database's now() plus the delay, and the wait is measured from
    // the core's clock: the two containers' clocks aren't one clock
    const CLOCKS: Duration = Duration::from_millis(50);
    // the lease waits only if its first claim comes before the delay ends; a try whose claim came
    // later took the task without waiting and shows nothing, so the next has twice the delay; four
    // tries, since the fourth's 16 s is the last delay shorter than the lease's 20 s wait
    let mut delay = Duration::from_secs(2);
    for tries in 1..=4 {
        let value = format!("try{tries}.example.com");
        common::root_with_tasks(&core, &[value], module).await;
        let task = holder.claim().await.expect("claims").expect("the task");
        holder
            .delay(task.id, delay, &serde_json::json!({}))
            .await
            .expect("delays");
        let before = waits.seen().len();
        // hang guard: the delay ends within seconds; this only keeps a lease that never answers
        // from hanging the run
        let leased = tokio::time::timeout(
            Duration::from_secs(60),
            client.lease(&[module.to_owned()], Duration::from_secs(20)),
        )
        .await
        .expect("the lease answers")
        .expect("leases")
        .expect("the task");
        assert_eq!(leased.id, task.id.0);
        let seen = waits.seen().split_off(before);
        let Some(wait) = seen.first() else {
            delay *= 2;
            continue;
        };
        assert!(wait.due, "{seen:?}");
        assert!(wait.wait <= delay + CLOCKS, "{seen:?}");
        return;
    }
    panic!("in four tries the lease never waited: its claim always came after the delay ended");
}

// ---- a cache hit under the root's lock never waits for an object's row (issue #48) ----

mod kept_files {
    use ace_results::ObservableKind;
    use ace_sdk::cache::{Cache, CachePaths};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    #[derive(
        Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct KeptNote {}

    impl ace_results::AnalysisType for KeptNote {
        const NAME: &'static str = "test_kept_note";
        const VERSION: u32 = 1;
        const MODULE: &'static str = "test_keeps_files";
    }

    #[derive(
        Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct AddsNote {}

    impl ace_results::AnalysisType for AddsNote {
        const NAME: &'static str = "test_adds_note";
        const VERSION: u32 = 1;
        const MODULE: &'static str = "test_adds";
    }

    /// Where `Keeps` puts the files it adds: under a directory named after its observable.
    pub fn dir(_: ObservableKind, value: &str) -> String {
        format!("{value}/")
    }

    /// A cacheable lookup whose results add files, whose tasks the tests end themselves.
    pub struct Keeps;

    impl Module for Keeps {
        const NAME: &'static str = "test_keeps_files";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const ADDS_FETCHED_FILES: bool = true;
        const CACHE: Option<Cache> = Some(Cache {
            paths: CachePaths::Under(dir),
            ..Cache::new(1, std::time::Duration::from_secs(3600))
        });
        type Output = KeptNote;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Keeps)
        }
    }

    impl Lookup for Keeps {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<KeptNote>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }

    /// A lookup whose results add observables and files, whose tasks the tests end themselves.
    pub struct Adds;

    impl Module for Adds {
        const NAME: &'static str = "test_adds";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const ADDS_FETCHED_FILES: bool = true;
        type Output = AddsNote;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Adds)
        }
    }

    impl Lookup for Adds {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<AddsNote>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }
}

/// A core running `Keeps` and `Adds`, in a mode `kept` that runs both.
async fn kept_files_core() -> Core {
    let mode = ace_core::modes::AnalysisMode {
        name: "kept".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["test_keeps_files".to_owned(), "test_adds".to_owned()],
        disabled_modules: Vec::new(),
    };
    Core::start_with(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<kept_files::Keeps>(),
            ace_sdk::Manifest::lookup::<kept_files::Adds>(),
        ]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &["test_keeps_files", "test_adds"],
        Duration::from_secs(30),
    )
    .await
}

/// A root in the `kept` mode with a task of `module` on each fqdn in `values`.
async fn kept_root(core: &Core, module: &str, values: &[&str]) -> uuid::Uuid {
    let root = ace_core::tree::NewRoot::new("kept");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    for value in values {
        queue_on(
            core,
            root.id,
            ace_results::ObservableKind::Fqdn,
            value,
            module,
        )
        .await;
    }
    root.id
}

/// A `Done` end of `module`'s task that adds `files`, uploaded for `task` first, and the fqdns
/// `adds`.
async fn done_adding(
    client: &ace_pool::client::LeaseClient,
    module: &str,
    task: i64,
    dir: &Path,
    files: &[(&str, &[u8])],
    adds: &[&str],
) -> ace_sdk::wire::TaskEnd {
    let mut result = match module {
        "test_keeps_files" => ace_results::ResultEnvelope::new(kept_files::KeptNote {}).to_raw(),
        _ => ace_results::ResultEnvelope::new(kept_files::AddsNote {}).to_raw(),
    }
    .expect("raw");
    for (path, bytes) in files {
        let sha256 = Sha256(sha2::Sha256::digest(bytes).into());
        let url = client
            .upload_url(task, &sha256, bytes.len() as u64)
            .await
            .expect("a URL");
        upload_bytes(client, &url, dir, bytes).await;
        result.files.push(
            serde_json::from_value(serde_json::json!({
                "path": path, "sha256": sha256.to_hex(), "size": bytes.len(),
            }))
            .expect("a file"),
        );
    }
    for value in adds {
        result.observables.push(ace_results::NewObservable::new(
            ace_results::ObservableKind::Fqdn,
            *value,
        ));
    }
    ace_sdk::wire::TaskEnd::Done {
        result,
        writes: Vec::new(),
        probes: Default::default(),
        keep: true,
        keep_for_seconds: None,
    }
}

/// Leases the tasks of `module` in `root`, one per client, by their observables' values.
async fn lease_each(
    core: &Core,
    module: &str,
    values: &[&str],
) -> Vec<(ace_pool::client::LeaseClient, i64)> {
    let mut leased = Vec::new();
    for _ in values {
        let client = ace_pool::client::LeaseClient::new(
            &core.url,
            common::TOKEN,
            &format!("w{}", leased.len()),
        )
        .expect("a client");
        let task = lease_one(&client, module).await;
        leased.push((task.observable.value.clone(), client, task.id));
    }
    values
        .iter()
        .map(|value| {
            let at = leased
                .iter()
                .position(|(v, _, _)| v == value)
                .unwrap_or_else(|| {
                    panic!(
                        "no task on {value}: {:?}",
                        leased.iter().map(|l| &l.0).collect::<Vec<_>>()
                    )
                });
            let (_, client, task) = leased.remove(at);
            (client, task)
        })
        .collect()
}

/// Cancels the root's analysis, so its queued tasks are leased no more.
async fn cancel(core: &Core, root: uuid::Uuid) {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
}

/// The root's results of `module`, as (observable value, whether a kept result stood in).
async fn results_of(core: &Core, root: uuid::Uuid, module: &str) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT o.value, r.cached_at IS NOT NULL FROM analysis.results r
         JOIN analysis.observables o ON o.id = r.observable_id
         WHERE r.root_id = $1 AND r.module = $2 ORDER BY o.value",
    )
    .bind(root)
    .bind(module)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// The result kept for known.example, which adds `bytes`, landed in a root of its own, which is
/// then cancelled: its landing queued test_adds on known.example, which no later lease is for.
async fn keep_a_result_adding(core: &Core, dir: &Path, bytes: &[u8]) -> uuid::Uuid {
    let first = kept_root(core, "test_keeps_files", &["known.example"]).await;
    let [(client, task)] = &lease_each(core, "test_keeps_files", &["known.example"]).await[..]
    else {
        unreachable!("one task")
    };
    let end = done_adding(
        client,
        "test_keeps_files",
        *task,
        dir,
        &[("known.example/same.bin", bytes)],
        &[],
    )
    .await;
    client.end(*task, &end).await.expect("ends");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM cache.results")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(kept, 1);
    cancel(core, first).await;
    first
}

/// A landing that adds known.example in a root of its own, through the lease API.
async fn land_adding_known(core: &Core, dir: &Path, value: &str) -> uuid::Uuid {
    let root = kept_root(core, "test_adds", &[value]).await;
    let [(client, task)] = &lease_each(core, "test_adds", &[value]).await[..] else {
        unreachable!("one task")
    };
    let end = done_adding(client, "test_adds", *task, dir, &[], &["known.example"]).await;
    client.end(*task, &end).await.expect("ends");
    root
}

/// How many of `logs`' lines say a hit in `root` found a kept result's file another transaction's.
/// Only the root's own lines count: a capture of every thread has other tests' too, when tests
/// share a process.
fn locked_hits(logs: &ace_testkit::LogCapture, root: uuid::Uuid) -> usize {
    let root = root.to_string();
    logs.text()
        .lines()
        .filter(|line| {
            line.contains(&root) && line.contains("a kept result's file is another transaction's")
        })
        .count()
}

/// A kept result whose file the bucket is deleting is a miss: the module's task is queued, and the
/// root holds none of the result's files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hit_whose_file_is_going_is_a_miss() {
    let core = kept_files_core().await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let bytes: &[u8] = b"bytes the bucket is deleting";
    keep_a_result_adding(&core, dir.path(), bytes).await;
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(ALERT_FILES)
        .bind(Sha256(sha2::Sha256::digest(bytes).into()).to_hex())
        .execute(db.pool())
        .await
        .expect("marks the object going");
    let logs = ace_testkit::LogCapture::all_threads();
    let root = land_adding_known(&core, dir.path(), "c.example").await;
    let taken = locked_hits(&logs, root);
    assert_eq!(results_of(&core, root, "test_keeps_files").await, []);
    assert!(
        core.tasks(root).await.contains(&(
            "test_keeps_files".to_owned(),
            "known.example".to_owned(),
            "queued".to_owned()
        )),
        "{:?}",
        core.tasks(root).await
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'root' AND holder_id = $1",
    )
    .bind(root.to_string())
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(held, 0);
    assert_eq!(taken, 0, "a going file was taken for another's row");
}

/// Issue #48: a landing that adds an observable a kept result stands in for holds the kept result's
/// files under its root's lock (`Orchestrator::try_hit`), while a sibling's landing that adds the
/// same bytes has locked their row (`Bucket::put_in`) and waits for the root. The hit waited for the
/// row in a cycle with it, and Postgres aborted one (40P01), which `Db::transaction` ran again. The
/// root's row is held while each starts, so that the landing with the hit waits for the root first
/// and gets it first, and the other has locked the row by then. The hit now skips a row another
/// transaction holds and leaves the module's task queued, for its lease to land the kept result,
/// and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hit_and_a_landing_putting_the_same_bytes_in_one_root_both_commit() {
    let core = kept_files_core().await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let same: &[u8] = b"bytes a kept result and a sibling's landing both add";

    let first = keep_a_result_adding(&core, dir.path(), same).await;

    // alone, a landing that adds known.example lands the kept result in place of a task
    let alone = land_adding_known(&core, dir.path(), "c.example").await;
    assert_eq!(
        results_of(&core, alone, "test_keeps_files").await,
        [("known.example".to_owned(), true)]
    );
    cancel(&core, alone).await;

    // in another root, b.example's landing adds known.example while a.example's adds the bytes
    let root = kept_root(&core, "test_adds", &["a.example", "b.example"]).await;
    let mut leased = lease_each(&core, "test_adds", &["a.example", "b.example"])
        .await
        .into_iter();
    let (adds_bytes, bytes_task) = leased.next().expect("a.example's");
    let (adds_known, known_task) = leased.next().expect("b.example's");
    let puts = done_adding(
        &adds_bytes,
        "test_adds",
        bytes_task,
        dir.path(),
        &[("a.example/same.bin", same)],
        &[],
    )
    .await;
    let hits = done_adding(
        &adds_known,
        "test_adds",
        known_task,
        dir.path(),
        &[],
        &["known.example"],
    )
    .await;

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let logs = ace_testkit::LogCapture::all_threads();
    let hit = tokio::spawn(async move {
        adds_known
            .end(known_task, &hits)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the landing with the hit").await;
    let put = tokio::spawn(async move {
        adds_bytes
            .end(bytes_task, &puts)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the landing that adds the bytes").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (hit, put) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(hit, put) })
            .await
            .expect("both end");
    assert_eq!(hit.expect("doesn't panic"), Ok(()));
    assert_eq!(put.expect("doesn't panic"), Ok(()));
    assert_eq!(
        locked_hits(&logs, root),
        1,
        "the hit wasn't taken for another's row:\n{}",
        logs.text()
    );
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // the hit was put off: the module's task is queued for its lease, and no kept result stood in
    assert_eq!(results_of(&core, root, "test_keeps_files").await, []);
    assert!(
        core.tasks(root).await.contains(&(
            "test_keeps_files".to_owned(),
            "known.example".to_owned(),
            "queued".to_owned()
        )),
        "{:?}",
        core.tasks(root).await
    );
    let holders: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds
         WHERE pool = $1 AND sha256 = $2 AND holder_kind = 'root' ORDER BY holder_id",
    )
    .bind(ALERT_FILES)
    .bind(Sha256(sha2::Sha256::digest(same).into()).to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let mut roots = vec![first.to_string(), alone.to_string(), root.to_string()];
    roots.sort();
    assert_eq!(
        holders,
        roots
            .into_iter()
            .map(|r| ("root".to_owned(), r))
            .collect::<Vec<_>>()
    );
}

/// The deadlocks Postgres has counted in this test's database. A session reports the deadlocks it
/// counted only when it goes idle, up to 10 seconds later, or when it ends, so this ends every other
/// session in the database and waits for them to go before it reads. The core's pool opens new
/// ones as it needs them.
async fn deadlocks_counted(db: &ace_core::db::Db) -> i64 {
    let mut own = db.pool().acquire().await.expect("a connection");
    let others: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND pid <> pg_backend_pid()",
    )
    .fetch_all(&mut *own)
    .await
    .expect("reads pg_stat_activity");
    sqlx::query("SELECT pg_terminate_backend(pid) FROM unnest($1::int[]) AS pid")
        .bind(&others)
        .execute(&mut *own)
        .await
        .expect("ends the other sessions");
    let started = std::time::Instant::now();
    loop {
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE pid = ANY($1::int[])")
                .bind(&others)
                .fetch_one(&mut *own)
                .await
                .expect("reads pg_stat_activity");
        if left == 0 {
            break;
        }
        // hang guard: a terminated session ends at once; this only stops one that never does
        // hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the other sessions never ended"
        );
        // polls pg_stat_activity for the sessions to go, the state this waits for
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sqlx::query_scalar("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")
        .fetch_one(&mut *own)
        .await
        .expect("reads pg_stat_database")
}

/// A YARA result of the file at `target` with a match of a rule in QA mode, as the YARA
/// module's end has it, so its landing queues a `yara_qa` task.
fn yara_qa_match(target: &str) -> ace_sdk::wire::TaskEnd {
    use ace_results::types::yara::{ScanResult, YaraScanResults};
    let meta = serde_json::json!({
        "uuid": "6a1d3b7e-2f4c-4e8a-9b0d-5c7e1f2a3b4c",
        "modifiers": "qa",
    });
    let result = ace_results::ResultEnvelope::new(YaraScanResults {
        scan_results: vec![ScanResult {
            rule: "qa_candidate".to_owned(),
            namespace: "fixture".to_owned(),
            meta: meta.as_object().expect("an object").clone(),
            tags: Vec::new(),
            commit: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            ruleset: None,
            target: target.to_owned(),
            strings: Vec::new(),
            context: Vec::new(),
            match_context: Vec::new(),
        }],
    })
    .to_raw()
    .expect("raw");
    ace_sdk::wire::TaskEnd::Done {
        result,
        writes: Vec::new(),
        probes: Default::default(),
        keep: false,
        keep_for_seconds: None,
    }
}

/// Issue #48, in `ace serve`'s QA recorder: it ended its task under the root's lock and then held
/// the matched file's object (`yara_qa::record`), while a landing in the same root that adds the
/// same bytes locks the object's row (`Bucket::put_in`) and then the root's. The two waited in a
/// cycle, and Postgres aborted one (40P01), which `Db::transaction` ran again. The root's row is
/// held while each starts, so that each reaches the first lock it takes before either goes on: the
/// recorder waits first, so it gets the root first. The recorder now locks the object's row before
/// the root's, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_qa_recorder_and_a_landing_putting_the_same_bytes_both_commit() {
    let yara = ace_mod_yara::MANIFEST.name;
    let mode = ace_core::modes::AnalysisMode {
        name: "qa".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![yara.to_owned(), "test_adds".to_owned()],
        disabled_modules: Vec::new(),
    };
    let core = Core::start_with(
        ace_core::eligibility::Catalog::new([
            ace_mod_yara::MANIFEST,
            ace_sdk::Manifest::lookup::<kept_files::Adds>(),
        ]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &[yara, "test_adds"],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let same: &[u8] = b"xx QA ONLY xx, which a sibling's landing adds too";
    let (root, sha256) = common::root_with_bytes(&core, "qa", same, "invoice.pdf").await;
    queue_on(
        &core,
        root,
        ace_results::ObservableKind::Fqdn,
        "a.example",
        "test_adds",
    )
    .await;

    // the YARA result with a QA match lands, which queues the recorder's task
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "yara").expect("a client");
    let scanned = lease_one(&scanner, yara).await;
    scanner
        .end(scanned.id, &yara_qa_match("invoice.pdf"))
        .await
        .expect("ends");
    let worker = ace_core::yara_qa::recorder_worker(db.clone());
    let qa = worker.claim().await.expect("claims").expect("the QA task");
    assert_eq!(qa.module, ace_core::yara_qa::QA_MODULE);
    // a.example's task adds the same bytes as a file of its result
    let (adds, adds_task) = lease_each(&core, "test_adds", &["a.example"])
        .await
        .remove(0);
    let puts = done_adding(
        &adds,
        "test_adds",
        adds_task,
        dir.path(),
        &[("a.example/same.bin", same)],
        &[],
    )
    .await;

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let bucket = core.bucket.clone();
    let recorded = tokio::spawn(async move {
        ace_core::yara_qa::record(&worker, &bucket, &qa)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the recorder").await;
    let landed = tokio::spawn(async move {
        adds.end(adds_task, &puts)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the landing that adds the bytes").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (recorded, landed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(recorded, landed)
    })
    .await
    .expect("both end");
    let recorded = recorded.expect("doesn't panic").expect("records");
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(landed.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // the bytes are the root's and the QA match's
    let mut holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    holds.sort();
    assert_eq!(
        holds,
        [
            ("root".to_owned(), root.to_string()),
            ("yara_qa".to_owned(), recorded[0].to_string()),
        ]
    );
}

/// How a QA match is removed while the recorder renews it.
#[derive(Clone, Copy)]
enum Removal {
    Purge,
    Prune,
}

/// A QA match's renewal and its purge, or its prune, at once. Two roots hold the same file, whose
/// YARA results each have a match of the same QA rule: the first root's is recorded, and the second
/// root's renews it. The file's object row is held while each starts, so that the renewal waits for
/// it first and gets it first, and the removal has taken the match's row by then and waits for the
/// object to release the match's hold. The recorder took the object and then waited for the match's
/// row (issue #48's order alone), so the two waited in a cycle, and Postgres aborted one (40P01).
/// It now locks the file's existing match rows first, as the removal does, and both commit at the
/// first try.
async fn a_renewal_and_a_removal_of_one_qa_match_both_commit(removal: Removal) {
    let yara = ace_mod_yara::MANIFEST.name;
    let mode = ace_core::modes::AnalysisMode {
        name: "qa".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![yara.to_owned()],
        disabled_modules: Vec::new(),
    };
    let core = Core::start_with(
        ace_core::eligibility::Catalog::new([ace_mod_yara::MANIFEST]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &[yara],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let bytes: &[u8] = b"xx QA ONLY xx, in two roots";
    let (first, sha256) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let (second, _) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "yara").expect("a client");
    for _ in [first, second] {
        let scanned = lease_one(&scanner, yara).await;
        scanner
            .end(scanned.id, &yara_qa_match("invoice.pdf"))
            .await
            .expect("ends");
    }
    let worker = ace_core::yara_qa::recorder_worker(db.clone());
    let mut claimed = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims") {
        claimed.push(task);
    }
    assert_eq!(claimed.len(), 2, "{claimed:?}");
    let at = claimed
        .iter()
        .position(|t| t.root == first)
        .expect("the first root's");
    let recorded = ace_core::yara_qa::record(&worker, &core.bucket, &claimed.remove(at))
        .await
        .expect("records");
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    let renewal = claimed.remove(0);
    assert_eq!(renewal.root, second);
    if let Removal::Prune = removal {
        sqlx::query("UPDATE yara.qa_matches SET expires_at = now() - interval '1 day'")
            .execute(db.pool())
            .await
            .expect("expires the match");
    }

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(sha256.to_hex())
        .execute(holder.conn())
        .await
        .expect("holds the object's row");
    let bucket = core.bucket.clone();
    let renewed = tokio::spawn(async move {
        ace_core::yara_qa::record(&worker, &bucket, &renewal)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the renewal").await;
    let removing = db.clone();
    let ids = recorded.clone();
    let removed = tokio::spawn(async move {
        let ids = &ids;
        removing
            .transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    Ok::<_, ace_core::yara_qa::QaError>(match removal {
                        Removal::Purge => {
                            ace_core::yara_qa::purge_in(
                                tx,
                                "6a1d3b7e-2f4c-4e8a-9b0d-5c7e1f2a3b4c",
                                ace_core::yara_qa::PurgeTarget::Matches(ids),
                            )
                            .await?
                            .0
                        }
                        Removal::Prune => ace_core::yara_qa::prune_expired_in(tx).await?,
                    })
                })
            })
            .await
            .map(|removed| removed.len())
            .map_err(|e| format!("{e:#}"))
    });
    // the removal waits too, or, a prune, skips the match the renewal has locked and ends
    let started = std::time::Instant::now();
    while !removed.is_finished() && sessions_waiting(db).await < 2 {
        // hang guard: the removal reaches the lock it waits for, or its end, at once; this only
        // stops one that never does hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the removal never waited or ended"
        );
        // polls pg_locks for the wait, the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    holder.rollback().await.expect("lets the object's row go");
    // hang guard: both go on once the object's row is let go, or Postgres's deadlock check aborts
    // one within its deadlock_timeout; this only stops a lost wake hanging the run
    let (renewed, removed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(renewed, removed)
    })
    .await
    .expect("both end");
    assert_eq!(renewed.expect("doesn't panic"), Ok(recorded.clone()));
    let removed = removed.expect("doesn't panic").expect("removes");
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // a purge removes the renewed match after the renewal; a prune skips it, and the renewal keeps it
    let left: Vec<(i64, i32)> = sqlx::query_as("SELECT id, hit_count FROM yara.qa_matches")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    match removal {
        Removal::Purge => {
            assert_eq!(removed, 1);
            assert_eq!(left, []);
        }
        Removal::Prune => {
            assert_eq!(removed, 0);
            assert_eq!(left, [(recorded[0], 2)]);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_and_a_purge_of_one_qa_match_both_commit() {
    a_renewal_and_a_removal_of_one_qa_match_both_commit(Removal::Purge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_and_a_prune_of_one_qa_match_both_commit() {
    a_renewal_and_a_removal_of_one_qa_match_both_commit(Removal::Prune).await;
}
