use super::common::*;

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
