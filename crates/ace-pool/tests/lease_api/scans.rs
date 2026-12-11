use super::common::*;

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
