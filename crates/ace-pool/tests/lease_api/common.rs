//! Shared helpers for the `lease_api` integration tests.

pub(super) use crate::common;
pub(super) use ace_core::bucket::ALERT_FILES;
pub(super) use ace_results::Sha256;
pub(super) use ace_store::Store;
pub(super) use common::{Core, test_pool};
pub(super) use sha2::Digest as _;
pub(super) use std::path::Path;
pub(super) use std::time::Duration;

pub(crate) const OTHER_TOKEN: &str = "ace-rs-test-other-pool-token";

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

pub(super) fn subject(value: &str) -> serde_json::Value {
    serde_json::json!({"subject": {"type": "snort_sig", "value": value}})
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

/// The email module's result for the email at `path`, as ace-rs parses it.
pub(super) fn parsed_email(
    path: &std::path::Path,
) -> ace_results::ResultEnvelope<serde_json::Value> {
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
pub(super) async fn email_root(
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

/// A lookup that asks the thread store which of its own message id and two others it holds, and
/// fails with the answer, so a test reads what reached it through the pool's client.
pub(super) mod recorded {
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

/// A root holding the fixture `name` at the path `name`, with a task of `module` on it.
pub(super) async fn file_root(
    core: &Core,
    path: &std::path::Path,
    name: &str,
    module: &str,
) -> uuid::Uuid {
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

/// Test parser module exercising the two-run `queue.scans` protocol (`Delay::with_scan` ->
/// `TaskContext::scan`) for the scanner pool and lease API tests below, now that
/// `JavaScriptDeobfuscationAnalyzer` itself runs through the sandbox tool runner (PLAN.md 8.8).
pub(super) struct TestJsScanModule;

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

/// Uploads `bytes` to `url`, through a file in `dir`.
pub(super) async fn upload_bytes(
    client: &ace_pool::client::LeaseClient,
    url: &ace_sdk::wire::Presigned,
    dir: &Path,
    bytes: &[u8],
) {
    let path = dir.join(Sha256(sha2::Sha256::digest(bytes).into()).to_hex());
    std::fs::write(&path, bytes).expect("writes");
    client.upload(url, &path).await.expect("uploads");
}

/// How many sessions in this test's database wait for a lock another holds.
pub(super) async fn sessions_waiting(db: &ace_core::db::Db) -> i64 {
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

pub(super) static FAKE_PROBE: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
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

pub(super) static FAKE_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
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

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Makes an action waiting for its backoff due now.
pub(super) async fn make_due(core: &Core, id: i64) {
    sqlx::query("UPDATE queue.actions SET run_after = now() WHERE id = $1")
        .bind(id)
        .execute(core.test_db.db().pool())
        .await
        .expect("updates");
}

/// A check's transient errors in a row, and how long after its last try it's due again.
pub(super) async fn streak_and_wait(core: &Core, id: i64) -> (i32, f64) {
    sqlx::query_as(
        "SELECT error_streak, extract(epoch FROM run_after - updated_at)::float8
         FROM queue.actions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads")
}

pub(super) async fn tries_on_history(core: &Core, id: i64) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM queue.action_attempts WHERE action_id = $1")
        .bind(id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("reads")
}

pub(super) fn transient() -> ace_sdk::actions::ProbeOutcome {
    ace_sdk::actions::ProbeOutcome::TransientError {
        error: "503 Service Unavailable".to_owned(),
        message: None,
    }
}

pub(super) fn rate_limited(seconds: f64) -> ace_sdk::actions::ProbeOutcome {
    ace_sdk::actions::ProbeOutcome::RateLimited {
        seconds,
        message: Some("429 Too Many Requests".to_owned()),
    }
}

/// The pause a rate limit set on a handler, from the database's clock.
pub(super) async fn paused_until(
    core: &Core,
    handler: &str,
) -> Option<chrono::DateTime<chrono::Utc>> {
    sqlx::query_scalar(
        "SELECT paused_until FROM queue.action_pauses
         WHERE kind = 'remediation_check' AND handler = $1",
    )
    .bind(handler)
    .fetch_optional(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// Lookups that declare `remediation-check`, which no module of ace-rs's does: the first alone, the
/// second with `smtp-log` too, so a test can send a write that may not come with a delay, and the
/// third declaring the immediate `remediation-check` read.
pub(super) mod checks {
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

pub(super) const DELIVERY: &str = "<m@example.com>|bob@example.com";

pub(super) const SVS_RULE: &str = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";

pub(super) fn skipped() -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Skipped {
        reason: "nothing to do".into(),
        writes: Vec::new(),
    }
}

pub(super) mod asks {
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

pub(super) fn write(name: &str, body: serde_json::Value) -> ace_sdk::writes::WireWrite {
    ace_sdk::writes::WireWrite {
        write: name.to_owned(),
        body,
    }
}

/// Holds `root`'s row until the returned transaction ends, as a landing's lock does.
pub(super) async fn hold_root(
    db: &ace_core::db::Db,
    root: uuid::Uuid,
) -> ace_core::db::Tx<'static> {
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    holder
}

/// Cancels the root's analysis, so its queued tasks are leased no more.
pub(super) async fn cancel(core: &Core, root: uuid::Uuid) {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
}

/// The deadlocks Postgres has counted in this test's database. A session reports the deadlocks it
/// counted only when it goes idle, up to 10 seconds later, or when it ends, so this ends every other
/// session in the database and waits for them to go before it reads. The core's pool opens new
/// ones as it needs them.
pub(super) async fn deadlocks_counted(db: &ace_core::db::Db) -> i64 {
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
