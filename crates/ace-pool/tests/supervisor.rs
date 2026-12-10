//! PLAN.md 2.17's Done check: a panicking parser leaves a failed-task row and the supervisor
//! keeps leasing, a task process has no capabilities, and the archive module (on test.r07, a
//! RAR 5 file) and the YARA module each run contained. The supervisor is the test pool binary
//! in its parsers mode, running task processes as the dev image's ace-rs-task user. Also: a cancel
//! and a shutdown each kill a running task process. `hung_tasks.rs` covers the deadline.

use crate::common;

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use ace_core::tree::{self, NewRoot};
use ace_pool::testing;
use ace_results::{NewObservable, ObservableKind};
use serde_json::json;

use common::{
    Core, PoolProcess, root_with_bytes, root_with_file, root_with_tasks, task_of, test_pool,
    wait_until_idle,
};

/// The supervisor, running task processes as ace-rs-task.
fn supervisor(core: &Core, extra: &[&str]) -> PoolProcess {
    let mut args = vec![
        "parsers",
        "--task-user",
        "ace-rs-task",
        "--concurrency",
        "1",
    ];
    args.extend_from_slice(extra);
    PoolProcess::start(test_pool(core, &args))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_parser_fails_its_task_and_the_supervisor_keeps_leasing() {
    let core = Core::start(
        testing::test_manifests(),
        &["test_panicking_parser", "test_capabilities"],
        Duration::from_secs(30),
    )
    .await;
    let panics = root_with_tasks(
        &core,
        &["first.example.com".to_owned()],
        "test_panicking_parser",
    )
    .await;
    let reports = root_with_tasks(
        &core,
        &["second.example.com".to_owned()],
        "test_capabilities",
    )
    .await;

    let mut pool = supervisor(&core, &[]);
    wait_until_idle(&core, panics, Duration::from_secs(60)).await;
    wait_until_idle(&core, reports, Duration::from_secs(60)).await;
    assert!(pool.running(), "the supervisor kept running");
    let stderr = pool.stop();

    let (state, error) = task_of(&core, panics, "test_panicking_parser").await;
    assert_eq!(state, "failed", "{stderr}");
    assert_eq!(
        error.as_deref(),
        Some("the module panicked: test_panicking_parser was given first.example.com")
    );
    // the next task ran after the panic, and its process had no capabilities
    let (state, _) = task_of(&core, reports, "test_capabilities").await;
    assert_eq!(state, "done", "{stderr}");
    let note: String =
        sqlx::query_scalar("SELECT details->>'note' FROM analysis.results WHERE root_id = $1")
            .bind(reports)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the report");
    println!("{note}");
    for wanted in [
        "Uid: 10001 10001 10001 10001",
        "CapInh: 0000000000000000",
        "CapPrm: 0000000000000000",
        "CapEff: 0000000000000000",
        "CapAmb: 0000000000000000",
    ] {
        assert!(note.contains(wanted), "{wanted} in {note}");
    }
    assert!(
        note.contains("Groups:;") || note.ends_with("Groups:"),
        "no groups in {note}"
    );
}

/// The supervisor with `log` as its `ACE_RS_LOG`, which it passes its task processes, writing its
/// records as plain text, so a field reads as `name=value`.
fn logging_supervisor(core: &Core, log: &str) -> PoolProcess {
    let mut command = test_pool(
        core,
        &[
            "parsers",
            "--task-user",
            "ace-rs-task",
            "--concurrency",
            "1",
        ],
    );
    command.env("ACE_RS_LOG", log).env("NO_COLOR", "1");
    PoolProcess::start(command)
}

async fn task_id(core: &Core, root: uuid::Uuid, module: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM queue.tasks WHERE root_id = $1 AND module = $2")
        .bind(root)
        .bind(module)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the task")
}

/// The pool's records of task `id`'s events: those the supervisor relayed from its process under
/// the module's own target (`ace_pool::testing`).
fn relayed(stderr: &str, id: i64) -> Vec<&str> {
    stderr
        .lines()
        .filter(|line| {
            line.contains(": ace_pool::testing: ") && line.contains(&format!(" task={id} "))
        })
        .collect()
}

/// A module's log events in a contained task process reach the pool's log at their own level, with
/// the task's id and the event's fields, where they used to be dropped: a task process had no
/// subscriber. A DEBUG line stays out at the default filter and comes in when `ACE_RS_LOG` turns the
/// module up. A line the process prints itself is logged as before, and a failed task's reason is
/// made from those lines alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_modules_log_events_in_a_task_process_reach_the_pools_log_at_their_level() {
    let core = Core::start(
        testing::test_manifests(),
        &["test_logs"],
        Duration::from_secs(30),
    )
    .await;
    let logs = root_with_tasks(&core, &["logs.example.com".to_owned()], "test_logs").await;
    let exits = root_with_tasks(&core, &["exits.example.com".to_owned()], "test_logs").await;
    let mut pool = logging_supervisor(&core, "info");
    wait_until_idle(&core, logs, Duration::from_secs(60)).await;
    wait_until_idle(&core, exits, Duration::from_secs(60)).await;
    let stderr = pool.stop();

    let (state, _) = task_of(&core, logs, "test_logs").await;
    assert_eq!(state, "done", "{stderr}");
    let id = task_id(&core, logs, "test_logs").await;
    let records = relayed(&stderr, id);
    assert_eq!(records.len(), 2, "the WARN and the ERROR\n{stderr}");
    let warning = records[0];
    assert!(warning.contains(" WARN "), "{warning}");
    assert!(!warning.contains("ace_pool::task_log"), "{warning}");
    assert!(
        warning.contains("test_logs: a warning about logs.example.com"),
        "{warning}"
    );
    for field in [
        r#"path="/rulesets/aa""#,
        "count=3",
        &format!("root={logs}"),
        "module=test_logs",
        "observable=fqdn:logs.example.com",
    ] {
        assert!(warning.contains(field), "{field} in {warning}");
    }
    let error = records[1];
    assert!(error.contains(" ERROR "), "{error}");
    assert!(error.contains(r#"error="no space left""#), "{error}");
    assert!(!stderr.contains("a routine line"), "{stderr}");
    // the process's own line, as it was
    assert!(
        stderr.lines().any(|line| line.contains(" INFO ")
            && line.contains(&format!(
                "task process: test_logs: a line of its own about logs.example.com task={id}"
            ))),
        "{stderr}"
    );
    assert!(!stderr.contains(r#"{"task_log":"#), "{stderr}");

    let (state, error) = task_of(&core, exits, "test_logs").await;
    assert_eq!(state, "failed", "{stderr}");
    let error = error.expect("a reason");
    assert!(
        error.starts_with("the task process exited 3: contained: "),
        "{error}"
    );
    assert!(
        error.ends_with(" | test_logs: a line of its own about exits.example.com"),
        "{error}"
    );
    assert!(
        !error.contains("a warning") && !error.contains("task_log"),
        "{error}"
    );

    // the module turned up: the task process logs its DEBUG line, and the supervisor passes it on
    let debug = root_with_tasks(&core, &["debug.example.com".to_owned()], "test_logs").await;
    let mut pool = logging_supervisor(&core, "info,ace_pool::testing=debug");
    wait_until_idle(&core, debug, Duration::from_secs(60)).await;
    let stderr = pool.stop();
    let id = task_id(&core, debug, "test_logs").await;
    let records = relayed(&stderr, id);
    assert_eq!(records.len(), 3, "{stderr}");
    assert!(
        records[1].contains(" DEBUG ")
            && records[1].contains("test_logs: a routine line about debug.example.com"),
        "{stderr}"
    );

    // JSON log format with a target-scoped filter: DEBUG for `ace_pool::testing` arrives as a
    // structured JSON event under its own target with separate fields, while `warn` keeps
    // supervisor INFO lines out.
    let json_root = root_with_tasks(&core, &["json.example.com".to_owned()], "test_logs").await;
    let mut command = test_pool(
        &core,
        &[
            "parsers",
            "--task-user",
            "ace-rs-task",
            "--concurrency",
            "1",
        ],
    );
    command
        .env("ACE_RS_LOG", "warn,ace_pool::testing=debug")
        .env("ACE_RS_LOG_FORMAT", "json");
    let mut pool = PoolProcess::start(command);
    wait_until_idle(&core, json_root, Duration::from_secs(60)).await;
    let stderr = pool.stop();
    let id = task_id(&core, json_root, "test_logs").await;
    let all_records: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect();
    assert!(
        !all_records
            .iter()
            .any(|v| v["level"] == "INFO" || v["target"] == "ace_pool::task_log"),
        "unexpected INFO or ace_pool::task_log record under warn,ace_pool::testing=debug: {stderr}"
    );
    let events: Vec<serde_json::Value> = all_records
        .into_iter()
        .filter(|v| v["target"] == "ace_pool::testing" && v["fields"]["task"] == id)
        .collect();
    assert_eq!(events.len(), 3, "{stderr}");
    assert_eq!(events[0]["level"], "WARN");
    assert_eq!(events[0]["fields"]["path"], "/rulesets/aa");
    assert_eq!(events[0]["fields"]["count"], 3);
    assert_eq!(events[0]["fields"]["root"], json_root.to_string());
    assert_eq!(events[0]["fields"]["module"], "test_logs");
    assert_eq!(events[0]["fields"]["observable"], "fqdn:json.example.com");
    assert_eq!(events[1]["level"], "DEBUG");
    assert_eq!(
        events[1]["fields"]["message"],
        "test_logs: a routine line about json.example.com"
    );
    assert_eq!(events[2]["level"], "ERROR");
    assert_eq!(events[2]["fields"]["error"], "no space left");
}

/// #26, PLAN.md decision 66: a task process has the observable types the site's types file added to
/// its supervisor's, though it can't read the file, so a task on an observable of a type only the
/// file defines runs, and its module sees where the type sits. A task process used to have the
/// binary's types alone, and its request didn't read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_process_has_the_types_its_supervisor_read_from_the_types_file() {
    let types = tempfile::tempdir().expect("a directory");
    let path = types.path().join("observable_types.yaml");
    let file = "types:\n  zz_site_host:\n    extends: fqdn\n    description: a host only the site's file names\n";
    std::fs::write(&path, file).expect("the types file");
    // the core's process knows them as the core does, from the same file
    let entries = ace_sdk::overlay::parse_types_file(file).expect("parses");
    assert!(ace_results::merge_file_types(&entries).refused.is_empty());
    let site_host: ObservableKind = "zz_site_host".parse().expect("the site's type");

    let core = Core::start(
        testing::test_manifests(),
        &["test_kind"],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let root = NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let observable = tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(site_host, "host.example.com".to_owned()),
    )
    .await
    .expect("adds")
    .id;
    ace_core::queue::enqueue(&mut tx, root.id, observable, "test_kind")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");

    let types_arg = path.display().to_string();
    let mut pool = supervisor(&core, &["--types", &types_arg]);
    wait_until_idle(&core, root.id, Duration::from_secs(60)).await;
    let stderr = pool.stop();

    let (state, error) = task_of(&core, root.id, "test_kind").await;
    assert_eq!((state.as_str(), error), ("done", None), "{stderr}");
    let note: String =
        sqlx::query_scalar("SELECT details->>'note' FROM analysis.results WHERE root_id = $1")
            .bind(root.id)
            .fetch_one(db.pool())
            .await
            .expect("the note");
    assert_eq!(note, "zz_site_host < fqdn");
}

/// PLAN.md 3.6: a task process's end carries how long its module's `analyze` took, which the
/// process wrote with its end, and the CPU of the process and of its tools, which the supervisor read
/// from their rusage when it reaped them. A process that panicked wrote no end, so its task has no
/// `analyze` time, and its CPU all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_processs_end_carries_its_analyze_time_and_its_cpu_with_its_tools() {
    let core = Core::start(
        testing::test_manifests(),
        &[
            "test_runs_tool",
            "test_capabilities",
            "test_panicking_parser",
        ],
        Duration::from_secs(30),
    )
    .await;
    let tool = format!("test-tool={}", env!("CARGO_BIN_EXE_containment-test-task"));
    // a tool that spins for half a CPU second, which the task process waits for and doesn't use
    let (spins, sha256) =
        root_with_bytes(&core, "event", b"--uncontained\ncpu\n0.5", "cpu.txt").await;
    common::enqueue(&core, spins, &sha256.to_hex(), "test_runs_tool").await;
    let reports = root_with_tasks(
        &core,
        &["reports.example.com".to_owned()],
        "test_capabilities",
    )
    .await;
    let panics = root_with_tasks(
        &core,
        &["panics.example.com".to_owned()],
        "test_panicking_parser",
    )
    .await;
    let mut pool = supervisor(&core, &["--tool", &tool]);
    for root in [spins, reports, panics] {
        wait_until_idle(&core, root, Duration::from_secs(60)).await;
    }
    let stderr = pool.stop();
    let cost = |root: uuid::Uuid, module: &'static str| {
        let db = core.test_db.db().pool().clone();
        async move {
            sqlx::query_as::<_, (String, Option<f64>, Option<f64>)>(
                "SELECT state::text, analyze_seconds, cpu_seconds FROM queue.tasks
                 WHERE root_id = $1 AND module = $2",
            )
            .bind(root)
            .bind(module)
            .fetch_one(&db)
            .await
            .expect("the task")
        }
    };

    let (state, analyze, cpu) = cost(spins, "test_runs_tool").await;
    assert_eq!(state, "done", "{stderr}");
    let (analyze, cpu) = (analyze.expect("an analyze time"), cpu.expect("a CPU"));
    // the tool's half second is in both: the module waited for it, and its CPU is the task's
    assert!(analyze >= 0.5, "{analyze}");
    assert!(cpu >= 0.5, "{cpu}");

    let (state, analyze, cpu) = cost(reports, "test_capabilities").await;
    assert_eq!(state, "done", "{stderr}");
    assert!(analyze.is_some_and(|s| s >= 0.0), "{analyze:?}");
    assert!(cpu.is_some_and(|s| s >= 0.0), "{cpu:?}");

    let (state, analyze, cpu) = cost(panics, "test_panicking_parser").await;
    assert_eq!(state, "failed", "{stderr}");
    assert_eq!(analyze, None, "the process wrote no end");
    assert!(cpu.is_some_and(|s| s >= 0.0), "{cpu:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_archive_module_unpacks_rar_5_in_a_contained_task_process() {
    let core = Core::start(
        vec![ace_mod_archive::MANIFEST],
        &["archive"],
        Duration::from_secs(30),
    )
    .await;
    let (root, _, rar) = core
        .root_with_file("file", "ace3/archive/test.r07", "test.r07")
        .await;
    let mut pool = supervisor(&core, &[]);
    let started = std::time::Instant::now();
    loop {
        let (state, _) = task_of(&core, root, "archive").await;
        if state != "queued" && state != "running" {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the archive task is still {state}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stderr = pool.stop();
    let rows = core.tasks(root).await;
    println!("{rows:?}");
    assert_eq!(
        rows[0],
        ("archive".to_owned(), rar.to_hex(), "done".to_owned()),
        "{stderr}"
    );
    assert!(stderr.contains("contained: Contained"), "{stderr}");
    let (count, paths): (i32, Vec<String>) = sqlx::query_as(
        "SELECT (r.details->>'file_count')::int,
                ARRAY(SELECT path FROM analysis.files f
                      WHERE f.root_id = r.root_id AND f.path <> 'test.r07' ORDER BY path)
         FROM analysis.results r WHERE r.root_id = $1 AND r.module = 'archive'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the archive's result");
    println!("{count} files: {paths:?}");
    assert!(count > 0);
    assert!(!paths.is_empty());
    assert!(
        paths.iter().all(|p| p.starts_with("test.r07.extracted/")),
        "{paths:?}"
    );
}

/// The states and errors of `pdf_analyzer` tasks, with the module left to finish.
async fn pdf_task(
    core: &Core,
    root: uuid::Uuid,
    within: Duration,
) -> (String, Option<String>, f64) {
    let started = std::time::Instant::now();
    loop {
        let (state, error) = task_of(core, root, "pdf_analyzer").await;
        if state != "queued" && state != "running" {
            return (state, error, started.elapsed().as_secs_f64());
        }
        assert!(started.elapsed() < within, "the PDF task is still {state}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pdf_module_reads_an_aes_pdf_in_a_contained_task_process() {
    let core = Core::start(
        vec![ace_mod_pdf::MANIFEST],
        &["pdf_analyzer"],
        Duration::from_secs(30),
    )
    .await;
    let (root, _, _) = core
        .root_with_file("file", "ace-rs/pdf/encrypted_aes_256_r6.pdf", "doc.pdf")
        .await;
    let mut pool = supervisor(&core, &[]);
    let (state, error, _) = pdf_task(&core, root, Duration::from_secs(60)).await;
    let stderr = pool.stop();
    assert_eq!((state.as_str(), error), ("done", None), "{stderr}");
    assert!(stderr.contains("contained: Contained"), "{stderr}");
    let (method, paths): (Option<String>, Vec<String>) = sqlx::query_as(
        "SELECT r.details->'encryption'->>'method',
                ARRAY(SELECT path FROM analysis.files f
                      WHERE f.root_id = r.root_id AND f.path <> 'doc.pdf' ORDER BY path)
         FROM analysis.results r WHERE r.root_id = $1 AND r.module = 'pdf_analyzer'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the result");
    assert_eq!(method.as_deref(), Some("aesv3"), "{stderr}");
    assert_eq!(
        paths,
        [
            "doc.pdf.annotation_uris.txt",
            "doc.pdf.decrypted.pdf",
            "doc.pdf.decrypted.pdf.pdfparser",
            "doc.pdf.field_payload_decoded.bin",
            // Ghostscript's rewrite, from the sandbox runner, as the task's user
            "doc.pdf.gs.pdf",
            "doc.pdf.js_script.js",
            "doc.pdf.js_stream.js",
            "doc.pdf.pdfparser",
        ]
    );
}

/// PLAN.md 4.9: a stream that decodes past the address-space limit inside libqpdf leaves a row, and
/// the next task runs. A few MB of file decode to more than the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pdf_that_exhausts_a_task_leaves_a_row_and_the_supervisor_keeps_leasing() {
    use std::io::Write;

    let core = Core::start(
        vec![ace_mod_pdf::MANIFEST],
        &["pdf_analyzer"],
        Duration::from_secs(30),
    )
    .await;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    let zeros = vec![0u8; 1 << 24];
    for _ in 0..(3u64 << 30) / (1 << 24) {
        encoder.write_all(&zeros).expect("compresses");
    }
    let bomb = encoder.finish().expect("compresses");
    let mut file = b"%PDF-1.7\n1 0 obj\n<</Type/Catalog/Pages 2 0 R/Names<</JavaScript<</Names[(a)<</JS 4 0 R>>]>>>>>>\nendobj\n2 0 obj\n<</Type/Pages/Kids[3 0 R]/Count 1>>\nendobj\n3 0 obj\n<</Type/Page/Parent 2 0 R>>\nendobj\n4 0 obj\n<</Filter/FlateDecode/Length ".to_vec();
    file.extend_from_slice(format!("{}>>\nstream\n", bomb.len()).as_bytes());
    file.extend_from_slice(&bomb);
    file.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<</Root 1 0 R>>\n");
    let (bomb_root, _) = root_with_bytes(&core, "file", &file, "bomb.pdf").await;
    let (after, _, _) = core
        .root_with_file("file", "ace3/pdf/Payment_Advice.pdf", "after.pdf")
        .await;
    let mut pool = supervisor(&core, &[]);
    let (state, error, seconds) = pdf_task(&core, bomb_root, Duration::from_secs(120)).await;
    println!("the bomb: {state} in {seconds:.1}s: {error:?}");
    // the limit stops it either in libqpdf, which reports it and leaves the rest of the result, or
    // in an allocation that can't be reported, which fails the task
    assert!(state == "done" || state == "failed", "{state}");
    let (state, error, _) = pdf_task(&core, after, Duration::from_secs(60)).await;
    assert_eq!((state.as_str(), error), ("done", None));
    assert!(pool.running(), "the supervisor kept running");
    let _ = pool.stop();
}

/// A measurement rather than a test (docs/measurements/pdf-hostile.md): each file in the directory
/// `ACE_RS_PDF_HOSTILE` names, as a task with the module's real limits, and what became of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-pdf-hostile makes"]
async fn measure_hostile_pdfs() {
    let dir = std::env::var("ACE_RS_PDF_HOSTILE").expect("ACE_RS_PDF_HOSTILE");
    let core = Core::start(
        vec![ace_mod_pdf::MANIFEST],
        &["pdf_analyzer"],
        Duration::from_secs(300),
    )
    .await;
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    let mut pool = supervisor(&core, &[]);
    for name in names {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        let (root, _) = root_with_bytes(&core, "file", &bytes, &name).await;
        let (state, error, seconds) = pdf_task(&core, root, Duration::from_secs(200)).await;
        let error = error.unwrap_or_default();
        let error: String = error.chars().take(120).collect();
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                .bind(root)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
        println!(
            "{name}\t{}\t{state}\t{seconds:.1}\t{}\t{error}",
            bytes.len(),
            files - 1
        );
        assert!(pool.running(), "the supervisor kept running after {name}");
    }
    let _ = pool.stop();
}

/// The state and error of a module's task, with the module left to finish.
async fn task_state(
    core: &Core,
    root: uuid::Uuid,
    module: &str,
    limit: Duration,
) -> (String, Option<String>, f64) {
    let started = std::time::Instant::now();
    loop {
        // a module that depends on another has no task until the other's result lands
        let (state, error): (String, Option<String>) = sqlx::query_as(
            "SELECT state::text, error FROM queue.tasks WHERE root_id = $1 AND module = $2",
        )
        .bind(root)
        .bind(module)
        .fetch_optional(core.test_db.db().pool())
        .await
        .expect("the task")
        .unwrap_or_else(|| ("queued".to_owned(), None));
        if state != "queued" && state != "running" {
            return (state, error, started.elapsed().as_secs_f64());
        }
        assert!(started.elapsed() < limit, "{module} still {state}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn olevba_and_rtfobj_finish_in_contained_task_processes() {
    let core = Core::start(
        vec![
            ace_mod_oletools::OLEVBA_MANIFEST,
            ace_mod_oletools::RTFOLE_MANIFEST,
        ],
        &["olevba_v1_2", "rtfole"],
        Duration::from_secs(60),
    )
    .await;
    let mut pool = supervisor(&core, &[]);
    for (sample, module, name) in [
        (
            "ace3/office/word2013_macro_stripped.doc",
            "olevba_v1_2",
            "a.doc",
        ),
        (
            "ace3/office/mortgage_payment-0873821-0565.docm",
            "olevba_v1_2",
            "b.docm",
        ),
        ("ace-rs/office/vba_powerpoint.ppt", "olevba_v1_2", "c.ppt"),
        ("ace-rs/rtf/objects.rtf", "rtfole", "d.rtf"),
    ] {
        let bytes = std::fs::read(ace_testkit::samples_dir().join(sample)).expect("the sample");
        let (root, _) = root_with_bytes(&core, "file", &bytes, name).await;
        let (state, error, _) = task_state(&core, root, module, Duration::from_secs(50)).await;
        assert_eq!(state, "done", "{sample}: {error:?}");
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                .bind(root)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
        assert!(files > 1, "{sample} wrote nothing");
    }
    let _ = pool.stop();
}

/// `task_state` for a module that runs last, which is delayed while the rest of its root runs.
async fn last_task_state(
    core: &Core,
    root: uuid::Uuid,
    module: &str,
) -> (String, Option<String>, f64) {
    let started = Instant::now();
    loop {
        let (state, error, _) = task_state(core, root, module, Duration::from_secs(200)).await;
        if state != "delayed" {
            return (state, error, started.elapsed().as_secs_f64());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xlm_and_pcode_finish_in_contained_task_processes() {
    let core = Core::start(
        vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_xlm::XLM_MANIFEST,
            ace_mod_xlm::PCODE_MANIFEST,
        ],
        &["file_type", "xlmdeobfuscator", "pcodedmp"],
        Duration::from_secs(300),
    )
    .await;
    let mut pool = supervisor(&core, &[]);
    for (sample, module, files) in [
        ("ace-rs/office/xlm_info_3805.xls", "xlmdeobfuscator", 2),
        ("ace-rs/office/xlm_xlsb.xlsb", "xlmdeobfuscator", 2),
        ("ace3/office/receipt_687790.doc", "pcodedmp", 1),
    ] {
        let path = ace_testkit::manifest_dir()
            .join("../../samples")
            .join(sample);
        let bytes = std::fs::read(path).expect("a sample");
        let name = sample.rsplit('/').next().expect("a name");
        let (root, _) = root_with_bytes(&core, "file", &bytes, name).await;
        let (state, error, _) = last_task_state(&core, root, module).await;
        assert_eq!(state, "done", "{sample}: {error:?}");
        let found: i64 =
            sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                .bind(root)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
        assert_eq!(found - 1, files, "{sample}");
    }
    let _ = pool.stop();
}

/// A measurement rather than a test (docs/measurements/xlm-hostile.md): each file in the directory
/// `ACE_RS_XLM_HOSTILE` names, as a task with the module's real limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-xlm-hostile makes"]
async fn measure_hostile_xlm() {
    let dir = std::env::var("ACE_RS_XLM_HOSTILE").expect("ACE_RS_XLM_HOSTILE");
    let core = Core::start(
        vec![ace_mod_xlm::XLM_MANIFEST],
        &["xlmdeobfuscator"],
        Duration::from_secs(1800),
    )
    .await;
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    let mut pool = supervisor(&core, &[]);
    for name in names {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        let (root, _) = root_with_bytes(&core, "file", &bytes, &name).await;
        let (state, error, seconds) = last_task_state(&core, root, "xlmdeobfuscator").await;
        let error: String = error.unwrap_or_default().chars().take(120).collect();
        let details: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'xlmdeobfuscator'",
        )
        .bind(root)
        .fetch_optional(core.test_db.db().pool())
        .await
        .expect("a result");
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                .bind(root)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
        println!(
            "{name}\t{}\t{state}\t{seconds:.1}\t{}\t{details:?}\t{error}",
            bytes.len(),
            files - 1
        );
        assert!(pool.running(), "the supervisor kept running after {name}");
    }
    let _ = pool.stop();
}

/// A measurement rather than a test (docs/measurements/oletools-hostile.md): each file in the
/// directory `ACE_RS_OLETOOLS_HOSTILE` names, as a task with the modules' real limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-oletools-hostile makes"]
async fn measure_hostile_oletools() {
    let dir = std::env::var("ACE_RS_OLETOOLS_HOSTILE").expect("ACE_RS_OLETOOLS_HOSTILE");
    let core = Core::start(
        vec![
            ace_mod_oletools::OLEVBA_MANIFEST,
            ace_mod_oletools::RTFOLE_MANIFEST,
        ],
        &["olevba_v1_2", "rtfole"],
        Duration::from_secs(300),
    )
    .await;
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    let mut pool = supervisor(&core, &[]);
    for name in names {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        let (root, _) = root_with_bytes(&core, "file", &bytes, &name).await;
        let module = if name.ends_with(".rtf") {
            "rtfole"
        } else {
            "olevba_v1_2"
        };
        let (state, error, seconds) =
            task_state(&core, root, module, Duration::from_secs(200)).await;
        let error: String = error.unwrap_or_default().chars().take(120).collect();
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                .bind(root)
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
        println!(
            "{name}\t{}\t{state}\t{seconds:.1}\t{}\t{error}",
            bytes.len(),
            files - 1
        );
        assert!(pool.running(), "the supervisor kept running after {name}");
    }
    let _ = pool.stop();
}

/// The email module and the Office one, on real emails, as the parser pool runs them.
async fn email_and_office_core() -> Core {
    Core::start(
        vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_email::MANIFEST,
            ace_mod_msoffice::MANIFEST,
        ],
        &[
            "file_type",
            "email_analyzer",
            "msoffice_encryption_analyzer",
        ],
        Duration::from_secs(400),
    )
    .await
}

/// The msoffice result's details, with the result's error beside them as `error`.
async fn msoffice_details(core: &Core, root: uuid::Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT details || jsonb_build_object('error', error) FROM analysis.results
         WHERE root_id = $1 AND analysis_type = 'msoffice_encryption_analysis'",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a result")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attachment_opens_with_its_emails_body_in_a_contained_task_process() {
    let core = email_and_office_core().await;
    let mut pool = supervisor(&core, &[]);
    for (sample, password) in [
        (
            "ace-rs/email/encrypted_rc4_doc.email.rfc822",
            Some("R4Binary1"),
        ),
        (
            "ace-rs/email/encrypted_cryptoapi_ppt.email.rfc822",
            Some("CryptoAp1"),
        ),
        (
            "ace-rs/email/encrypted_nested_html.email.rfc822",
            Some("InnerPw1"),
        ),
        ("ace-rs/email/encrypted_wrong_password.email.rfc822", None),
    ] {
        let bytes = std::fs::read(ace_testkit::samples_dir().join(sample)).expect("the sample");
        let (root, _) = root_with_bytes(&core, "email", &bytes, "email.rfc822").await;
        wait_until_idle(&core, root, Duration::from_secs(60)).await;
        let details = msoffice_details(&core, root).await;
        assert_eq!(
            details["password"].as_str(),
            password,
            "{sample}: {details}"
        );
        assert_eq!(details["email"], json!(true), "{sample}: {details}");
    }
    let _ = pool.stop();
}

/// What docs/measurements/msoffice.md records: a full list of passwords on Office 2013's encryption, and
/// a spin count of 2^31-1, in a real task process with the module's real limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, which takes the module's whole deadline"]
async fn measure_msoffice() {
    use base64::Engine;
    let core = email_and_office_core().await;
    let mut pool = supervisor(&core, &[]);
    let office =
        std::fs::read(ace_testkit::samples_dir().join("ace-rs/office/encrypted_no_email.docx"))
            .expect("the sample");
    // no whitespace, so every window is a password, up to the list's limit of 5,000
    let mut seed = 0x2545_F491_u32;
    let body: String = (0..1200)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            char::from(b'a' + (seed % 26) as u8)
        })
        .collect();
    let email = |office: &[u8]| {
        format!(
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
             {body}\r\n--b\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=a.docx\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            base64::engine::general_purpose::STANDARD.encode(office)
        )
    };
    let from = b"    <p:encryptedKey spinCount=\"100000\"";
    let to = b"<p:encryptedKey spinCount=\"2147483647\"";
    let at = office
        .windows(from.len())
        .position(|window| window == from)
        .expect("the attribute");
    let mut huge = office.clone();
    huge[at..at + to.len()].copy_from_slice(to);
    for (name, file) in [("5,000 passwords", &office), ("spin count 2^31-1", &huge)] {
        let (root, _) =
            root_with_bytes(&core, "email", email(file).as_bytes(), "email.rfc822").await;
        let started = std::time::Instant::now();
        wait_until_idle(&core, root, Duration::from_secs(300)).await;
        let details = msoffice_details(&core, root).await;
        let words = details["word_list"].as_array().map_or(0, Vec::len);
        println!(
            "{name}: {:.1} s, {words} in the list, error {}",
            started.elapsed().as_secs_f64(),
            details["error"]
        );
    }
    assert!(pool.running());
    let _ = pool.stop();
}

async fn encrypted_core() -> Core {
    Core::start(
        vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_email::MANIFEST,
            ace_mod_encrypted::zip::MANIFEST,
            ace_mod_encrypted::rar::MANIFEST,
            ace_mod_encrypted::pdf::MANIFEST,
        ],
        &[
            "file_type",
            "email_analyzer",
            "zip_encryption_analyzer",
            "rar_encryption_analyzer",
            "pdf_encryption_analyzer",
        ],
        Duration::from_secs(400),
    )
    .await
}

async fn encrypted_details(core: &Core, root: uuid::Uuid) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as(
        "SELECT analysis_type, details FROM analysis.results
         WHERE root_id = $1 AND analysis_type LIKE '%_encryption_analysis' ORDER BY analysis_type",
    )
    .bind(root)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("the results")
}

/// PLAN.md 7.5 batch 7: zip, libunrar and libqpdf try the body's candidates in a contained task
/// process, which may start no thread, and the files they open are added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_archives_and_pdfs_open_with_their_emails_body_in_a_contained_task_process() {
    let core = encrypted_core().await;
    let mut pool = supervisor(&core, &[]);
    for (sample, analysis_type, password, files) in [
        (
            "ace-rs/email/encrypted_zip_aes.email.rfc822",
            "zip_encryption_analysis",
            Some("Aes256Pw"),
            2,
        ),
        (
            "ace-rs/email/encrypted_rar4.email.rfc822",
            "rar_encryption_analysis",
            Some("Rar4Pass"),
            2,
        ),
        (
            "ace-rs/email/encrypted_rar5_headers.email.rfc822",
            "rar_encryption_analysis",
            Some("Rar5Head"),
            2,
        ),
        (
            "ace-rs/email/encrypted_pdf_rc4.email.rfc822",
            "pdf_encryption_analysis",
            Some("Rc4User1"),
            1,
        ),
        // the owner's password opens it, and isn't the user's, which is what John checks
        (
            "ace-rs/email/encrypted_pdf_aes_owner.email.rfc822",
            "pdf_encryption_analysis",
            None,
            0,
        ),
    ] {
        let bytes = std::fs::read(ace_testkit::samples_dir().join(sample)).expect("the sample");
        let (root, _) = root_with_bytes(&core, "email", &bytes, "email.rfc822").await;
        wait_until_idle(&core, root, Duration::from_secs(120)).await;
        let results = encrypted_details(&core, root).await;
        let [(kind, details)] = &results[..] else {
            panic!("{sample}: {results:?}");
        };
        assert_eq!(kind, analysis_type, "{sample}");
        assert_eq!(
            details["password"].as_str(),
            password,
            "{sample}: {details}"
        );
        let decrypted: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM analysis.files WHERE root_id = $1 AND path LIKE '%.decrypted%'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
        assert_eq!(decrypted, files, "{sample}");
    }
    assert!(pool.running());
    let _ = pool.stop();
}

/// What docs/measurements/encrypted.md records: each file `tools/samples/make-encrypted-hostile`
/// wrote to `ACE_RS_ENCRYPTED_HOSTILE`, attached to an email whose body gives 5,000 candidates and none
/// of them its password, `ACE_RS_ENCRYPTED_RUNS` times (3 by default), in a real task process with the
/// module's real limits. A file's name starts with its module's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-encrypted-hostile makes"]
async fn measure_encrypted() {
    use base64::Engine;
    let dir = std::env::var("ACE_RS_ENCRYPTED_HOSTILE").expect("ACE_RS_ENCRYPTED_HOSTILE");
    let runs: usize = std::env::var("ACE_RS_ENCRYPTED_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let core = encrypted_core().await;
    let mut pool = supervisor(&core, &[]);
    // no whitespace, so every window is a candidate, up to the list's limit of 5,000
    let mut seed = 0x2545_F491_u32;
    let body: String = (0..1200)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            char::from(b'a' + (seed % 26) as u8)
        })
        .collect();
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    for name in names {
        let file = std::fs::read(format!("{dir}/{name}")).expect("the file");
        let module = ["zip", "rar", "pdf"]
            .into_iter()
            .find(|m| name.starts_with(m))
            .expect("a module's name");
        for run in 0..runs {
            let email = format!(
                "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
                 Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n\
                 {body}\r\n--b\r\nContent-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment; filename={name}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
                base64::engine::general_purpose::STANDARD.encode(&file)
            );
            let (root, _) = root_with_bytes(&core, "email", email.as_bytes(), "email.rfc822").await;
            let started = std::time::Instant::now();
            wait_until_idle(&core, root, Duration::from_secs(400)).await;
            let seconds = started.elapsed().as_secs_f64();
            let (state, error) =
                task_of(&core, root, &format!("{module}_encryption_analyzer")).await;
            let results = encrypted_details(&core, root).await;
            let (words, failure) = results.first().map_or((0, String::new()), |(_, d)| {
                (
                    d["word_list"].as_array().map_or(0, Vec::len),
                    d["error"].as_str().unwrap_or_default().to_owned(),
                )
            });
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            println!(
                "{name}\t{}\t{run}\t{state}\t{seconds:.1}\t{words}\t{failure}\t{error}",
                file.len()
            );
            assert!(pool.running(), "the supervisor kept running after {name}");
        }
    }
    let _ = pool.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_yara_module_scans_in_a_contained_task_process() {
    let rules = tempfile::tempdir().expect("a rules directory");
    let namespace = rules.path().join("fixture");
    std::fs::create_dir(&namespace).expect("a namespace");
    std::fs::write(
        namespace.join("rules.yar"),
        r#"rule contained_evil { strings: $a = "EVIL" condition: $a }"#,
    )
    .expect("a rule");
    // the task processes' user reads the rules when it sets up
    for dir in [rules.path(), namespace.as_path()] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("opens it");
    }
    let settings = json!({"yara_scanner_v3_4": {"signature_dir": rules.path()}}).to_string();

    let core = Core::start(
        vec![ace_mod_files::file_type::MANIFEST, ace_mod_yara::MANIFEST],
        &["file_type", "yara_scanner_v3_4"],
        Duration::from_secs(30),
    )
    .await;
    let (root, _) = root_with_bytes(&core, "yara", b"xxEVILxx", "payload.bin").await;
    let mut pool = supervisor(&core, &["--settings", &settings]);
    wait_until_idle(&core, root, Duration::from_secs(60)).await;
    let (file_type, file_type_error) = task_of(&core, root, "file_type").await;
    assert_eq!(file_type, "done", "{file_type_error:?}");
    // the YARA module waits for file_type, so its task comes once file_type's result lands
    let (state, error, _) =
        task_state(&core, root, "yara_scanner_v3_4", Duration::from_secs(60)).await;
    let stderr = pool.stop();
    assert_eq!(state, "done", "{error:?}\n{stderr}");
    assert!(stderr.contains("contained: Contained"), "{stderr}");
    let rule: String = sqlx::query_scalar(
        "SELECT details->'scan_results'->0->>'rule' FROM analysis.results WHERE root_id = $1",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the scan's result");
    assert_eq!(rule, "contained_evil");
}

/// A task process builds the module its task names and no other of its pool. The supervisor
/// builds every module when it starts, with the YARA rules in place, and then the rules go. A
/// task of another module still runs, where it used to load the rules too and fail to set up.
/// A task of the YARA module fails to set up, because its own module's `init` is what its
/// process runs, on the settings the supervisor sent it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_process_builds_only_its_tasks_module() {
    let rules = tempfile::tempdir().expect("a rules directory");
    let namespace = rules.path().join("fixture");
    std::fs::create_dir(&namespace).expect("a namespace");
    std::fs::write(
        namespace.join("rules.yar"),
        r#"rule contained_evil { strings: $a = "EVIL" condition: $a }"#,
    )
    .expect("a rule");
    for dir in [rules.path(), namespace.as_path()] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("opens it");
    }
    let settings = json!({"yara_scanner_v3_4": {"signature_dir": rules.path()}}).to_string();
    let core = Core::start(
        vec![ace_mod_files::file_type::MANIFEST, ace_mod_yara::MANIFEST],
        &["file_type", "yara_scanner_v3_4"],
        Duration::from_secs(30),
    )
    .await;
    // the first root's scan shows the supervisor started, and its task processes ran, on the rules
    let (first, _) = root_with_bytes(&core, "file", b"xxEVILxx", "first.bin").await;
    let mut pool = supervisor(&core, &["--settings", &settings]);
    let (state, error, _) =
        task_state(&core, first, "yara_scanner_v3_4", Duration::from_secs(60)).await;
    assert_eq!(state, "done", "{error:?}");

    rules.close().expect("removes the rules");
    // file mode runs file_type on the file and then the YARA module, which waits for it
    let (second, _) = root_with_bytes(&core, "file", b"yyEVILyy", "second.bin").await;
    let (file_type, file_type_error, _) =
        task_state(&core, second, "file_type", Duration::from_secs(60)).await;
    let (state, error, _) =
        task_state(&core, second, "yara_scanner_v3_4", Duration::from_secs(60)).await;
    let stderr = pool.stop();
    assert_eq!(file_type, "done", "{file_type_error:?}\n{stderr}");
    assert_eq!(state, "failed", "{error:?}\n{stderr}");
    let error = error.unwrap_or_default();
    assert!(
        error.contains("the task process couldn't set up")
            && error.contains("module yara_scanner_v3_4: loading the YARA rules"),
        "{error}"
    );
}

/// `/proc/PID/stat`'s fields after the command, which can hold spaces and parentheses. Index 0 is
/// the state, 1 the parent, 11 and 12 the CPU ticks, 19 the start time.
fn proc_stat(pid: u32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(')')?;
    Some(fields.split_whitespace().map(str::to_owned).collect())
}

/// One process, told apart by its start time from a later one that reuses its pid.
#[derive(Debug)]
struct TaskProcess {
    pid: u32,
    started: String,
}

impl TaskProcess {
    /// False once the process is gone and reaped. A zombie still counts: a supervisor that left
    /// one would collect them for as long as it runs.
    fn exists(&self) -> bool {
        proc_stat(self.pid).is_some_and(|stat| stat[19] == self.started)
    }

    fn cpu_ticks(&self) -> u64 {
        proc_stat(self.pid)
            .map(|stat| {
                let ticks = |at: usize| stat[at].parse::<u64>().expect("a tick count");
                ticks(11) + ticks(12)
            })
            .unwrap_or_default()
    }
}

/// The supervisor's task process that has contained itself, so it's past exec and setup. Only a
/// task process: the supervisor also starts the version probes of its cacheable modules' tools when it
/// starts (`ace_pool::cache`), and a container's own seccomp profile shows as `Seccomp: 2` on every
/// process in it.
fn contained_child(supervisor: u32) -> Option<TaskProcess> {
    let parent = supervisor.to_string();
    std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .find_map(|pid| {
            let stat = proc_stat(pid)?;
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            let task = command.split(|b| *b == 0).nth(1) == Some(&b"task"[..]);
            (stat[1] == parent && task && status.lines().any(|line| line == "Seccomp:\t2")).then(
                || TaskProcess {
                    pid,
                    started: stat[19].clone(),
                },
            )
        })
}

/// Waits for the pool's task process to be in `test_stuck`: contained, then a fifth of a second of
/// CPU, far more than the little between containment and the module's loop.
async fn stuck_task_process(pool: &PoolProcess) -> TaskProcess {
    let waiting = Instant::now();
    let limit = Duration::from_secs(30);
    let process = loop {
        if let Some(process) = contained_child(pool.pid()) {
            break process;
        }
        assert!(waiting.elapsed() < limit, "no contained task process");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let contained = process.cpu_ticks();
    while process.cpu_ticks() < contained + 20 {
        assert!(waiting.elapsed() < limit, "{process:?} isn't spinning");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    process
}

/// A cancelled root's running task process is killed once a renewal of the lease, which is how a
/// cancel reaches a supervisor, brings the cancel. The module can't stop itself: it never returns
/// and nothing in its process can see the cancel. The only other end it has is its CPU-time limit,
/// which a spinning process reaches no sooner than that many seconds of wall time, so the kill must
/// come within half of it; a loaded machine stretches a renewal by far less.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_root_kills_its_running_task_process_and_the_task_ends_cancelled() {
    const RENEWAL: Duration = Duration::from_secs(1);
    let within =
        Duration::from_secs(<testing::Stuck as ace_sdk::Module>::RESOURCES.cpu_seconds) / 2;
    let core = Core::start(
        testing::test_manifests(),
        &["test_stuck"],
        RENEWAL * 3, // the lease; a keeper renews it every third
    )
    .await;
    let root = root_with_tasks(&core, &["stuck.example.com".to_owned()], "test_stuck").await;
    let mut pool = supervisor(&core, &[]);
    let process = stuck_task_process(&pool).await;

    let mut tx = core.test_db.db().begin().await.expect("begins");
    let cancelled = ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    let committed = Instant::now();
    assert_eq!(cancelled.signalled.len(), 1, "{cancelled:?}");

    while process.exists() {
        assert!(
            committed.elapsed() < within,
            "{process:?} is still there after {:?}",
            committed.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!(
        "{process:?} was gone {:?} after the cancel",
        committed.elapsed()
    );

    let (state, error, _) = task_state(&core, root, "test_stuck", Duration::from_secs(10)).await;
    assert!(pool.running(), "the supervisor kept running");
    let stderr = pool.stop();
    assert_eq!((state.as_str(), error), ("cancelled", None), "{stderr}");
    assert!(stderr.contains("the task was cancelled"), "{stderr}");
    assert!(stderr.contains("test_stuck: stuck on"), "{stderr}");
}

/// PLAN.md 3.6: a task cancelled while one of its tools runs has that run cut off, killed and reaped
/// without its rusage, so the task's CPU goes null rather than a sum that leaves the tool out, and
/// the supervisor's log says why.
///
/// The cancel reaches the supervisor with a renewal of the lease, so it comes as late as the core
/// answers one. Nothing else may end the tool first: it gets a budget past the task's own 30-second
/// deadline, so only the cancel ends it, however slowly the core answers short of that (issue #47).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_run_cut_off_by_its_tasks_end_leaves_the_tasks_cpu_unknown() {
    const RENEWAL: Duration = Duration::from_secs(1);
    let core = Core::start(
        testing::test_manifests(),
        &["test_runs_tool"],
        RENEWAL * 3, // the lease; a keeper renews it every third
    )
    .await;
    let tool = format!("test-tool={}", env!("CARGO_BIN_EXE_containment-test-task"));
    // the tool would sleep past the task's deadline (`testing::RunsTool`'s 30 s), and the budget the
    // module gives it is longer still
    let (root, sha256) = root_with_bytes(
        &core,
        "event",
        b"timeout=120\n--uncontained\nsleep\n60",
        "sleeps.txt",
    )
    .await;
    common::enqueue(&core, root, &sha256.to_hex(), "test_runs_tool").await;
    let mut pool = supervisor(&core, &["--tool", &tool]);
    // the tool, once it has exec'd: the supervisor's child whose arguments say sleep
    let parent = pool.pid().to_string();
    let waiting = Instant::now();
    while !std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .any(|pid| {
            proc_stat(pid).is_some_and(|stat| stat[1] == parent)
                && std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|command| command.split(|b| *b == 0).any(|arg| arg == b"sleep"))
        })
    {
        assert!(
            // a guard against a hang, not a bound on how soon the tool starts
            waiting.elapsed() < Duration::from_secs(30),
            "no tool running"
        );
        // polls /proc for the tool, the state this waits for, as `stuck_task_process` does
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    let (state, _, _) = task_state(&core, root, "test_runs_tool", Duration::from_secs(30)).await;
    let stderr = pool.stop();
    assert_eq!(state, "cancelled", "{stderr}");
    let cpu: Option<f64> =
        sqlx::query_scalar("SELECT cpu_seconds FROM queue.tasks WHERE root_id = $1")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the task");
    assert_eq!(cpu, None, "{stderr}");
    assert!(stderr.contains("stopped before it was reaped"), "{stderr}");
}

/// SIGTERM with a task running: the process dies, the lease goes back at once rather than by
/// expiring, the next worker can take the task, and the supervisor exits inside its grace period,
/// so it never had to abandon anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_kills_a_running_task_process_and_gives_its_lease_back_in_time() {
    let core = Core::start(
        testing::test_manifests(),
        &["test_stuck"],
        Duration::from_secs(30),
    )
    .await;
    let root = root_with_tasks(&core, &["stuck.example.com".to_owned()], "test_stuck").await;
    let mut pool = supervisor(&core, &[]);
    let process = stuck_task_process(&pool).await;

    let stopping = Instant::now();
    // past the grace, `terminate` kills it, and `took` shows that
    let stderr = pool.terminate(ace_pool::pool::SHUTDOWN_GRACE + Duration::from_secs(5));
    let took = stopping.elapsed();
    println!("shut down in {took:?}");
    // hang guard: the stuck process would spin to its 60 s CPU limit; a pool that doesn't stop
    // it within the 10 s grace fails here
    assert!(took < ace_pool::pool::SHUTDOWN_GRACE, "{took:?}\n{stderr}");
    assert!(!process.exists(), "{process:?} outlived shutdown\n{stderr}");
    assert!(
        stderr.contains("shutting down; giving the task back"),
        "{stderr}"
    );
    assert!(!stderr.contains("abandoning"), "{stderr}");

    let db = core.test_db.db().pool();
    let (id, state, owner, attempts): (i64, String, Option<String>, i32) = sqlx::query_as(
        "SELECT id, state::text, lease_owner, attempts FROM queue.tasks WHERE root_id = $1",
    )
    .bind(root)
    .fetch_one(db)
    .await
    .expect("the task");
    assert_eq!(
        (state.as_str(), owner, attempts),
        ("queued", None, 0),
        "{stderr}"
    );

    let next = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "the-next-worker")
        .expect("a client")
        .lease(&[], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("the task, given back");
    assert_eq!(next.id, id);
    let owner: Option<String> =
        sqlx::query_scalar("SELECT lease_owner FROM queue.tasks WHERE id = $1")
            .bind(id)
            .fetch_one(db)
            .await
            .expect("the task");
    assert_eq!(owner.as_deref(), Some("test/the-next-worker"));
}

/// A result's end keeps the task's lease until it lands, however long its uploads and its landing
/// take. This was a bug here after 4.5 fixed it in the Python pool: the lease went when the module
/// returned, so a result that took longer than a lease to land was taken back and ran again.
///
/// The test holds the landing: it locks the task's root, which a landing locks first and a renewal
/// doesn't touch, and lets go only once a whole lease has passed since the landing began, with the
/// lease renewed past it. That is the state the keeper must keep. No reaper runs, so a core slow to
/// answer a renewal only makes the test wait longer for one, where a reaper would take the task
/// back from a renewal a lease late (issue #47).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_whose_landing_outlasts_the_lease_keeps_the_lease_and_lands_on_its_first_attempt()
{
    const LEASE: Duration = Duration::from_secs(3);
    let core = Core::start(testing::test_manifests(), &["test_writes_files"], LEASE).await;
    let db = core.test_db.db().pool();
    let root = root_with_tasks(&core, &["3.example.com".to_owned()], "test_writes_files").await;
    let mut held = db.begin().await.expect("begins");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .expect("the holder's pid");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(&mut *held)
        .await
        .expect("locks the root");
    let mut pool = supervisor(&core, &[]);

    // the landing waits on the root: the module has returned and the files are uploaded
    let waiting = Instant::now();
    let began: f64 = loop {
        let began: Option<f64> = sqlx::query_scalar(
            "SELECT extract(epoch FROM now())::float8 FROM pg_stat_activity
             WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
             LIMIT 1",
        )
        .bind(holder)
        .fetch_optional(db)
        .await
        .expect("the blocked");
        if let Some(began) = began {
            break began;
        }
        assert!(
            // hang guard: not a bound on how soon the task reaches its end
            waiting.elapsed() < Duration::from_secs(60),
            "the result never began landing"
        );
        // polls pg_stat_activity for the landing, the state this waits for
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    // a lease after that, the lease is still held: it was renewed while the end waited
    let waiting = Instant::now();
    loop {
        let kept: bool = sqlx::query_scalar(
            "SELECT state = 'running' AND lease_expires_at > now()
                    AND extract(epoch FROM now()) > $2 + $3
             FROM queue.tasks WHERE root_id = $1 AND module = 'test_writes_files'",
        )
        .bind(root)
        .bind(began)
        .bind(LEASE.as_secs_f64())
        .fetch_one(db)
        .await
        .expect("the task");
        if kept {
            break;
        }
        assert!(
            // hang guard: renewals come every second; a keeper that stopped renewing never moves lease_expires_at past began + LEASE
            waiting.elapsed() < Duration::from_secs(60),
            "the lease wasn't kept a lease past the start of the landing"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    held.rollback().await.expect("rolls back");
    wait_until_idle(&core, root, Duration::from_secs(60)).await;
    let stderr = pool.stop();

    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state::text, attempts FROM queue.tasks
         WHERE root_id = $1 AND module = 'test_writes_files'",
    )
    .bind(root)
    .fetch_one(db)
    .await
    .expect("the task");
    assert_eq!((state.as_str(), attempts), ("done", 1), "{stderr}");
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
        .bind(root)
        .fetch_one(db)
        .await
        .expect("the files");
    assert_eq!(files, 3);
}

/// The URLs a root's url_extraction result holds, sorted.
async fn extracted_urls(core: &Core, root: uuid::Uuid) -> Vec<String> {
    let details: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'url_extraction'",
    )
    .bind(root)
    .fetch_optional(core.test_db.db().pool())
    .await
    .expect("a result");
    let mut urls: Vec<String> = details
        .and_then(|d| d["urls"].as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|u| u.as_str().map(str::to_owned))
        .collect();
    urls.sort();
    urls
}

/// url_extraction in a contained task: libxml2 on an HTML page, and the chat log of PLAN.md 7.5's
/// Done check, whose URLs are those ace3 finds when its cap is raised (the reference dump
/// `url_extraction/chat_log.txt.uncapped`), inside the module's 15-second deadline: past it, the
/// task would end failed, not done. How long it takes is `measure_url_extraction`'s to say
/// (`docs/measurements/url-extraction.md`), not this test's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn url_extraction_runs_contained() {
    let core = Core::start(
        vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_urls::url_extraction::MANIFEST,
        ],
        &["file_type", "url_extraction"],
        Duration::from_secs(120),
    )
    .await;
    let fixtures = ace_testkit::manifest_dir().join("../../tools/ace3/dumps/fixtures/urls");
    let mut pool = supervisor(&core, &[]);
    for (name, urls) in [("page.html", 10), ("chat_log.txt", 6)] {
        let bytes = std::fs::read(fixtures.join(name)).expect("a fixture");
        let (root, _) = root_with_file(&core, "file", &bytes, name, &["extract_urls"]).await;
        let (state, error, seconds) = last_task_state(&core, root, "url_extraction").await;
        assert_eq!(state, "done", "{name}: {error:?}");
        assert_eq!(extracted_urls(&core, root).await.len(), urls, "{name}");
        println!("{name}: {seconds:.2} s");
    }
    assert!(pool.running());
    let _ = pool.stop();
}

/// What `docs/measurements/url-extraction.md` records: each file of the directory
/// `ACE_RS_URL_HOSTILE` names (`tools/samples/make-url-hostile`), `ACE_RS_URL_RUNS` times (3 by
/// default), as a contained task of `ACE_RS_URL_MODULE` (url_extraction, or ioc_extraction) with the
/// module's limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-url-hostile makes"]
async fn measure_url_extraction() {
    let dir = std::env::var("ACE_RS_URL_HOSTILE").expect("ACE_RS_URL_HOSTILE");
    let runs: usize = std::env::var("ACE_RS_URL_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let module = std::env::var("ACE_RS_URL_MODULE").unwrap_or_else(|_| "url_extraction".to_owned());
    let (manifest, directive) = match module.as_str() {
        "ioc_extraction" => (ace_mod_urls::ioc_extraction::MANIFEST, "extract_iocs"),
        _ => (ace_mod_urls::url_extraction::MANIFEST, "extract_urls"),
    };
    let core = Core::start(
        vec![ace_mod_files::file_type::MANIFEST, manifest],
        &["file_type", module.as_str()],
        Duration::from_secs(300),
    )
    .await;
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    let mut pool = supervisor(&core, &[]);
    for name in names {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        for run in 0..runs {
            // a byte that differs makes each run a new file, so nothing is reused
            let mut bytes = bytes.clone();
            bytes.extend_from_slice(format!("\n{run}\n").as_bytes());
            let (root, _) = root_with_file(&core, "file", &bytes, &name, &[directive]).await;
            let (state, error, seconds) = last_task_state(&core, root, &module).await;
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            let urls = extracted_urls(&core, root).await;
            println!(
                "{name}\t{}\t{run}\t{state}\t{seconds:.2}\t{}\t{error}",
                bytes.len(),
                urls.len()
            );
            assert!(pool.running(), "the supervisor kept running after {name}");
        }
    }
    let _ = pool.stop();
}

/// What `docs/measurements/file-identity.md` records: each file of the directory
/// `ACE_RS_FILES_HOSTILE` names (`tools/samples/make-identity-hostile`) whose name starts with
/// `ACE_RS_FILES_MODULE` (file_type, x509_analyzer or lnk_parser), `ACE_RS_FILES_RUNS` times (3 by
/// default), as a contained task of that module with its limits, file_type first for the module
/// that depends on it. A run's root holds the file under a name with the run's number, so no run
/// reuses another's result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-identity-hostile makes"]
async fn measure_file_identity() {
    let dir = std::env::var("ACE_RS_FILES_HOSTILE").expect("ACE_RS_FILES_HOSTILE");
    let runs: usize = std::env::var("ACE_RS_FILES_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let module = std::env::var("ACE_RS_FILES_MODULE").unwrap_or_else(|_| "file_type".to_owned());
    let mut manifests = vec![ace_mod_files::file_type::MANIFEST];
    match module.as_str() {
        "x509_analyzer" => manifests.push(ace_mod_files::x509::MANIFEST),
        "lnk_parser" => manifests.push(ace_mod_files::lnk::MANIFEST),
        "dhash" => manifests.push(ace_mod_files::dhash::MANIFEST),
        _ => {}
    }
    let directives: &[&str] = if module == "dhash" { &["dhash"] } else { &[] };
    let settings = serde_json::json!({"dhash": {"source_dir": ace_testkit::manifest_dir()
        .join("../../tools/ace3/dumps/fixtures/dhash/analyst_data/dhash")}})
    .to_string();
    let names: Vec<&str> = manifests.iter().map(|m| m.name).collect();
    let core = Core::start(manifests.clone(), &names, Duration::from_secs(600)).await;
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .filter(|name| name.starts_with(module.as_str()))
        .collect();
    files.sort();
    let mut pool = supervisor(&core, &["--settings", &settings]);
    for name in files {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        for run in 0..runs {
            let (root, _) =
                root_with_file(&core, "file", &bytes, &format!("{run}_{name}"), directives).await;
            let (state, error, seconds) = last_task_state(&core, root, &module).await;
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            println!(
                "{name}\t{}\t{run}\t{state}\t{seconds:.2}\t{error}",
                bytes.len()
            );
            assert!(pool.running(), "the supervisor kept running after {name}");
        }
    }
    let _ = pool.stop();
}

/// PLAN.md 7.5 batch 4: libxml2, the MIME parser and the JSON parser run in contained task
/// processes, and each HTML module ends its task with a result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn html_modules_finish_in_contained_task_processes() {
    let manifests = vec![
        ace_mod_files::file_type::MANIFEST,
        ace_mod_html::data_url::MANIFEST,
        ace_mod_html::mhtml::MANIFEST,
        ace_mod_html::js::MANIFEST,
        ace_mod_html::har::MANIFEST,
    ];
    let names: Vec<&str> = manifests.iter().map(|m| m.name).collect();
    let core = Core::start(manifests.clone(), &names, Duration::from_secs(300)).await;
    let mut pool = supervisor(&core, &[]);
    for (sample, module) in [
        ("ace-rs/web/data_urls.html", "html_data_url_extraction"),
        ("ace-rs/web/page.mht", "mhtml"),
        ("ace-rs/web/scripts.html", "html_js_extraction"),
        ("ace-rs/web/session.har", "har_extraction"),
    ] {
        let path = ace_testkit::manifest_dir()
            .join("../../samples")
            .join(sample);
        let bytes = std::fs::read(path).expect("a sample");
        let name = sample.rsplit('/').next().expect("a name");
        let (root, _) = root_with_bytes(&core, "file", &bytes, name).await;
        let (state, error, _) = last_task_state(&core, root, module).await;
        assert_eq!(state, "done", "{sample}: {error:?}");
    }
    let _ = pool.stop();
}

/// PLAN.md 7.5 batch 4: what crafted files cost the HTML modules (docs/measurements/html.md). Each
/// file `tools/samples/make-html-hostile` wrote to `ACE_RS_HTML_HOSTILE` whose name starts with the
/// module `ACE_RS_HTML_MODULE` names runs `ACE_RS_HTML_RUNS` times (3 by default) as a contained task
/// of that module with its limits, file_type first for `html_js_extraction` and `mhtml`, which wait
/// for it.
/// A run's root holds the file under a name with the run's number, so no run reuses another's
/// result, and the time runs from the root's queueing to the module's task ending. The tasks the
/// files a run writes queue, such as file_type's for each script, finish before the next run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-html-hostile makes"]
async fn measure_html() {
    let dir = std::env::var("ACE_RS_HTML_HOSTILE").expect("ACE_RS_HTML_HOSTILE");
    let module = std::env::var("ACE_RS_HTML_MODULE").expect("ACE_RS_HTML_MODULE");
    let runs: usize = std::env::var("ACE_RS_HTML_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let manifests = match module.as_str() {
        "html_data_url_extraction" => vec![ace_mod_html::data_url::MANIFEST],
        "mhtml" => vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_html::mhtml::MANIFEST,
        ],
        "html_js_extraction" => vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_html::js::MANIFEST,
        ],
        "har_extraction" => vec![ace_mod_html::har::MANIFEST],
        other => panic!("{other} isn't a module of the batch"),
    };
    measure_files(&dir, &module, runs, manifests, |run, name| {
        format!("{run}_{name}")
    })
    .await;
}

/// Runs each file in `dir` whose name starts with `module`, `runs` times, as a contained task of the
/// module, each in a root of its own under the name `alert_name` gives it, and prints the times.
async fn measure_files(
    dir: &str,
    module: &str,
    runs: usize,
    mut manifests: Vec<ace_sdk::Manifest>,
    alert_name: fn(usize, &str) -> String,
) {
    manifests.dedup_by_key(|m| m.name);
    let names: Vec<&str> = manifests.iter().map(|m| m.name).collect();
    let core = Core::start(manifests.clone(), &names, Duration::from_secs(600)).await;
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .filter(|name| name.starts_with(module))
        .collect();
    files.sort();
    let mut pool = supervisor(&core, &[]);
    for name in files {
        let bytes = std::fs::read(format!("{dir}/{name}")).expect("the file");
        for run in 0..runs {
            let (root, _) =
                root_with_file(&core, "file", &bytes, &alert_name(run, &name), &[]).await;
            // the module's task on the file itself, the first of the root's: the files it writes
            // may queue more of the same module, such as mhtml on each part
            let started = Instant::now();
            let (state, error) = loop {
                let found: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT state::text, error FROM queue.tasks WHERE root_id = $1 AND module = $2
                     ORDER BY id LIMIT 1",
                )
                .bind(root)
                .bind(module)
                .fetch_optional(core.test_db.db().pool())
                .await
                .expect("the task");
                if let Some((state, error)) = found
                    && !matches!(state.as_str(), "queued" | "running" | "delayed")
                {
                    break (state, error);
                }
                assert!(
                    started.elapsed() < Duration::from_secs(600),
                    "{name} didn't end"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            let seconds = started.elapsed().as_secs_f64();
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            let summary: Option<String> = sqlx::query_scalar(
                "SELECT summary FROM analysis.results WHERE root_id = $1 AND module = $2",
            )
            .bind(root)
            .bind(module)
            .fetch_optional(core.test_db.db().pool())
            .await
            .expect("reads")
            .flatten();
            let files: i64 =
                sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
                    .bind(root)
                    .fetch_one(core.test_db.db().pool())
                    .await
                    .expect("counts");
            let summary: String = summary.unwrap_or_default().chars().take(100).collect();
            println!(
                "{name}\t{}\t{run}\t{state}\t{seconds:.2}\t{}\t{summary}\t{error}",
                bytes.len(),
                files - 1
            );
            assert!(pool.running(), "the supervisor kept running after {name}");
            // the tasks the run's files queued go before the next run's
            let drained = Instant::now();
            loop {
                let pending: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM queue.tasks WHERE state IN ('queued', 'running', 'delayed')",
                )
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("counts");
                if pending == 0 || drained.elapsed() > Duration::from_secs(600) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    let _ = pool.stop();
}

/// PLAN.md 7.5 batch 5: what crafted files cost the Office container modules
/// (docs/measurements/office-containers.md), as `measure_html` measures the HTML ones: each file
/// `tools/samples/make-office-hostile` wrote to `ACE_RS_OFFICE_HOSTILE` whose name starts with the
/// module `ACE_RS_OFFICE_MODULE` names, `ACE_RS_OFFICE_RUNS` times (3 by default), file_type first for
/// the modules that wait for it. A `.rels` file is named `document.xml.rels` in the alert, the
/// only name `office_xml_rel` reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-office-hostile makes"]
async fn measure_office() {
    let dir = std::env::var("ACE_RS_OFFICE_HOSTILE").expect("ACE_RS_OFFICE_HOSTILE");
    let module = std::env::var("ACE_RS_OFFICE_MODULE").expect("ACE_RS_OFFICE_MODULE");
    let runs: usize = std::env::var("ACE_RS_OFFICE_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let manifests = match module.as_str() {
        "officeparser3" => vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_office::officeparser::MANIFEST,
        ],
        "onenote_extraction" => vec![ace_mod_office::onenote::MANIFEST],
        "active_mime" => vec![ace_mod_office::active_mime::MANIFEST],
        "hidden_mime" => vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_office::hidden_mime::MANIFEST,
        ],
        "xml_binary_analyzer" => vec![ace_mod_office::xml::XML_BINARY_MANIFEST],
        "office_xml_rel" => vec![ace_mod_office::xml::OFFICE_XML_REL_MANIFEST],
        other => panic!("{other} isn't a module of the batch"),
    };
    measure_files(&dir, &module, runs, manifests, |run, name| {
        match name.strip_suffix(".rels") {
            Some(stem) => format!("{run}_{stem}/document.xml.rels"),
            None => format!("{run}_{name}"),
        }
    })
    .await;
}

/// PLAN.md 7.5 batch 6: what crafted files cost the RTF and script modules
/// (docs/measurements/scripts.md), as `measure_office` measures the Office ones: each file
/// `tools/samples/make-scripts-hostile` wrote to `ACE_RS_SCRIPTS_HOSTILE` whose name starts with the
/// module `ACE_RS_SCRIPTS_MODULE` names, `ACE_RS_SCRIPTS_RUNS` times (3 by default).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, with files tools/samples/make-scripts-hostile makes"]
async fn measure_scripts() {
    let dir = std::env::var("ACE_RS_SCRIPTS_HOSTILE").expect("ACE_RS_SCRIPTS_HOSTILE");
    let module = std::env::var("ACE_RS_SCRIPTS_MODULE").expect("ACE_RS_SCRIPTS_MODULE");
    let runs: usize = std::env::var("ACE_RS_SCRIPTS_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let manifests = match module.as_str() {
        "microsoft_script_encoding_analysis" => vec![ace_mod_scripts::mse::MANIFEST],
        "vbscript_analyzer" => vec![ace_mod_scripts::vbs::MANIFEST],
        "nowhitespace_analyzer" => vec![ace_mod_scripts::rtf::NOWHITESPACE_MANIFEST],
        other => panic!("{other} isn't a module of the batch that reads a file"),
    };
    measure_files(&dir, &module, runs, manifests, |run, name| {
        format!("{run}_{name}")
    })
    .await;
}

/// PLAN.md 7.5 batch 3: what crafted observable values cost the modules that read them
/// (docs/measurements/observable-values.md). Each value of the module `ACE_RS_VALUES_MODULE` names
/// runs in a new root as a contained task of that module with its limits, 3 runs
/// (`ACE_RS_VALUES_RUNS`), and the time is from the task's queueing to its end, its result landed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn measure_observable_values() {
    let runs: usize = std::env::var("ACE_RS_VALUES_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let mb = 1024 * 1024;
    let b64 = "QUJD".repeat(mb / 4);
    let cases: Vec<(&str, &str, ObservableKind, String)> = vec![
        (
            "paths_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            r"C:\a\b ".repeat(mb / 7),
        ),
        (
            "prefixes_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            (0..mb / 16)
                .map(|i| format!(r"C:\{i:x} "))
                .collect::<String>(),
        ),
        (
            "quoted_paths_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            r#""C:\a" \"C:\b\" "\\s\t" "#.repeat(mb / 22),
        ),
        (
            "unc_open_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            format!(r#""\\{}"#, "a\"".repeat(mb / 2)),
        ),
        (
            "base64_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            format!("powershell -enc {b64}"),
        ),
        (
            "base64_words_1mb",
            "command_line_analyzer",
            ObservableKind::CommandLine,
            "pwsh -e QUJD ".repeat(mb / 13),
        ),
        (
            "separators_1mb",
            "file_path_analysis",
            ObservableKind::FilePath,
            format!(r"C:\Users\{}", "\\".repeat(mb)),
        ),
        (
            "url_1mb",
            "parse_url",
            ObservableKind::Url,
            format!("https://example.com/?{}", "a=1&".repeat(mb / 4)),
        ),
        (
            "host_first_1mb",
            "parse_url",
            ObservableKind::Url,
            format!("{}.com/x", "a".repeat(mb)),
        ),
        (
            "label_100k",
            "idna_analyzer",
            ObservableKind::Fqdn,
            format!("{}.com", "\u{e9}".repeat(100_000)),
        ),
        (
            "labels_1mb",
            "idna_analyzer",
            ObservableKind::Fqdn,
            "\u{e9}a.".repeat(mb / 4) + "com",
        ),
        (
            "proofpoint_1mb",
            "protected_url_analyzer",
            ObservableKind::Url,
            format!(
                "https://urldefense.proofpoint.com/v2/url?u={}",
                "https-3A__evil.example.com_".repeat(mb / 28)
            ),
        ),
        (
            "dropbox_1mb",
            "protected_url_analyzer",
            ObservableKind::Url,
            format!("https://www.dropbox.com/s/a?{}", "x=1&".repeat(mb / 4)),
        ),
        (
            "urldefense_1mb",
            "protected_url_analyzer",
            ObservableKind::Url,
            format!("https://urldefense.com/v3/__{}", "_a".repeat(mb / 2)),
        ),
        (
            "networks_2000",
            "network_identifier",
            ObservableKind::Ip,
            "10.200.3.4".to_owned(),
        ),
    ];
    let networks: Vec<serde_json::Value> = (0..2_000)
        .map(|i| serde_json::json!({"cidr": format!("10.{}.{}.0/24", i / 256, i % 256), "name": format!("n{i}")}))
        .collect();
    let settings = serde_json::json!({"network_identifier": {"networks": networks}}).to_string();
    // one module a run, alone in the catalog, so what it adds queues nothing else
    let module = std::env::var("ACE_RS_VALUES_MODULE").expect("ACE_RS_VALUES_MODULE");
    let manifest = [
        ace_mod_values::command_line::MANIFEST,
        ace_mod_values::file_path::FILE_PATH_MANIFEST,
        ace_mod_values::urls::PARSE_URL_MANIFEST,
        ace_mod_values::urls::IDNA_MANIFEST,
        ace_mod_values::protected::MANIFEST,
        ace_mod_values::network::MANIFEST,
    ]
    .into_iter()
    .find(|m| m.name == module)
    .expect("a module of the batch");
    let core = Core::start(vec![manifest], &[manifest.name], Duration::from_secs(600)).await;
    let mut pool = supervisor(&core, &["--settings", &settings]);
    for (name, _, kind, value) in cases.iter().filter(|c| c.1 == module) {
        let module = module.as_str();
        for run in 0..runs {
            // a value of its own each run, so no run finds another's result
            let value = if *kind == ObservableKind::Ip {
                value.clone()
            } else {
                format!("{value}{}", " ".repeat(run))
            };
            let db = core.test_db.db();
            let root = NewRoot::new("analysis");
            let mut tx = db.begin().await.expect("begins");
            tree::create_root(&mut tx, &root).await.expect("creates");
            let id = tree::upsert_observable(
                &mut tx,
                root.id,
                &NewObservable::new(*kind, value.clone()),
            )
            .await
            .expect("adds")
            .id;
            ace_core::queue::enqueue(&mut tx, root.id, id, module)
                .await
                .expect("queues");
            tx.commit().await.expect("commits");
            // past the module's 300 s deadline, so a task that hits it is seen to end
            let (state, error, seconds) =
                task_state(&core, root.id, module, Duration::from_secs(420)).await;
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            println!(
                "{name}\t{module}\t{}\t{run}\t{state}\t{seconds:.2}\t{error}",
                value.len()
            );
            assert!(pool.running(), "the supervisor kept running after {name}");
        }
    }
    let _ = pool.stop();
}

async fn email_tree_core(lease: Duration) -> Core {
    Core::start(
        vec![
            ace_mod_files::file_type::MANIFEST,
            ace_mod_email::MANIFEST,
            ace_mod_urls::url_extraction::MANIFEST,
            ace_mod_values::protected::MANIFEST,
            ace_mod_emailtree::lure::MANIFEST,
        ],
        &[
            "file_type",
            "email_analyzer",
            "url_extraction",
            "protected_url_analyzer",
            "lure_url_analyzer",
        ],
        lease,
    )
    .await
}

async fn lure_details(core: &Core, root: uuid::Uuid) -> Option<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT details FROM analysis.results WHERE root_id = $1 AND analysis_type = 'lure_url_analysis'",
    )
    .bind(root)
    .fetch_optional(core.test_db.db().pool())
    .await
    .expect("the result")
}

/// PLAN.md 7.5 batch 8: the lure module, last in its root, reads the tree the core sends and the
/// email's HTML body the pool fetched for it, in a contained task process, and its crawl lands on the
/// URL it picks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lure_module_reads_its_tree_and_its_bodies_in_a_contained_task_process() {
    let core = email_tree_core(Duration::from_secs(60)).await;
    let mut pool = supervisor(&core, &[]);
    for (sample, primary, unwrapped) in [
        (
            "ace-rs/email/lure_button.email.rfc822",
            "https://login.lure-example.net/verify?id=7",
            false,
        ),
        (
            "ace-rs/email/lure_protected.email.rfc822",
            "https://payroll-update.lure-example.net/login",
            true,
        ),
    ] {
        let bytes = std::fs::read(ace_testkit::samples_dir().join(sample)).expect("the sample");
        let (root, _) = root_with_bytes(&core, "analysis", &bytes, "email.rfc822").await;
        wait_until_idle(&core, root, Duration::from_secs(120)).await;
        let details = lure_details(&core, root).await.expect("a lure result");
        assert_eq!(details["primary"]["url"], primary, "{sample}: {details}");
        let reasons = details["primary"]["reasons"].to_string();
        assert!(
            reasons.contains("clickable link with text"),
            "{sample}: the body was read: {reasons}"
        );
        assert_eq!(
            reasons.contains("unwrapped from"),
            unwrapped,
            "{sample}: {reasons}"
        );
        let directives: Vec<String> = sqlx::query_scalar(
            "SELECT unnest(directives) FROM analysis.observables WHERE root_id = $1 AND type = 'url' AND value = $2",
        )
        .bind(root)
        .bind(primary)
        .fetch_all(core.test_db.db().pool())
        .await
        .expect("the url");
        assert!(
            directives.iter().any(|d| d == "crawl"),
            "{sample}: {directives:?}"
        );
    }
    assert!(pool.running());
    let _ = pool.stop();
}

/// What docs/measurements/email-tree.md records: emails whose HTML bodies are made to cost the lure
/// module, each through the real supervisor `ACE_RS_LURE_RUNS` times (3 by default), timed from the
/// root's start to its end, with the lure task's state and how many candidates it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn measure_lure() {
    let runs: usize = std::env::var("ACE_RS_LURE_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    let core = email_tree_core(Duration::from_secs(400)).await;
    let mut pool = supervisor(&core, &[]);
    let mib = 1024 * 1024;
    let fill = |unit: &str, size: usize| unit.repeat(size / unit.len());
    let anchors: String = (0..)
        .map(|i| format!("<a href=\"https://h{i}.example.com/x\">link {i}</a>"))
        .scan(0usize, |len, a| {
            *len += a.len();
            (*len < 5 * mib - 200).then_some(a)
        })
        .collect();
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("anchors_5mb", vec![anchors]),
        (
            "one_anchor_deep_5mb",
            vec![format!(
                "<a href=\"https://deep.example.com/\">{}</a>",
                fill("<div>x", 5 * mib - 100)
            )],
        ),
        (
            "anchor_text_5mb",
            vec![format!(
                "<a href=\"https://text.example.com/\">{}</a>",
                fill("word ", 5 * mib - 100)
            )],
        ),
        (
            "form_of_links_5mb",
            vec![format!(
                "<form action=\"https://form.example.com/\">{}</form>",
                fill(
                    "<a href=\"https://f.example.com/\"><b>x</b></a>",
                    5 * mib - 100
                )
            )],
        ),
        (
            "over_5mb",
            vec![fill("<a href=\"https://o.example.com/\">o</a>", 6 * mib)],
        ),
        (
            "bodies_20x1mb",
            (0..20)
                .map(|i| fill(&format!("<a href=\"https://b{i}.example.com/\">b</a>"), mib))
                .collect(),
        ),
    ];
    for (name, bodies) in &cases {
        let mut email = String::from(
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n",
        );
        for body in bodies {
            email.push_str("--b\r\nContent-Type: text/html\r\n\r\n");
            email.push_str(body);
            email.push_str("\r\n");
        }
        email.push_str("--b--\r\n");
        for run in 0..runs {
            let (root, _) =
                root_with_bytes(&core, "analysis", email.as_bytes(), "email.rfc822").await;
            let started = std::time::Instant::now();
            wait_until_idle(&core, root, Duration::from_secs(400)).await;
            let seconds = started.elapsed().as_secs_f64();
            let (state, error) = task_of(&core, root, "lure_url_analyzer").await;
            let candidates = lure_details(&core, root)
                .await
                .and_then(|d| d["candidates"].as_array().map(Vec::len))
                .unwrap_or(0);
            // the lure module runs last: from the root's last other result to its own is its hold,
            // its lease, its tree's files' download and its run
            let last: Option<f64> = sqlx::query_scalar(
                "SELECT EXTRACT(EPOCH FROM max(created_at) FILTER (WHERE module = 'lure_url_analyzer')
                        - max(created_at) FILTER (WHERE module <> 'lure_url_analyzer'))::float8
                 FROM analysis.results WHERE root_id = $1",
            )
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the results' times");
            let error: String = error.unwrap_or_default().chars().take(120).collect();
            println!(
                "{name}\t{}\t{run}\t{state}\t{seconds:.1}\t{:.2}\t{candidates}\t{error}",
                email.len(),
                last.unwrap_or(f64::NAN)
            );
        }
    }
    assert!(pool.running());
    let _ = pool.stop();
}
