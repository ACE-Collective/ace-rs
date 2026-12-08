//! PLAN.md 8.8: Docker-free `phishkit` scanner execution through [`LocalProcessBackend`] and
//! [`run_one_scan`], used by the AWS Lambda phishkit worker (with no Docker socket).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ace_core::scans::ScanRowState;
use ace_core::tree::{self, NewRoot};
use ace_mod_scanners::PhishkitAnalyzer;
use ace_pool::client::LeaseClient;
use ace_pool::modules::{Entry, Modules};
use ace_pool::scanners::{LocalProcessBackend, ScannerPoolConfig, run_one_scan};
use ace_results::{NewObservable, ObservableKind};
use ace_sdk::scanners::{PHISHKIT, ScannerSpec};
use ace_sdk::{Manifest, Module as _, Secrets};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::common::{self, Core};

async fn phishkit_core(lease: Duration) -> Core {
    Core::start(
        vec![Manifest::parser::<PhishkitAnalyzer>()],
        &[PhishkitAnalyzer::NAME, "@scan/phishkit"],
        lease,
    )
    .await
}

fn phishkit_modules(settings: serde_json::Value) -> Arc<Modules> {
    Arc::new(Modules::new().with_parser(
        Entry::<PhishkitAnalyzer>::parser(Some(&settings), &Secrets::new()).expect("builds"),
    ))
}

async fn run_phishkit_task(core: &Core, settings: serde_json::Value) -> ace_sdk::wire::TaskEnd {
    let client = LeaseClient::new(&core.url, common::TOKEN, "parser").expect("a client");
    let task = client
        .lease(&[PhishkitAnalyzer::NAME.to_owned()], common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("a phishkit task");
    ace_pool::run::run_in_process(
        &client,
        &phishkit_modules(settings),
        task,
        &CancellationToken::new(),
    )
    .await
    .expect("runs")
}

async fn submit_crawl_url(core: &Core, url: &str) -> uuid::Uuid {
    let db = core.test_db.db();
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let mut obs = NewObservable::new(ObservableKind::Url, url);
    obs.directives.push("crawl".to_owned());
    tree::upsert_observable(&mut tx, root.id, &obs)
        .await
        .expect("adds url");
    core.orchestrator
        .start(&mut tx, root.id)
        .await
        .expect("starts root");
    tx.commit().await.expect("commits");
    root.id
}

async fn submit_render_file(core: &Core, name: &str, bytes: &[u8]) -> uuid::Uuid {
    let (root, _) = common::root_with_bytes(core, "correlation", bytes, name).await;
    let db = core.test_db.db();
    let obs_id: i64 =
        sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1 LIMIT 1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observable");
    let mut tx = db.begin().await.expect("begins");
    sqlx::query(
        "UPDATE analysis.observables
         SET directives = analysis.merged(directives, ARRAY['render'])
         WHERE id = $1",
    )
    .bind(obs_id)
    .execute(tx.conn())
    .await
    .expect("adds render directive");
    // Re-evaluate eligibility after adding the render directive.
    core.orchestrator
        .start(&mut tx, root)
        .await
        .expect("starts root");
    tx.commit().await.expect("commits");
    root
}

fn assert_dir_empty(dir: &Path) {
    let left: Vec<_> = std::fs::read_dir(dir)
        .expect("reads wipe dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    assert!(
        left.is_empty(),
        "expected {} to be wiped empty, found {:?}",
        dir.display(),
        left
    );
}

/// PLAN.md 8.8: `PhishkitAnalyzer` runs end-to-end without a Docker socket for both URL and file
/// scans via `LocalProcessBackend` and `run_one_scan`. Credentials in the proxy URL are redacted
/// in `queue.scans.proxied`, the ECR `image_id` is recorded, and the scratch root is wiped clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phishkit_runs_without_docker_through_local_process_backend() {
    let core = phishkit_core(Duration::from_secs(30)).await;
    let wipe_dir = tempfile::tempdir().expect("wipe dir");
    let proxy_seen = tempfile::tempdir().expect("proxy check dir");
    let proxy_log = proxy_seen.path().join("args.txt");

    // Fake scanner.py that accepts phishkit's CLI flags (`<url>` or `--file <path>`,
    // `--output-dir <dir>`, optional `--proxy <url>`), verifies staged file readability, writes
    // dom.html + requests.json + screenshot.png, and drops a stray file in $TMPDIR.
    let script = format!(
        r#"
out=""
file=""
proxy=""
target=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir) out="$2"; shift 2 ;;
        --file) file="$2"; shift 2 ;;
        --proxy) proxy="$2"; shift 2 ;;
        *) target="$1"; shift ;;
    esac
done
printf 'target=%s\nfile=%s\nproxy=%s\nout=%s\n' "$target" "$file" "$proxy" "$out" > "{}"
mkdir -p "$out"
if [ -n "$file" ]; then
    test -f "$file" || {{ echo "missing input file $file" >&2; exit 2; }}
    cp "$file" "$out/dom.html"
    printf '[{{"url":"file://%s","status":200,"headers":{{"content-type":"text/html"}}}}]\n' "$file" > "$out/requests.json"
else
    printf '<html><body><a href="https://drop.example/next">go</a></body></html>\n' > "$out/dom.html"
    printf '[{{"url":"%s","status":200,"headers":{{"content-type":"text/html"}}}}]\n' "$target" > "$out/requests.json"
fi
printf '\211PNG\r\n\032\nFAKEPNG' > "$out/screenshot.png"
printf 'stray temp data' > "$TMPDIR/chrome-profile.tmp"
echo "phishkit local scan complete"
echo "no errors" >&2
"#,
        proxy_log.display()
    );

    let backend = LocalProcessBackend::new()
        .with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            script,
            "fake-phishkit".into(),
        ])
        .with_image_id("sha256:ecr-phishkit-digest")
        .with_wipe_tmp_dir(wipe_dir.path());

    // ---- 1. Proxied URL scan ----
    let url_settings = json!({"proxy": true, "proxy_fallback_to_direct": false});
    let root = submit_crawl_url(&core, "https://lure.example/login").await;
    let first = run_phishkit_task(&core, url_settings.clone()).await;
    assert!(
        matches!(first, ace_sdk::wire::TaskEnd::Delay { scan: Some(_), .. }),
        "{first:?}"
    );

    let scan_client =
        LeaseClient::new(&core.url, common::TOKEN, "phishkit-lambda").expect("client");
    let leased = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases scan")
        .expect("a phishkit scan");

    let config = ScannerPoolConfig::new("aws-test", "lambda-1", &[PHISHKIT], &|var| {
        if var == "ACE_RS_PHISHKIT_PROXY" {
            Some("http://user:s3cr3t@proxy.internal:8080".to_owned())
        } else {
            None
        }
    });
    run_one_scan(
        &scan_client,
        &backend,
        &config,
        leased,
        &CancellationToken::new(),
    )
    .await
    .expect("run_one_scan succeeds");

    assert_dir_empty(wipe_dir.path());

    let seen_args = std::fs::read_to_string(&proxy_log).expect("reads recorded args");
    assert!(
        seen_args.contains("proxy=http://user:s3cr3t@proxy.internal:8080"),
        "{seen_args}"
    );
    assert!(
        seen_args.contains("target=https://lure.example/login"),
        "{seen_args}"
    );

    let (state, exit_code, image_id, proxied): (
        String,
        Option<i32>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT state::text, exit_code, image_id, proxied FROM queue.scans WHERE root_id = $1",
    )
    .bind(root)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads scan row");
    assert_eq!(state, "completed");
    assert_eq!(exit_code, Some(0));
    assert_eq!(image_id.as_deref(), Some("sha256:ecr-phishkit-digest"));
    // Credentials are stripped before persisting `proxied`.
    assert_eq!(proxied.as_deref(), Some("http://proxy.internal:8080"));

    // Second run parses the archive produced by LocalProcessBackend identically to Docker.
    let second = run_phishkit_task(&core, url_settings).await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = second else {
        panic!("expected Done result from second phishkit run, got {second:?}");
    };
    assert_eq!(result.details["exit_code"], 0);
    assert_eq!(result.details["scan_type"], "url");
    assert_eq!(result.details["proxy_status"]["final_route"], "proxy");
    assert!(
        result
            .files
            .iter()
            .any(|f| f.path.as_str().ends_with("/dom.html")),
        "{:?}",
        result.files
    );
    assert!(
        result
            .files
            .iter()
            .any(|f| f.path.as_str().ends_with("/screenshot.png")),
        "{:?}",
        result.files
    );

    // ---- 2. File render scan (verifying staged input file rewriting) ----
    let file_settings = json!({"proxy": false});
    let file_root = submit_render_file(
        &core,
        "lure.html",
        b"<html><body><h1>Sign in</h1></body></html>",
    )
    .await;
    let first_file = run_phishkit_task(&core, file_settings.clone()).await;
    assert!(
        matches!(
            first_file,
            ace_sdk::wire::TaskEnd::Delay { scan: Some(_), .. }
        ),
        "{first_file:?}"
    );
    let leased_file = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases file scan")
        .expect("a phishkit file scan");
    run_one_scan(
        &scan_client,
        &backend,
        &config,
        leased_file,
        &CancellationToken::new(),
    )
    .await
    .expect("file run_one_scan succeeds");
    assert_dir_empty(wipe_dir.path());

    let scans = ace_core::scans::for_root(core.test_db.db(), file_root)
        .await
        .expect("reads file scan");
    assert_eq!(scans[0].state, ScanRowState::Completed);
    let second_file = run_phishkit_task(&core, file_settings).await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = second_file else {
        panic!("expected Done result from file phishkit run, got {second_file:?}");
    };
    assert_eq!(result.details["scan_type"], "file");
    assert_eq!(result.details["exit_code"], 0);
}

/// PLAN.md 8.8: at the scan deadline `LocalProcessBackend` sends `SIGTERM` to the child's process
/// group so `phishkit` can flush partial output within `stop_grace`, and escalates to `SIGKILL`
/// on the entire process group if the scanner ignores `SIGTERM`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_process_backend_stops_at_deadline_and_escalates_to_sigkill() {
    let core = phishkit_core(Duration::from_secs(30)).await;
    let wipe_dir = tempfile::tempdir().expect("wipe dir");
    let scan_client =
        LeaseClient::new(&core.url, common::TOKEN, "phishkit-lambda").expect("client");

    // 1. Cooperative scanner: traps SIGTERM, writes partial dom.html, exits 0.
    let graceful_script = r#"
out=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
mkdir -p "$out"
trap 'printf "<html>partial</html>" > "$out/dom.html"; echo "flushed on term"; exit 0' TERM
sleep 60 &
wait $!
"#;
    let graceful_backend = LocalProcessBackend::new()
        .with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            graceful_script.into(),
            "graceful".into(),
        ])
        .with_wipe_tmp_dir(wipe_dir.path());

    let settings = json!({"scanner_timeout": 1, "proxy": false});
    let root = submit_crawl_url(&core, "https://slow.example/page").await;
    let _ = run_phishkit_task(&core, settings.clone()).await;
    let leased = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("scan");
    let config = ScannerPoolConfig::new("aws-test", "lambda-1", &[PHISHKIT], &|_| None);
    run_one_scan(
        &scan_client,
        &graceful_backend,
        &config,
        leased,
        &CancellationToken::new(),
    )
    .await
    .expect("graceful timeout completes");
    assert_dir_empty(wipe_dir.path());

    let scans = ace_core::scans::for_root(core.test_db.db(), root)
        .await
        .expect("reads");
    assert_eq!(scans[0].state, ScanRowState::TimedOut);
    assert_eq!(scans[0].exit_code, Some(0));

    let second = run_phishkit_task(&core, settings.clone()).await;
    let ace_sdk::wire::TaskEnd::Done { result, .. } = second else {
        panic!("expected Done with partial output: {second:?}");
    };
    assert!(
        result
            .files
            .iter()
            .any(|f| f.path.as_str().ends_with("/dom.html")),
        "flushed dom.html should be extracted: {:?}",
        result.files
    );

    // 2. Stubborn scanner: ignores SIGTERM and spawns a background child. Must be SIGKILLed as a
    // process group after `stop_grace`.
    let pid_dir = tempfile::tempdir().expect("pid dir");
    let child_pid_file = pid_dir.path().join("bg.pid");
    let stubborn_script = format!(
        r#"
trap '' TERM
sleep 120 &
echo $! > "{}"
wait
"#,
        child_pid_file.display()
    );
    let stubborn_backend = LocalProcessBackend::new()
        .with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            stubborn_script,
            "stubborn".into(),
        ])
        .with_wipe_tmp_dir(wipe_dir.path());
    let fast_grace_spec = ScannerSpec {
        stop_grace: Duration::from_secs(1),
        ..PHISHKIT
    };
    let fast_config = ScannerPoolConfig::new("aws-test", "lambda-1", &[fast_grace_spec], &|_| None);

    let root2 = submit_crawl_url(&core, "https://hung.example/page").await;
    let _ = run_phishkit_task(&core, settings).await;
    let leased2 = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("scan");
    run_one_scan(
        &scan_client,
        &stubborn_backend,
        &fast_config,
        leased2,
        &CancellationToken::new(),
    )
    .await
    .expect("stubborn timeout ends cleanly");
    assert_dir_empty(wipe_dir.path());

    let scans2 = ace_core::scans::for_root(core.test_db.db(), root2)
        .await
        .expect("reads");
    assert_eq!(scans2[0].state, ScanRowState::TimedOut);
    assert_eq!(scans2[0].exit_code, Some(128 + libc::SIGKILL));

    // Confirm the background child in the same process group was killed too.
    if let Ok(raw_pid) = std::fs::read_to_string(&child_pid_file)
        && let Ok(bg_pid) = raw_pid.trim().parse::<libc::pid_t>()
    {
        // SAFETY: kill(pid, 0) only probes process existence.
        let alive = unsafe { libc::kill(bg_pid, 0) } == 0;
        assert!(
            !alive,
            "background child pid {bg_pid} survived SIGKILL on process group"
        );
    }
}

/// PLAN.md 8.8: cancelling a root terminates the running local scanner process group and marks the
/// scan cancelled; exceeding `max_output_bytes` fails the scan without uploading an archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_process_backend_cancels_and_enforces_output_cap() {
    let core = phishkit_core(Duration::from_secs(2)).await;
    let wipe_dir = tempfile::tempdir().expect("wipe dir");
    let scan_client =
        LeaseClient::new(&core.url, common::TOKEN, "phishkit-lambda").expect("client");

    // 1. Cancellation kills a running child once renewal observes cancel_requested.
    let marker_dir = tempfile::tempdir().expect("marker dir");
    let started_marker = marker_dir.path().join("started");
    let cancel_script = format!(
        r#"
touch "{}"
sleep 120
"#,
        started_marker.display()
    );
    let cancel_backend = LocalProcessBackend::new()
        .with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            cancel_script,
            "cancel-me".into(),
        ])
        .with_wipe_tmp_dir(wipe_dir.path());

    let root = submit_crawl_url(&core, "https://cancel.example/page").await;
    let _ = run_phishkit_task(&core, json!({"scanner_timeout": 60, "proxy": false})).await;
    let leased = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("scan");
    let config = ScannerPoolConfig::new("aws-test", "lambda-1", &[PHISHKIT], &|_| None);

    let run_client = scan_client.clone();
    let run_config = config.clone();
    let handle = tokio::spawn(async move {
        run_one_scan(
            &run_client,
            &cancel_backend,
            &run_config,
            leased,
            &CancellationToken::new(),
        )
        .await
    });

    // Wait until the child actually started before cancelling the root.
    let wait_start = std::time::Instant::now();
    while !started_marker.exists() {
        // hang guard: the child touches the marker immediately on start
        assert!(
            wait_start.elapsed() < Duration::from_secs(30),
            "scanner child never started"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels root");
    tx.commit().await.expect("commits");

    // hang guard: lease renewal runs every lease_seconds/3 (< 1s) and kills the child immediately
    tokio::time::timeout(Duration::from_secs(30), handle)
        .await
        .expect("cancelled scan finishes")
        .expect("no panic")
        .expect("run_one_scan returns Ok");
    assert_dir_empty(wipe_dir.path());

    let scans = ace_core::scans::for_root(core.test_db.db(), root)
        .await
        .expect("reads");
    assert_eq!(scans[0].state, ScanRowState::Cancelled);

    // 2. Output cap fails the scan cleanly without uploading an archive.
    let big_script = r#"
out=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-dir) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
mkdir -p "$out"
dd if=/dev/zero of="$out/big.bin" bs=1024 count=64 2>/dev/null
"#;
    let big_backend = LocalProcessBackend::new()
        .with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            big_script.into(),
            "too-big".into(),
        ])
        .with_wipe_tmp_dir(wipe_dir.path());
    let small_cap_spec = ScannerSpec {
        max_output_bytes: 16 * 1024,
        ..PHISHKIT
    };
    let cap_config = ScannerPoolConfig::new("aws-test", "lambda-1", &[small_cap_spec], &|_| None);

    let root2 = submit_crawl_url(&core, "https://big.example/page").await;
    let _ = run_phishkit_task(&core, json!({"scanner_timeout": 30, "proxy": false})).await;
    let leased2 = scan_client
        .lease_scan(common::LEASE_WAIT)
        .await
        .expect("leases")
        .expect("scan");
    run_one_scan(
        &scan_client,
        &big_backend,
        &cap_config,
        leased2,
        &CancellationToken::new(),
    )
    .await
    .expect("oversized scan reports failure cleanly");
    assert_dir_empty(wipe_dir.path());

    let (state, error, output_sha256): (String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT state::text, error, output_sha256 FROM queue.scans WHERE root_id = $1",
    )
    .bind(root2)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads oversized scan");
    assert_eq!(state, "failed");
    assert!(error.as_deref().unwrap_or("").contains("past"), "{error:?}");
    assert!(output_sha256.is_none());
}
