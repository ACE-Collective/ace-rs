//! End-to-end integration tests for PLAN.md 8.7:
//! - per-task report/dispatch tokens (`LeaseClient::claim_task`, `run_task_process_with_input`),
//! - inline and presigned S3 parser inputs (no S3 IAM permissions required),
//! - Lambda parser containment (`ContainmentMode::Lambda`: rlimits + `RLIMIT_NPROC = 0`, no
//!   Landlock/prctl/seccomp),
//! - unconditional `/tmp` wipe after both normal completion and deadline timeout.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use ace_core::bucket::{ALERT_FILES, Hold};
use ace_core::queue;
use ace_core::task_token::TaskTokenKey;
use ace_core::tree::{self, NewRoot, upsert_observable};
use ace_pool::ContainmentMode;
use ace_pool::client::LeaseClient;
use ace_pool::supervisor::{SupervisorConfig, run_task_process_with_input, user_ids};
use ace_pool::testing;
use ace_results::{NewObservable, ObservableKind};
use ace_sdk::wire::{DeliveryInput, TaskEnd};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio_util::sync::CancellationToken;

use crate::common::{Core, task_of};

const TEST_POOL: &str = env!("CARGO_BIN_EXE_test-pool");

async fn enqueue_file_task(core: &Core, bytes: &[u8]) -> (uuid::Uuid, i64, ace_results::Sha256) {
    let spooled = core.bucket.store().spool_bytes(bytes).await.expect("spool");
    let sha256 = spooled.sha256;
    let root = NewRoot::new("analysis");
    let hold = Hold::root(root.id);
    let mut tx = core.test_db.db().begin().await.expect("tx");
    tree::create_root(&mut tx, &root).await.expect("root");
    core.bucket
        .put_in(&mut tx, ALERT_FILES, &spooled, Some(&hold))
        .await
        .expect("put");
    let obs = upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::File, sha256.to_hex()),
    )
    .await
    .expect("obs")
    .id;
    tree::add_file(&mut tx, root.id, obs, "sample.bin", &[])
        .await
        .expect("add file");
    let task = queue::enqueue(&mut tx, root.id, obs, "test_lambda_probe")
        .await
        .expect("enqueue")
        .expect("task id");
    tx.commit().await.expect("commit");
    (root.id, task.0, sha256)
}

fn dir_entries(path: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(path)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lambda_parser_mode_blocks_fork_uses_task_token_and_wipes_tmp_after_finish_and_timeout() {
    let token_key = TaskTokenKey::new([0x77; 32]);
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new(testing::test_manifests()),
        ace_core::modes::Modes::ace3(),
        &["test_lambda_probe"],
        Duration::from_secs(30),
        |cfg| {
            cfg.task_token_key(token_key.clone())
                .task_token_ttl(Duration::from_secs(300))
        },
    )
    .await;

    let tmp = tempfile::tempdir().expect("lambda tmp dir");
    // Allow unprivileged ace-rs-task to write directly into tmp (matching /tmp's 01777).
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).expect("chmod");

    let modules = testing::modules(&serde_json::json!({})).expect("modules");
    let user = user_ids("ace-rs-task").expect("ace-rs-task user");
    let config = SupervisorConfig {
        program: TEST_POOL.into(),
        args: vec!["task".to_owned()],
        user: Some(user),
        concurrency: 1,
        read_paths: Vec::new(),
        tools: Arc::new(ace_pool::tools::ToolTable::default()),
        tool_args: Vec::new(),
        cache_probes: Arc::new(ace_pool::cache::Probes::default()),
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(tmp.path().to_path_buf()),
    };
    // Deliberately pass a bogus pool token to run_task_process_with_input so any reporting that
    // didn't switch to `task.report_token` would fail with 401 Unauthorized.
    let unprivileged_client =
        LeaseClient::new(&core.url, "not-a-valid-pool-token", "lambda-worker-1").expect("client");
    let shutdown = CancellationToken::new();

    // 1. Small file delivered inline: claimed via per-task dispatch token, fork fails with EAGAIN
    //    under RLIMIT_NPROC = 0, reported via task.report_token, and tmp is empty afterwards.
    let inline_bytes = b"small inline payload";
    let (root1, task1_id, sha1) = enqueue_file_task(&core, inline_bytes).await;
    let dispatch1 = token_key.issue_dispatch(task1_id, "test", Duration::from_secs(300));
    let mut leased1 = LeaseClient::new(&core.url, &dispatch1, "lambda-worker-1")
        .expect("claim client")
        .claim_task(task1_id)
        .await
        .expect("claim1")
        .expect("leased1");
    assert!(leased1.report_token.is_some());
    // Strip the lease's download URL so the task MUST materialize from DeliveryInput::Inline.
    if let Some(file) = leased1.observable.file.as_mut() {
        file.download = None;
    }
    let inline_input = DeliveryInput::Inline {
        sha256: sha1,
        size: inline_bytes.len() as u64,
        data_base64: BASE64_STANDARD.encode(inline_bytes),
    };
    let end1 = run_task_process_with_input(
        &unprivileged_client,
        &modules,
        &config,
        leased1,
        Some(&inline_input),
        &shutdown,
    )
    .await
    .expect("run inline task");
    assert!(matches!(end1, TaskEnd::Done { .. }), "got {end1:?}");
    let (state1, _) = task_of(&core, root1, "test_lambda_probe").await;
    assert_eq!(state1, "done");
    let note1: String =
        sqlx::query_scalar("SELECT details->>'note' FROM analysis.results WHERE root_id = $1")
            .bind(root1)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("note1");
    assert!(
        note1.contains("fork_errno=11"),
        "expected EAGAIN (errno 11) under RLIMIT_NPROC=0, got: {note1}"
    );
    assert!(
        note1.contains(&format!("file_bytes={}", inline_bytes.len())),
        "expected inline bytes read, got: {note1}"
    );
    assert!(
        dir_entries(tmp.path()).is_empty(),
        "tmp_dir must be empty after normal finish, found: {:?}",
        dir_entries(tmp.path())
    );

    // 2. Larger file delivered via presigned S3 URL (zero IAM creds): runs, blocks fork, wipes tmp.
    let presigned_bytes = vec![b'P'; 2048];
    let (root2, task2_id, sha2) = enqueue_file_task(&core, &presigned_bytes).await;
    let dispatch2 = token_key.issue_dispatch(task2_id, "test", Duration::from_secs(300));
    let mut leased2 = LeaseClient::new(&core.url, &dispatch2, "lambda-worker-1")
        .expect("claim client")
        .claim_task(task2_id)
        .await
        .expect("claim2")
        .expect("leased2");
    let presigned_url = leased2
        .observable
        .file
        .as_mut()
        .and_then(|f| f.download.take())
        .expect("presigned url on lease");
    let presigned_input = DeliveryInput::Presigned {
        sha256: sha2,
        size: presigned_bytes.len() as u64,
        download: presigned_url,
    };
    let end2 = run_task_process_with_input(
        &unprivileged_client,
        &modules,
        &config,
        leased2,
        Some(&presigned_input),
        &shutdown,
    )
    .await
    .expect("run presigned task");
    assert!(matches!(end2, TaskEnd::Done { .. }), "got {end2:?}");
    let note2: String =
        sqlx::query_scalar("SELECT details->>'note' FROM analysis.results WHERE root_id = $1")
            .bind(root2)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("note2");
    assert!(note2.contains("fork_errno=11"), "got: {note2}");
    assert!(note2.contains("file_bytes=2048"), "got: {note2}");
    assert!(
        dir_entries(tmp.path()).is_empty(),
        "tmp_dir must be empty after presigned finish, found: {:?}",
        dir_entries(tmp.path())
    );

    // 3. Hanging parser writes junk + 0500 dir into tmp_dir and exceeds its 2s deadline:
    //    killed at deadline, task marked failed, and tmp_dir is completely empty afterwards.
    let hang_bytes = b"hang forever";
    let (root3, task3_id, sha3) = enqueue_file_task(&core, hang_bytes).await;
    let dispatch3 = token_key.issue_dispatch(task3_id, "test", Duration::from_secs(300));
    let leased3 = LeaseClient::new(&core.url, &dispatch3, "lambda-worker-1")
        .expect("claim client")
        .claim_task(task3_id)
        .await
        .expect("claim3")
        .expect("leased3");
    let hang_input = DeliveryInput::Inline {
        sha256: sha3,
        size: hang_bytes.len() as u64,
        data_base64: BASE64_STANDARD.encode(hang_bytes),
    };
    let end3 = run_task_process_with_input(
        &unprivileged_client,
        &modules,
        &config,
        leased3,
        Some(&hang_input),
        &shutdown,
    )
    .await
    .expect("run hanging task");
    assert!(
        matches!(end3, TaskEnd::Failed { ref error } if error.contains("deadline")),
        "expected deadline failure, got {end3:?}"
    );
    let (state3, error3) = task_of(&core, root3, "test_lambda_probe").await;
    assert_eq!(state3, "failed");
    assert!(
        error3.as_deref().unwrap_or("").contains("deadline"),
        "expected deadline error, got {error3:?}"
    );
    assert!(
        dir_entries(tmp.path()).is_empty(),
        "tmp_dir must be empty after deadline timeout, found: {:?}",
        dir_entries(tmp.path())
    );
}
