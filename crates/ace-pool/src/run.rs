//! Running one leased task: keeping its lease, fetching its input, running the module, sending
//! back what it wrote, and ending the task.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ace_sdk::wire::{DeliveryInput, LeasedTask, TaskEnd};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::Digest;

use ace_sdk::{EmailBodyPart, LocalFileStore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::client::{ClientError, LeaseClient};
use crate::modules::{Modules, Run, TimedEnd};

/// Renews a task's lease every third of its length until dropped. Its token fires when the
/// task is cancelled or the lease is lost, so the module stops.
pub struct LeaseKeeper {
    handle: JoinHandle<()>,
    token: CancellationToken,
}

impl LeaseKeeper {
    /// Starts renewing. Its token is a child of `shutdown`, so the pool's shutdown stops the
    /// module too.
    pub fn start(
        client: &LeaseClient,
        task: &LeasedTask,
        shutdown: &CancellationToken,
    ) -> LeaseKeeper {
        let token = shutdown.child_token();
        let (client, fired, id) = (client.clone(), token.clone(), task.id);
        let every = Duration::from_secs_f64(task.lease_seconds / 3.0);
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                match client.renew(id).await {
                    Ok(renewal) if renewal.cancel_requested => {
                        tracing::info!(task = id, "the task was cancelled");
                        fired.cancel();
                    }
                    Ok(_) => {}
                    Err(ClientError::LeaseLost(_)) => {
                        tracing::warn!(task = id, "lost the lease");
                        fired.cancel();
                        return;
                    }
                    // a later renewal may still get through before the lease runs out
                    Err(e) => tracing::warn!(task = id, "renewal failed: {e}"),
                }
            }
        });
        LeaseKeeper { handle, token }
    }

    pub fn token(&self) -> &CancellationToken {
        &self.token
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// A task's own directory on this machine: its input and the files its module writes.
pub struct TaskDir {
    dir: tempfile::TempDir,
}

impl TaskDir {
    pub fn new() -> std::io::Result<TaskDir> {
        let dir = tempfile::Builder::new().prefix("ace-rs-task-").tempdir()?;
        std::fs::create_dir(dir.path().join("outputs"))?;
        Ok(TaskDir { dir })
    }

    /// A task's directory inside `parent`.
    pub fn new_in(parent: &Path) -> std::io::Result<TaskDir> {
        let dir = tempfile::Builder::new()
            .prefix("task-")
            .tempdir_in(parent)?;
        std::fs::create_dir(dir.path().join("outputs"))?;
        Ok(TaskDir { dir })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn input(&self) -> PathBuf {
        self.dir.path().join("input")
    }

    pub fn outputs(&self) -> PathBuf {
        self.dir.path().join("outputs")
    }

    /// The directory a lookup gets for its temporary files (`TaskContext::task_dir`, PLAN.md
    /// decision 61), made empty inside the task's, so it goes when the task's does.
    pub fn lookup_dir(&self) -> std::io::Result<PathBuf> {
        let dir = self.dir.path().join("lookup");
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }
}

/// Downloads a file task's input into the task's directory and returns where it is. None for a task
/// that isn't a file's, or whose lease carries no download: the core sends one to a parser and to a
/// lookup that reads its file (`Module::READS_INPUT_FILE`, PLAN.md decision 45), and to no other.
pub async fn fetch_input(
    client: &LeaseClient,
    task: &LeasedTask,
    dir: &TaskDir,
) -> Result<Option<PathBuf>, ClientError> {
    let Some(download) = task
        .observable
        .file
        .as_ref()
        .and_then(|file| file.download.as_ref())
    else {
        return Ok(None);
    };
    let path = dir.input();
    client.download(download, &path).await?;
    Ok(Some(path))
}

/// Materializes a file task's input bytes into `dir`: writes `DeliveryInput::Inline` directly
/// (verifying size and sha256 with no S3 call), downloads `DeliveryInput::Presigned` without AWS
/// credentials, or falls back to `fetch_input` when no SQS `DeliveryInput` was supplied
/// (PLAN.md 8.7).
pub async fn materialize_input(
    client: &LeaseClient,
    task: &LeasedTask,
    delivery_input: Option<&DeliveryInput>,
    dir: &TaskDir,
) -> Result<Option<PathBuf>, ClientError> {
    match delivery_input {
        Some(DeliveryInput::Inline {
            sha256,
            size,
            data_base64,
        }) => {
            let bytes = BASE64_STANDARD.decode(data_base64).map_err(|e| {
                ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("decoding inline task input base64: {e}"),
                ))
            })?;
            if bytes.len() as u64 != *size {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "inline task input size mismatch: expected {size}, got {}",
                        bytes.len()
                    ),
                )));
            }
            let actual = ace_results::Sha256(sha2::Sha256::digest(&bytes).into());
            if actual != *sha256 {
                return Err(ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("inline task input sha256 mismatch: expected {sha256}, got {actual}"),
                )));
            }
            let path = dir.input();
            tokio::fs::write(&path, &bytes).await?;
            Ok(Some(path))
        }
        Some(DeliveryInput::Presigned { download, .. }) => {
            let path = dir.input();
            client.download(download, &path).await?;
            Ok(Some(path))
        }
        None => fetch_input(client, task, dir).await,
    }
}

/// Downloads the body parts of the email that carried the task's file, for the task's user to read,
/// each to a file of its own in `dir`, in the email's order.
pub async fn fetch_email_parts(
    client: &LeaseClient,
    task: &LeasedTask,
    dir: &Path,
) -> Result<Vec<EmailBodyPart>, ClientError> {
    let Some(email) = &task.carrying_email else {
        return Ok(Vec::new());
    };
    let mut parts = Vec::with_capacity(email.parts.len());
    for (index, part) in email.parts.iter().enumerate() {
        let path = dir.join(format!("email_body.{index}"));
        client.download(&part.download, &path).await?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        parts.push(EmailBodyPart {
            path,
            html: part.html,
        });
    }
    Ok(parts)
}

/// Downloads the files of the task's tree its module reads (`Module::READS_TREE_FILES`) into a
/// directory of their own in `dir`, each named by its sha256, for the task's user to read.
pub async fn fetch_tree_files(
    client: &LeaseClient,
    task: &LeasedTask,
    dir: &Path,
) -> Result<Option<PathBuf>, ClientError> {
    let Some(tree) = &task.tree else {
        return Ok(None);
    };
    let files = dir.join("tree_files");
    std::fs::create_dir_all(&files)?;
    std::fs::set_permissions(&files, std::fs::Permissions::from_mode(0o755))?;
    for observable in &tree.observables {
        let Some(download) = &observable.download else {
            continue;
        };
        // the core sends a file's sha256 as its value; anything else isn't a name to write
        if observable.value.len() != 64 || !observable.value.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let path = files.join(&observable.value);
        client.download(download, &path).await?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(Some(files))
}

/// Downloads the output archive of the task's latest scan (PLAN.md 7.7) into `dir`, for the task's
/// user to read.
pub async fn fetch_scan_output(
    client: &LeaseClient,
    task: &LeasedTask,
    dir: &Path,
) -> Result<Option<PathBuf>, ClientError> {
    let Some(output) = task.scan.as_ref().and_then(|scan| scan.output.as_ref()) else {
        return Ok(None);
    };
    let path = dir.join("scan_output");
    client.download(&output.download, &path).await?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    Ok(Some(path))
}

/// Uploads each file a result adds from the task's output directory, then ends the task, with what
/// its run cost. A 422 is an end too, to the end or to an upload's URL: the core rejected the result,
/// or the upload, and failed the task, and its row says why.
pub async fn send_end(
    client: &LeaseClient,
    task: &LeasedTask,
    outputs: &LocalFileStore,
    timed: &TimedEnd,
) -> Result<(), ClientError> {
    let uploads: Vec<(&ace_results::Sha256, u64)> = match &timed.end {
        TaskEnd::Done { result, .. } | TaskEnd::Incomplete { result, .. } => result
            .files
            .iter()
            .map(|f| (&f.sha256, f.size))
            .chain(result.stored.iter().map(|f| (&f.sha256, f.size)))
            .collect(),
        // a scan's inputs the module wrote (`TaskContext::write_scan_input`); its own file is
        // already in the bucket
        TaskEnd::Delay {
            scan: Some(scan), ..
        } => scan.inputs.iter().map(|i| (&i.sha256, i.size)).collect(),
        _ => Vec::new(),
    };
    {
        let mut sent = Vec::new();
        for (sha256, size) in uploads {
            let path = outputs.path_of(sha256);
            // a file a read put in the root, or another result stored there, is already in the
            // bucket, and the core checks that it is, and that the module may add one (`reads.md`,
            // `Module::ADDS_STORED_FILES`)
            if !path.exists() || sent.contains(&sha256) {
                continue;
            }
            sent.push(sha256);
            let url = match client.upload_url(task.id, sha256, size).await {
                // the core refused the upload and failed the task, saying why: a lookup that
                // doesn't declare fetched files (`Module::ADDS_FETCHED_FILES`, PLAN.md decision 28)
                Err(ClientError::Api { status: 422, error }) => {
                    tracing::error!(
                        task = task.id,
                        "the core refused the upload: {}",
                        error.error
                    );
                    return Ok(());
                }
                url => url?,
            };
            client.upload(&url, &path).await?;
        }
    }
    match client.end_timed(task.id, &timed.end, timed.cost).await {
        Err(ClientError::Api { status: 422, error }) => {
            tracing::error!(
                task = task.id,
                "the core rejected the result: {}",
                error.error
            );
            Ok(())
        }
        sent => sent,
    }
}

/// Ends the task as the module did, or, when the module stopped because the pool is shutting
/// down, gives the task back to the queue (PLAN.md 2.21).
pub async fn finish(
    client: &LeaseClient,
    task: &LeasedTask,
    outputs: &LocalFileStore,
    timed: &TimedEnd,
    shutdown: &CancellationToken,
) -> Result<(), ClientError> {
    if shutdown.is_cancelled() && matches!(timed.end, TaskEnd::Cancelled) {
        tracing::info!(task = task.id, "shutting down; giving the task back");
        return client.release(task.id).await;
    }
    send_end(client, task, outputs, timed).await
}

/// Runs a leased task in this process, uncontained: a parser on a blocking thread, a lookup on
/// the runtime. `shutdown` stops it, and the task then goes back to the queue. Returns how it
/// ended. Its end carries its `analyze` time and no CPU, since the process is shared (PLAN.md 3.6).
pub async fn run_in_process(
    client: &LeaseClient,
    modules: &Arc<Modules>,
    task: LeasedTask,
    shutdown: &CancellationToken,
) -> Result<TaskEnd, ClientError> {
    let keeper = LeaseKeeper::start(client, &task, shutdown);
    let dir = TaskDir::new()?;
    // a lookup gets a file's record and not its bytes, unless it declares it reads them
    // (`Module::READS_INPUT_FILE`, PLAN.md decision 45), as an upload to a vendor does: only then
    // does the core send it a download, and its pool reach the bucket (`pool::lookup_sandbox`), as
    // it does for a module that adds files it fetched (PLAN.md decision 28)
    let reads_input = modules.parser(&task.module).is_some()
        || modules
            .lookup(&task.module)
            .is_some_and(|lookup| lookup.manifest().reads_input_file);
    let input = async {
        if reads_input {
            fetch_input(client, &task, &dir).await
        } else {
            Ok(None)
        }
    }
    .instrument(tracing::info_span!("fetch_input"))
    .await?;
    let email_parts = fetch_email_parts(client, &task, dir.path()).await?;
    let tree_files = fetch_tree_files(client, &task, dir.path()).await?;
    let scan_output = fetch_scan_output(client, &task, dir.path()).await?;
    let outputs = Arc::new(LocalFileStore::new(dir.outputs())?);
    // the module's own span (ace_sdk::module::task_span) is a child of this task's
    let span = tracing::Span::current();
    let cancel = keeper.token().clone();
    // each module runs in a task of its own, so a panic ends that task and fails it
    let (owned_modules, owned_task, owned_outputs, reads) = (
        modules.clone(),
        task.clone(),
        outputs.clone(),
        client.reads(),
    );
    let tools = modules.local_tools(&task.module)?;
    // a lookup's own directory for its temporary files, removed with the task's when this returns
    let lookup_dir = match modules.lookup(&task.module) {
        Some(_) => Some(dir.lookup_dir()?),
        None => None,
    };
    let joined = if modules.parser(&task.module).is_some() {
        tokio::task::spawn_blocking(move || match owned_modules.parser(&owned_task.module) {
            Some(parser) => span.in_scope(|| {
                parser.run(Run {
                    task: &owned_task,
                    input: input.as_deref(),
                    email_parts: &email_parts,
                    tree_files: tree_files.as_deref(),
                    outputs: owned_outputs,
                    cancel,
                    contained: false,
                    reader: None,
                    tools,
                    scan_output: scan_output.as_deref(),
                    task_dir: None,
                })
            }),
            None => TimedEnd::untimed(unknown_module(&owned_task)),
        })
        .await
    } else {
        tokio::spawn(
            async move {
                match owned_modules.lookup(&owned_task.module) {
                    Some(lookup) => {
                        lookup
                            .run(Run {
                                task: &owned_task,
                                input: input.as_deref(),
                                email_parts: &email_parts,
                                tree_files: tree_files.as_deref(),
                                outputs: owned_outputs,
                                cancel,
                                contained: false,
                                reader: Some(Arc::new(reads)),
                                tools: None,
                                scan_output: None,
                                task_dir: lookup_dir.as_deref(),
                            })
                            .await
                    }
                    None => TimedEnd::untimed(unknown_module(&owned_task)),
                }
            }
            .instrument(span),
        )
        .await
    };
    let timed = joined.unwrap_or_else(|e| {
        TimedEnd::untimed(TaskEnd::Failed {
            error: format!("the module panicked: {}", panic_message(e)),
        })
    });
    finish(client, &task, &outputs, &timed, shutdown)
        .instrument(tracing::info_span!("send_end"))
        .await?;
    Ok(timed.end)
}

fn unknown_module(task: &LeasedTask) -> TaskEnd {
    TaskEnd::Failed {
        error: format!("this pool doesn't run {}", task.module),
    }
}

/// What a panicked task's join error says.
pub fn panic_message(error: tokio::task::JoinError) -> String {
    match error.try_into_panic() {
        Ok(payload) => payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic with no message".to_owned()),
        Err(e) => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_results::{ObservableKind, Sha256};
    use ace_sdk::wire::TaskObservable;

    fn dummy_task() -> LeasedTask {
        LeasedTask {
            id: 1,
            root: uuid::Uuid::nil(),
            module: "m".to_owned(),
            attempts: 1,
            lease_expires_at: chrono::Utc::now(),
            lease_seconds: 10.0,
            observable: TaskObservable {
                kind: ObservableKind::File,
                value: String::new(),
                time: None,
                directives: Vec::new(),
                file: None,
                redirection: None,
                relationships: Vec::new(),
            },
            delayed: None,
            input_hashes: Vec::new(),
            carrying_email: None,
            emails_pending: false,
            yara_rules_below: Vec::new(),
            lists: Vec::new(),
            dependency_results: Default::default(),
            dependency_errors: Default::default(),
            observables_below: Vec::new(),
            added_by: Vec::new(),
            related_tags: Vec::new(),
            tree: None,
            scan: None,
            gate: Default::default(),
            at_root: false,
            event_time: None,
            report_token: None,
        }
    }

    #[tokio::test]
    async fn materialize_inline_input_checks_base64_size_and_sha256() {
        let client = LeaseClient::new("http://127.0.0.1:1", "tok", "w").expect("client");
        let task = dummy_task();
        let dir = TaskDir::new().expect("dir");
        let data = b"hello inline";
        let sha256 = Sha256(sha2::Sha256::digest(data).into());

        let ok = materialize_input(
            &client,
            &task,
            Some(&DeliveryInput::Inline {
                sha256,
                size: data.len() as u64,
                data_base64: BASE64_STANDARD.encode(data),
            }),
            &dir,
        )
        .await
        .expect("valid inline")
        .expect("path");
        assert_eq!(std::fs::read(ok).expect("read"), data);

        let bad_b64 = materialize_input(
            &client,
            &task,
            Some(&DeliveryInput::Inline {
                sha256,
                size: data.len() as u64,
                data_base64: "!!!not-base64!!!".to_owned(),
            }),
            &dir,
        )
        .await;
        assert!(bad_b64.is_err());

        let bad_size = materialize_input(
            &client,
            &task,
            Some(&DeliveryInput::Inline {
                sha256,
                size: 999,
                data_base64: BASE64_STANDARD.encode(data),
            }),
            &dir,
        )
        .await;
        assert!(bad_size.is_err());

        let bad_sha = materialize_input(
            &client,
            &task,
            Some(&DeliveryInput::Inline {
                sha256: Sha256([0x00; 32]),
                size: data.len() as u64,
                data_base64: BASE64_STANDARD.encode(data),
            }),
            &dir,
        )
        .await;
        assert!(bad_sha.is_err());
    }
}
