//! Docker-free scanner backend for AWS Lambda and single-scan Fargate tasks (PLAN.md 8.8,
//! 0007 *Where things run*).
//!
//! Runs a scanner's command (e.g., phishkit's `/opt/venv/bin/python /opt/app/scanner.py`) directly
//! as a child process inside the current container/microVM with no Docker socket. Inputs are staged
//! into a per-scan scratch directory, scanner arguments referencing `spec.input_dir` or
//! `spec.output_dir` are rewritten to the scratch directory, the child runs in its own process
//! group (`setpgid(0, 0)`) so deadline/cancel/shutdown signals terminate Chrome and all helper
//! processes, and its output directory + stdout + stderr are packed into the exact archive format
//! `ace-mod-scanners` expects (`output.tar`, `stdout`, `stderr`).

use std::future::Future;
use std::io::Write as _;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use ace_sdk::scanners::{LeasedScan, OUTPUT_ARCHIVE, STDERR, STDOUT, ScanOutcome, ScannerSpec};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use super::{BackendError, ScanBackend, ScanExecution};

/// Optional override for the scanner executable + leading args (JSON array or whitespace-separated;
/// primarily for tests or custom image layouts).
pub const SCANNER_COMMAND_VAR: &str = "ACE_RS_SCANNER_COMMAND";
/// Optional scanner image identifier reported in `ScanEnd::image_id` for analysis cache keying
/// (`Cache::scanners`, e.g., ECR image digest set by Terraform on the Lambda function).
pub const SCANNER_IMAGE_ID_VAR: &str = "ACE_RS_SCANNER_IMAGE_ID";
/// Optional scratch root wiped unconditionally after each scan finishes (e.g. `/tmp` on Lambda).
pub const SCANNER_TMP_DIR_VAR: &str = "ACE_RS_SCANNER_TMP_DIR";

const PIPE_TIMEOUT: Duration = Duration::from_secs(10);
const KILL_REAP_TIMEOUT: Duration = Duration::from_secs(10);
const LOG_TAIL_BYTES: usize = 512;

/// Runs each scan directly as a child process with no Docker socket.
#[derive(Debug, Clone, Default)]
pub struct LocalProcessBackend {
    command_override: Option<Vec<String>>,
    image_id: Option<String>,
    wipe_tmp_dir: Option<PathBuf>,
}

impl LocalProcessBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads optional `ACE_RS_SCANNER_COMMAND`, `ACE_RS_SCANNER_IMAGE_ID` and
    /// `ACE_RS_SCANNER_TMP_DIR` from the process environment.
    pub fn from_env() -> Self {
        Self::from_lookup(&|name| std::env::var(name).ok())
    }

    /// Reads configuration through `env`, for tests.
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Self {
        let non_empty = |key: &str| {
            env(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let command_override = non_empty(SCANNER_COMMAND_VAR).map(|raw| {
            if raw.starts_with('[')
                && let Ok(parsed) = serde_json::from_str::<Vec<String>>(&raw)
                && !parsed.is_empty()
            {
                return parsed;
            }
            raw.split_whitespace().map(str::to_owned).collect()
        });
        let image_id = non_empty(SCANNER_IMAGE_ID_VAR);
        let wipe_tmp_dir = non_empty(SCANNER_TMP_DIR_VAR).map(PathBuf::from);
        Self {
            command_override,
            image_id,
            wipe_tmp_dir,
        }
    }

    /// Overrides `spec.command` with `argv` (program + leading args).
    pub fn with_command(mut self, argv: Vec<String>) -> Self {
        self.command_override = Some(argv);
        self
    }

    /// Sets the image/version identifier reported in `ScanEnd::image_id`.
    pub fn with_image_id(mut self, id: impl Into<String>) -> Self {
        self.image_id = Some(id.into());
        self
    }

    /// Unconditionally wipes the contents of `dir` after each scan's working directory drops
    /// (matching Lambda warm-reuse `/tmp` hygiene).
    pub fn with_wipe_tmp_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.wipe_tmp_dir = Some(dir.into());
        self
    }
}

impl ScanBackend for LocalProcessBackend {
    fn work_parent(&self) -> Option<&Path> {
        self.wipe_tmp_dir.as_deref()
    }

    fn after_scan_work_dropped(&self, scan_id: i64) {
        if let Some(dir) = &self.wipe_tmp_dir
            && let Err(e) = crate::supervisor::wipe_dir_contents(dir)
        {
            tracing::error!(
                scan = scan_id,
                path = %dir.display(),
                "wiping scanner scratch directory failed: {e}"
            );
        }
    }

    fn on_start<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            tracing::info!(
                image_id = self.image_id.as_deref().unwrap_or("unset"),
                wipe_tmp_dir = ?self.wipe_tmp_dir,
                "scanner backend: local process (no Docker socket)"
            );
        })
    }

    fn execute<'a>(
        &'a self,
        spec: &'a ScannerSpec,
        scan: &'a LeasedScan,
        fetched: &'a [(&'a str, PathBuf)],
        proxy_arg: Option<(&'static str, &'a str)>,
        work: &'a Path,
        cancelled: &'a CancellationToken,
        stop: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<ScanExecution, BackendError>> + Send + 'a>> {
        Box::pin(async move {
            let input_root = work.join("input");
            let output_root = work.join("output");
            let child_tmp = work.join("tmp");
            std::fs::create_dir_all(&input_root)?;
            std::fs::create_dir_all(&output_root)?;
            std::fs::create_dir_all(&child_tmp)?;

            for (name, src) in fetched {
                if !ace_sdk::scanners::is_input_name(name) {
                    return Err(BackendError::Refused(format!("the input name {name:?}")));
                }
                let dest = input_root.join(name);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(src, &dest)?;
            }

            let base_cmd: Vec<String> = match &self.command_override {
                Some(override_cmd) if !override_cmd.is_empty() => override_cmd.clone(),
                _ => spec.command.iter().map(|s| (*s).to_owned()).collect(),
            };
            let Some((program, leading_args)) = base_cmd.split_first() else {
                return Err(BackendError::Refused(format!(
                    "scanner {} has an empty command",
                    spec.name
                )));
            };

            let mut argv: Vec<String> = leading_args.to_vec();
            for arg in &scan.args {
                let rewritten = rewrite_arg(
                    arg,
                    spec.input_dir,
                    spec.output_dir,
                    &input_root,
                    &output_root,
                );
                // If an argument points under output_root (e.g. `--output-dir /phishkit/output/<job>`),
                // ensure its parent exists while leaving the target dir itself for the scanner to use.
                if rewritten != *arg
                    && rewritten.starts_with(&output_root.display().to_string())
                    && let Some(parent) = Path::new(&rewritten).parent()
                {
                    std::fs::create_dir_all(parent)?;
                }
                argv.push(rewritten);
            }
            if let Some((flag, url)) = proxy_arg {
                argv.push(flag.to_owned());
                argv.push(url.to_owned());
            }

            let mut command = tokio::process::Command::new(program);
            command
                .args(&argv)
                // Run in the writable per-scan scratch directory so scanners (e.g. SeleniumBase
                // writing `downloaded_files/` or lock files relative to cwd) work on read-only
                // container root filesystems such as AWS Lambda.
                .current_dir(&child_tmp)
                .env("TMPDIR", &child_tmp)
                .env("TEMP", &child_tmp)
                .env("TMP", &child_tmp)
                .env("HOME", &child_tmp)
                // Flush Python stdout line-by-line into the captured pipe so diagnostics survive
                // deadline termination.
                .env("PYTHONUNBUFFERED", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            // SAFETY: setpgid(0, 0) is async-signal-safe and isolates the scanner and any helper
            // processes (Chrome, chromedriver, xvfb) into their own process group so signalling
            // -pid terminates the entire tree.
            unsafe {
                command.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            let mut child = command.spawn()?;
            let pid = child.id().and_then(|id| libc::pid_t::try_from(id).ok());
            tracing::info!(
                scan = scan.id,
                scanner = spec.name,
                pid = ?pid,
                "started local scanner process"
            );

            let Some(stdout_pipe) = child.stdout.take() else {
                return Err(BackendError::Io(std::io::Error::other(
                    "scanner process has no stdout pipe",
                )));
            };
            let Some(stderr_pipe) = child.stderr.take() else {
                return Err(BackendError::Io(std::io::Error::other(
                    "scanner process has no stderr pipe",
                )));
            };

            let limit = spec.max_output_bytes;
            let stdout_path = work.join(STDOUT);
            let stderr_path = work.join(STDERR);
            let out_path_clone = stdout_path.clone();
            let err_path_clone = stderr_path.clone();
            let stdout_task = tokio::spawn(async move {
                capture_stream(stdout_pipe, &out_path_clone, 1, limit).await
            });
            let stderr_task = tokio::spawn(async move {
                capture_stream(stderr_pipe, &err_path_clone, 2, limit).await
            });

            let until_deadline = Duration::from_secs_f64(scan.deadline_seconds.max(0.0));
            let outcome = tokio::select! {
                status = child.wait() => {
                    let status = status?;
                    ScanOutcome::Completed {
                        exit_code: exit_code_of(status),
                    }
                }
                () = tokio::time::sleep(until_deadline) => {
                    tracing::warn!(scan = scan.id, scanner = spec.name, "the scan reached its deadline; stopping process group");
                    signal_group(pid, libc::SIGTERM);
                    let exited = match tokio::time::timeout(spec.stop_grace, child.wait()).await {
                        Ok(Ok(status)) => Some(exit_code_of(status)),
                        _ => {
                            signal_group(pid, libc::SIGKILL);
                            match tokio::time::timeout(KILL_REAP_TIMEOUT, child.wait()).await {
                                Ok(Ok(status)) => Some(exit_code_of(status)),
                                _ => None,
                            }
                        }
                    };
                    ScanOutcome::TimedOut { exit_code: exited }
                }
                () = cancelled.cancelled() => {
                    signal_group(pid, libc::SIGKILL);
                    if let Err(e) = tokio::time::timeout(KILL_REAP_TIMEOUT, child.wait()).await {
                        tracing::warn!(scan = scan.id, "waiting for cancelled scanner process timed out: {e}");
                    }
                    stdout_task.abort();
                    stderr_task.abort();
                    return Ok(ScanExecution {
                        outcome: ScanOutcome::Cancelled,
                        output_tar: None,
                        stdout: None,
                        stderr: None,
                        image_id: self.image_id.clone(),
                    });
                }
                () = stop.cancelled() => {
                    signal_group(pid, libc::SIGKILL);
                    if let Err(e) = tokio::time::timeout(KILL_REAP_TIMEOUT, child.wait()).await {
                        tracing::warn!(scan = scan.id, "waiting for stopped scanner process timed out: {e}");
                    }
                    stdout_task.abort();
                    stderr_task.abort();
                    return Err(BackendError::Refused(
                        "the scanner pool stopped while it ran".to_owned(),
                    ));
                }
            };

            let stdout_bytes = tokio::time::timeout(PIPE_TIMEOUT, stdout_task)
                .await
                .map_err(|_| BackendError::Refused("reading scanner stdout timed out".to_owned()))?
                .map_err(|e| BackendError::Io(std::io::Error::other(e)))??;
            let stderr_bytes = tokio::time::timeout(PIPE_TIMEOUT, stderr_task)
                .await
                .map_err(|_| BackendError::Refused("reading scanner stderr timed out".to_owned()))?
                .map_err(|e| BackendError::Io(std::io::Error::other(e)))??;

            let used = stdout_bytes.saturating_add(stderr_bytes);
            if used > limit {
                return Err(BackendError::TooLarge {
                    what: "scanner logs".to_owned(),
                    limit,
                });
            }
            let output_tar = work.join(OUTPUT_ARCHIVE);
            let tar_bytes = pack_output_dir(&output_root, &output_tar, limit.saturating_sub(used))?;
            match outcome {
                ScanOutcome::TimedOut { exit_code } => {
                    let stdout_tail = read_log_tail(&stdout_path, LOG_TAIL_BYTES);
                    let stderr_tail = read_log_tail(&stderr_path, LOG_TAIL_BYTES);
                    tracing::warn!(
                        scan = scan.id,
                        scanner = spec.name,
                        ?exit_code,
                        stdout_bytes,
                        stderr_bytes,
                        tar_bytes,
                        stdout_tail = %stdout_tail,
                        stderr_tail = %stderr_tail,
                        "local scanner timed out"
                    );
                }
                ScanOutcome::Completed { exit_code } if exit_code != 0 => {
                    let stdout_tail = read_log_tail(&stdout_path, LOG_TAIL_BYTES);
                    let stderr_tail = read_log_tail(&stderr_path, LOG_TAIL_BYTES);
                    tracing::warn!(
                        scan = scan.id,
                        scanner = spec.name,
                        exit_code,
                        stdout_bytes,
                        stderr_bytes,
                        tar_bytes,
                        stdout_tail = %stdout_tail,
                        stderr_tail = %stderr_tail,
                        "local scanner exited non-zero"
                    );
                }
                _ => {}
            }
            tracing::info!(
                scan = scan.id,
                scanner = spec.name,
                stdout_bytes,
                stderr_bytes,
                tar_bytes,
                bytes = used.saturating_add(tar_bytes),
                "packed local scanner output"
            );

            Ok(ScanExecution {
                outcome,
                output_tar: Some(output_tar),
                stdout: Some(stdout_path),
                stderr: Some(stderr_path),
                image_id: self.image_id.clone(),
            })
        })
    }
}

fn read_log_tail(path: &Path, max_bytes: usize) -> String {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return String::new();
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return String::new();
    };
    let start = len.saturating_sub(max_bytes as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(max_bytes.min(len as usize));
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).trim().to_owned()
}

fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        -1
    }
}

fn signal_group(pid: Option<libc::pid_t>, signal: i32) {
    let Some(pid) = pid else { return };
    // SAFETY: kill(-pid, signal) targets the child's process group created via setpgid(0, 0).
    let rc = unsafe { libc::kill(-pid, signal) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            tracing::warn!(
                pid,
                signal,
                "signalling scanner process group failed: {err}"
            );
        }
    }
}

/// Rewrites an argument referencing `input_dir` or `output_dir` so it points inside `input_root`
/// or `output_root`. Any other argument (URLs, flags) is returned unchanged.
pub(crate) fn rewrite_arg(
    arg: &str,
    input_dir: &str,
    output_dir: &str,
    input_root: &Path,
    output_root: &Path,
) -> String {
    if let Some(rewritten) = rewrite_prefix(arg, input_dir, input_root) {
        return rewritten;
    }
    if let Some(rewritten) = rewrite_prefix(arg, output_dir, output_root) {
        return rewritten;
    }
    arg.to_owned()
}

fn rewrite_prefix(arg: &str, virtual_dir: &str, local_root: &Path) -> Option<String> {
    let trimmed = virtual_dir.trim_end_matches('/');
    if arg == trimmed || arg.strip_suffix('/') == Some(trimmed) {
        return Some(local_root.display().to_string());
    }
    let rest = arg.strip_prefix(trimmed)?.strip_prefix('/')?;
    // Refuse path traversal outside the scratch directory.
    if rest.split('/').any(|p| p == ".." || p.contains('\0')) {
        return None;
    }
    Some(local_root.join(rest).display().to_string())
}

/// Reads a child stream up to `limit` bytes and writes it in Docker's 8-byte multiplexed frame
/// format (`[stream, 0, 0, 0, len_be32, payload...]`) so `ace_mod_scanners::read_output` reads
/// Docker, Lambda and Fargate outputs identically.
async fn capture_stream<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    dest: &Path,
    stream_id: u8,
    limit: u64,
) -> Result<u64, BackendError> {
    let mut file = std::fs::File::create(dest)?;
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(BackendError::TooLarge {
                what: if stream_id == 1 {
                    "scanner stdout".to_owned()
                } else {
                    "scanner stderr".to_owned()
                },
                limit,
            });
        }
        let mut header = [0u8; 8];
        header[0] = stream_id;
        header[4..8].copy_from_slice(&(n as u32).to_be_bytes());
        file.write_all(&header)?;
        file.write_all(&buf[..n])?;
    }
    file.flush()?;
    Ok(total)
}

/// Packs regular files under `output_root` into `dest` as a tar rooted at `output/` (matching
/// Docker's `GET /containers/{id}/archive?path=.../output`), skipping symlinks and non-regular
/// files and refusing output past `limit` bytes.
fn pack_output_dir(output_root: &Path, dest: &Path, limit: u64) -> Result<u64, BackendError> {
    let mut builder = tar::Builder::new(std::fs::File::create(dest)?);
    let mut total = 0u64;
    pack_dir_recursive(&mut builder, output_root, output_root, limit, &mut total)?;
    builder.into_inner()?.flush()?;
    Ok(std::fs::metadata(dest)?.len())
}

fn pack_dir_recursive(
    builder: &mut tar::Builder<std::fs::File>,
    root: &Path,
    current: &Path,
    limit: u64,
    total: &mut u64,
) -> Result<(), BackendError> {
    let mut entries: Vec<_> = std::fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            pack_dir_recursive(builder, root, &path, limit, total)?;
        } else if ft.is_file() {
            let meta = std::fs::symlink_metadata(&path)?;
            let size = meta.len();
            *total = total.saturating_add(size);
            if *total > limit {
                return Err(BackendError::TooLarge {
                    what: "the output directory".to_owned(),
                    limit,
                });
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| BackendError::Io(std::io::Error::other(e)))?;
            let tar_path = Path::new("output").join(rel);
            let mut file = std::fs::File::open(&path)?;
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_size(size);
            header.set_mtime(0);
            builder.append_data(&mut header, tar_path, &mut file)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_arg_maps_input_and_output_dirs_without_touching_urls_or_traversal() {
        let inp = Path::new("/tmp/work/input");
        let out = Path::new("/tmp/work/output");
        assert_eq!(
            rewrite_arg(
                "/phishkit/input/job1/page.html",
                "/phishkit/input",
                "/phishkit/output",
                inp,
                out
            ),
            "/tmp/work/input/job1/page.html"
        );
        assert_eq!(
            rewrite_arg(
                "/phishkit/output/job1",
                "/phishkit/input",
                "/phishkit/output",
                inp,
                out
            ),
            "/tmp/work/output/job1"
        );
        assert_eq!(
            rewrite_arg(
                "https://lure.example/login",
                "/phishkit/input",
                "/phishkit/output",
                inp,
                out
            ),
            "https://lure.example/login"
        );
        // Path traversal is NOT rewritten into the scratch directory.
        assert_eq!(
            rewrite_arg(
                "/phishkit/input/../etc/passwd",
                "/phishkit/input",
                "/phishkit/output",
                inp,
                out
            ),
            "/phishkit/input/../etc/passwd"
        );
    }

    #[test]
    fn from_lookup_parses_json_and_whitespace_commands() {
        let b1 = LocalProcessBackend::from_lookup(&|k| match k {
            SCANNER_COMMAND_VAR => Some(r#"["/bin/sh","-c","echo hi"]"#.to_owned()),
            SCANNER_IMAGE_ID_VAR => Some("sha256:abc".to_owned()),
            SCANNER_TMP_DIR_VAR => Some("/tmp/scan".to_owned()),
            _ => None,
        });
        assert_eq!(
            b1.command_override,
            Some(vec!["/bin/sh".into(), "-c".into(), "echo hi".into()])
        );
        assert_eq!(b1.image_id.as_deref(), Some("sha256:abc"));
        assert_eq!(b1.wipe_tmp_dir, Some(PathBuf::from("/tmp/scan")));

        let b2 = LocalProcessBackend::from_lookup(&|k| match k {
            SCANNER_COMMAND_VAR => Some("/opt/venv/bin/python /opt/app/scanner.py".to_owned()),
            _ => None,
        });
        assert_eq!(
            b2.command_override,
            Some(vec![
                "/opt/venv/bin/python".into(),
                "/opt/app/scanner.py".into()
            ])
        );
    }

    #[tokio::test]
    async fn execute_runs_in_writable_tmp_cwd_with_unbuffered_python() {
        let dir = tempfile::tempdir().expect("tempdir");
        let work = dir.path();
        let backend = LocalProcessBackend::new().with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            r#"printf '%s\n%s\n' "$(pwd)" "$PYTHONUNBUFFERED" > "$1/env.txt""#.into(),
            "sh".into(),
        ]);
        let scan = LeasedScan {
            id: 1,
            scanner: "phishkit".into(),
            args: vec!["/phishkit/output".into()],
            inputs: vec![],
            timeout_seconds: 10,
            deadline_seconds: 10.0,
            lease_seconds: 30.0,
            proxy: false,
        };
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let exec = backend
            .execute(
                &ace_sdk::scanners::PHISHKIT,
                &scan,
                &[],
                None,
                work,
                &cancel,
                &stop,
            )
            .await
            .expect("execute");
        assert!(matches!(
            exec.outcome,
            ScanOutcome::Completed { exit_code: 0 }
        ));
        let recorded = std::fs::read_to_string(work.join("output/env.txt")).expect("read env.txt");
        let mut lines = recorded.lines();
        let cwd = PathBuf::from(lines.next().expect("cwd line"))
            .canonicalize()
            .expect("canonical cwd");
        let expected_cwd = work.join("tmp").canonicalize().expect("canonical tmp");
        assert_eq!(cwd, expected_cwd);
        assert_eq!(lines.next(), Some("1"));
    }

    #[tokio::test]
    async fn failed_scan_logs_stdout_and_stderr_tails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let work = dir.path();
        let backend = LocalProcessBackend::new().with_command(vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo 'step-before-failure'; echo 'stderr-warning' >&2; exit 2".into(),
        ]);
        let scan = LeasedScan {
            id: 42,
            scanner: "phishkit".into(),
            args: vec![],
            inputs: vec![],
            timeout_seconds: 10,
            deadline_seconds: 10.0,
            lease_seconds: 30.0,
            proxy: false,
        };
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let logs = ace_testkit::LogCapture::this_thread();
        let exec = backend
            .execute(
                &ace_sdk::scanners::PHISHKIT,
                &scan,
                &[],
                None,
                work,
                &cancel,
                &stop,
            )
            .await
            .expect("execute");
        let captured = logs.text();
        assert!(matches!(
            exec.outcome,
            ScanOutcome::Completed { exit_code: 2 }
        ));
        assert!(
            captured.contains("local scanner exited non-zero")
                && captured.contains("scan=42")
                && captured.contains("scanner=\"phishkit\"")
                && captured.contains("step-before-failure")
                && captured.contains("stderr-warning"),
            "{captured}"
        );
    }
}
