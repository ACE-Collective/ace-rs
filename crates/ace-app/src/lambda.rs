//! AWS Lambda container-image handler entry points for pools, YARA, scanners, remediation actions
//! and GUI/RTR commands (PLAN.md 8.9, 0007 *Where things run*).
//!
//! Each pool binary enters its Lambda loop automatically when `AWS_LAMBDA_RUNTIME_API` is set
//! (unless started as a child `task`, `tool`, or `command` process), or explicitly via
//! `<pool-binary> lambda [mode]`:
//!
//! - `ace-parsers`: `parsers` (default, ~10 tasks/batch in fresh child processes under
//!   `ContainmentMode::Lambda`), `yara` (loads the compiled ruleset from S3 or the core at cold
//!   start into `ACE_RS_RULESET_DIR`, keeping it across warm invocations while wiping task scratch),
//!   and `commands` (1 GUI/RTR command per invocation under `ContainmentMode::Lambda`).
//! - `ace-sandbox`: `sandbox` (1 sandbox-tool task per invocation under `ContainmentMode::Lambda`,
//!   running tools via `execute_keeping_lambda`).
//! - `ace-lookups`: `lookups` (default, ~10 concurrent tasks/batch in one process) and `actions`
//!   (1 remediation action, probe, or file collection per invocation).
//! - `ace-scanners`: `phishkit` (1 scan per invocation via `LocalProcessBackend`, no Docker socket).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ace_pool::ContainmentMode;
use ace_pool::client::LeaseClient;
use ace_pool::commands::CommandConfig;
use ace_pool::lambda::{
    ActionLambdaHandler, LAMBDA_RUNTIME_API_VAR, LambdaRuntimeClient, LookupLambdaHandler,
    ParserLambdaHandler, PreBatchHook, ScannerLambdaHandler, run_sqs_loop,
};
use ace_pool::modules::ModulesHandle;
use ace_pool::rulesets::RulesetWatcher;
use ace_pool::scanners::local::SCANNER_TMP_DIR_VAR;
use ace_pool::scanners::{LocalProcessBackend, ScannerPoolConfig};
use ace_pool::supervisor::SupervisorConfig;

use crate::pools;
use crate::{LookupPool, ParserPool, Rulesets, ScannerPool};

/// Optional environment variable selecting the Lambda handler role when one pool binary serves
/// multiple Lambda functions (e.g. `parsers` / `yara` / `commands`, or `lookups` / `actions`).
pub const LAMBDA_MODE_VAR: &str = "ACE_RS_LAMBDA_MODE";
/// Optional `s3://bucket/key` URI for loading the compiled YARA ruleset directly from S3 at cold
/// start (falls back to `RulesetWatcher` against `/api/worker/v1/ruleset/current` when unset).
pub const RULESET_S3_VAR: &str = "ACE_RS_RULESET_S3";
/// Scratch directory wiped unconditionally after each parser/sandbox/YARA task (defaults to
/// `/tmp`, or `/tmp/ace-rs-task-tmp` for YARA so cached rulesets survive warm reuse).
pub const TASK_TMP_DIR_VAR: &str = "ACE_RS_TASK_TMP_DIR";

/// True when the process was launched by AWS Lambda (`AWS_LAMBDA_RUNTIME_API` is non-empty).
pub fn is_lambda_env() -> bool {
    std::env::var(LAMBDA_RUNTIME_API_VAR)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// Builds a `LeaseClient` for Lambda, optionally allowing an empty `ACE_RS_POOL_TOKEN` (for parser
/// and sandbox Lambdas whose SQS messages carry per-task `report_token`s, PLAN.md 8.7).
fn lambda_client(allow_empty_token: bool) -> Result<LeaseClient, String> {
    let base = std::env::var("ACE_RS_API_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "ACE_RS_API_URL isn't set".to_owned())?;
    let token = std::env::var("ACE_RS_POOL_TOKEN").ok().unwrap_or_default();
    if !allow_empty_token && token.trim().is_empty() {
        return Err("ACE_RS_POOL_TOKEN isn't set".to_owned());
    }
    LeaseClient::new(&base, &token, &pools::worker_name()).map_err(|e| e.to_string())
}

/// Reports a fatal cold-start error to `/init/error` when a Runtime API client is available.
fn report_init_error(runtime: Option<&LambdaRuntimeClient>, err: &str) -> ExitCode {
    eprintln!("Lambda init failed: {err}");
    if let Some(runtime) = runtime {
        let rt_clone = runtime.clone();
        let msg = err.to_owned();
        let _ = pools::with_runtime(async move {
            if let Err(e) = rt_clone.post_init_error("InitError", &msg).await {
                eprintln!("posting Lambda /init/error failed: {e}");
            }
            ExitCode::from(2)
        });
    }
    ExitCode::from(2)
}

fn resolved_mode(explicit: Option<&str>, default: &str) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var(LAMBDA_MODE_VAR)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| default.to_owned())
}

/// Loads a YARA ruleset at cold start either directly from `ACE_RS_RULESET_S3` (`s3://bucket/key`)
/// or through `RulesetWatcher` against `/api/worker/v1/ruleset/current`, and returns an optional
/// throttled pre-batch refresh hook for warm invocations.
async fn init_yara_ruleset(
    client: &LeaseClient,
    rulesets: Rulesets,
    dir: &Path,
) -> Result<Option<PreBatchHook>, String> {
    let check: ace_pool::rulesets::Check = Arc::new(rulesets.check);
    let prepare: ace_pool::rulesets::Prepare = Arc::new(rulesets.prepare);

    if let Some(uri) = std::env::var(RULESET_S3_VAR)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        let parsed = ace_store::s3_config::S3Uri::parse_object(&uri)
            .map_err(|e| format!("{RULESET_S3_VAR}: {e}"))?;
        let settings =
            ace_store::s3_config::S3ConfigSettings::from_env().map_err(|e| e.to_string())?;
        let s3 = ace_store::s3_config::S3ConfigClient::new(&settings)
            .await
            .map_err(|e| e.to_string())?;
        let obj = s3
            .fetch_object(&parsed, 256 << 20)
            .await
            .map_err(|e| format!("reading YARA ruleset from {uri}: {e}"))?;
        let raw_commit = obj
            .version
            .version_id
            .as_deref()
            .or(obj.version.etag.as_deref())
            .unwrap_or("s3");
        let commit: String = raw_commit
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(64)
            .collect();
        let commit = if commit.is_empty() {
            "s3".to_owned()
        } else {
            commit
        };
        ace_pool::rulesets::publish_bytes(dir, &commit, &obj.bytes, check, Some(prepare))
            .await
            .map_err(|e| format!("loading YARA ruleset from {uri}: {e}"))?;
        return Ok(None);
    }

    let poll = Duration::from_secs(pools::number("ACE_RS_RULESET_POLL_SECONDS", 60) as u64);
    let watcher = Arc::new(
        RulesetWatcher::new(client.clone(), dir, check)
            .prepare(prepare)
            .every(poll),
    );
    match watcher.refresh().await {
        Ok(Some(_)) => {}
        Ok(None) => {
            tracing::warn!(
                "no compiled YARA ruleset is published on the core yet; will check before each batch"
            );
        }
        Err(e) => return Err(format!("loading initial YARA ruleset from core: {e}")),
    }

    let last_checked = Arc::new(Mutex::new(Instant::now()));
    let hook: PreBatchHook = Arc::new(move || {
        let watcher = watcher.clone();
        let last_checked = last_checked.clone();
        Box::pin(async move {
            let due = {
                let guard = last_checked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.elapsed() >= poll
            };
            if !due
                && ace_sdk::generation::current(watcher.dir())
                    .ok()
                    .flatten()
                    .is_some()
            {
                return Ok(());
            }
            match watcher.refresh().await {
                Ok(Some(_)) => {
                    let mut guard = last_checked
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = Instant::now();
                    Ok(())
                }
                Ok(None) => Err("core has not published a YARA ruleset yet".to_owned()),
                Err(e) => {
                    if ace_sdk::generation::current(watcher.dir())
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        tracing::warn!(
                            "refreshing YARA ruleset failed; keeping cached ruleset: {e}"
                        );
                        let mut guard = last_checked
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *guard = Instant::now();
                        Ok(())
                    } else {
                        Err(format!("loading YARA ruleset failed: {e}"))
                    }
                }
            }
        })
    });
    Ok(Some(hook))
}

/// Lambda entry point for parser, sandbox-tool, YARA, and GUI/RTR command pools (PLAN.md 8.9).
pub fn parser_lambda_main(pool: &ParserPool, explicit_mode: Option<&str>) -> ExitCode {
    let default_mode = if !pool.tools.is_empty() {
        "sandbox"
    } else {
        "parsers"
    };
    let mode = resolved_mode(explicit_mode, default_mode);
    let mut telemetry = ace_pool::telemetry::init(&format!("ace-rs-{mode}-lambda"), "info");
    let runtime = match LambdaRuntimeClient::from_env() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Lambda Runtime API config failed: {e}");
            return ExitCode::from(2);
        }
    };
    if !matches!(mode.as_str(), "parsers" | "sandbox" | "yara" | "commands") {
        return report_init_error(
            Some(&runtime),
            &format!(
                "unknown parser Lambda mode {mode:?}; expected parsers, sandbox, yara or commands"
            ),
        );
    }

    if mode == "commands" {
        if !pool.commands {
            return report_init_error(
                Some(&runtime),
                &format!("pool {} does not host GUI/RTR commands", pool.name),
            );
        }
        let client = match lambda_client(false) {
            Ok(c) => c,
            Err(e) => return report_init_error(Some(&runtime), &e),
        };
        let program = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => return report_init_error(Some(&runtime), &format!("current_exe: {e}")),
        };
        if let Err(e) = telemetry.start_export() {
            eprintln!("no span export: {e}");
        }
        let mut cmd_config = CommandConfig::new(program, vec!["command".to_owned()], None);
        cmd_config.containment = ContainmentMode::Lambda;
        cmd_config.concurrency = 1;
        let handler =
            ActionLambdaHandler::new(client, Arc::new(ace_pool::actions::Handlers::new()))
                .with_commands(cmd_config);
        return pools::with_runtime(async move {
            let stop = pools::stop_on_signal();
            let stats = run_sqs_loop(&runtime, &handler, stop, None).await;
            tracing::info!(
                invocations = stats.invocations,
                records = stats.records,
                failures = stats.failures,
                "command Lambda stopped"
            );
            ExitCode::SUCCESS
        });
    }

    let is_yara = mode == "yara";
    let overlay_at = pools::overlay_path();
    let ruleset_dir = if is_yara || pool.rulesets.is_some() {
        let dir = PathBuf::from(pools::var("ACE_RS_RULESET_DIR", "/tmp/ace-rs-rulesets"));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return report_init_error(
                Some(&runtime),
                &format!("ruleset directory {}: {e}", dir.display()),
            );
        }
        Some(dir)
    } else {
        None
    };
    let with_rulesets = match (pool.rulesets, ruleset_dir.as_deref()) {
        (Some(r), Some(dir)) => Some((r, dir)),
        _ => None,
    };

    let loaded = match pools::overlay(overlay_at.as_deref()).and_then(|mut ov| {
        let _mirrored = crate::s3_config::materialize_overlay_s3_files_from_env(
            &mut ov,
            &crate::s3_config::mirror_dir(),
        )?;
        Ok(ov)
    }) {
        Ok(ov) => ov,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    let modules = match pools::parser_modules(
        pool,
        &loaded,
        with_rulesets,
        &ace_pool::secrets::process_env,
    ) {
        Ok(m) => m,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    let tools = match ace_pool::tools::ToolTable::resolve(&pool.tools) {
        Ok(t) => Arc::new(t),
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    let program = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return report_init_error(Some(&runtime), &format!("current_exe: {e}")),
    };
    let mut task_args = vec!["task".to_owned()];
    if let Some(path) = &overlay_at
        && !path.to_str().is_some_and(ace_store::s3_config::is_s3_uri)
    {
        task_args.extend(["--overlay".to_owned(), path.display().to_string()]);
    }
    // Parsers and sandbox Lambdas may run without ACE_RS_POOL_TOKEN when SQS messages carry
    // per-task dispatch tokens; YARA loading rulesets from /ruleset/current needs a pool token
    // unless ACE_RS_RULESET_S3 is set.
    let allow_empty_token = !is_yara
        || std::env::var(RULESET_S3_VAR)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
    let client = match lambda_client(allow_empty_token) {
        Ok(c) => c,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }

    let handle = ModulesHandle::new(modules);
    let cache_probes = Arc::new(ace_pool::cache::probe_modules(&handle.now(), &pool.tools));
    // Keep YARA's cached ruleset in `/tmp/ace-rs-rulesets` out of the wiped task scratch dir.
    let default_tmp = if is_yara || pool.rulesets.is_some() {
        "/tmp/ace-rs-task-tmp"
    } else {
        "/tmp"
    };
    let tmp_dir = PathBuf::from(pools::var(TASK_TMP_DIR_VAR, default_tmp));
    let config = SupervisorConfig {
        program,
        args: task_args,
        user: None,
        concurrency: 1,
        read_paths: Vec::new(),
        tools,
        tool_args: Vec::new(),
        cache_probes,
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(tmp_dir),
    };
    let yara_init = if is_yara {
        match (pool.rulesets, ruleset_dir) {
            (Some(r), Some(dir)) => Some((r, dir)),
            _ => {
                return report_init_error(
                    Some(&runtime),
                    &format!("pool {} has no YARA rulesets configured", pool.name),
                );
            }
        }
    } else {
        None
    };

    pools::with_runtime(async move {
        let mut handler = ParserLambdaHandler::new(client.clone(), handle, config);
        if let Some((rulesets, dir)) = yara_init {
            match init_yara_ruleset(&client, rulesets, &dir).await {
                Ok(Some(hook)) => handler = handler.with_pre_batch(hook),
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("YARA Lambda init failed: {e}");
                    if let Err(post_err) = runtime.post_init_error("InitError", &e).await {
                        tracing::error!("posting /init/error failed: {post_err}");
                    }
                    return ExitCode::from(2);
                }
            }
        }
        let stop = pools::stop_on_signal();
        let stats = run_sqs_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            mode = %mode,
            invocations = stats.invocations,
            records = stats.records,
            failures = stats.failures,
            "parser Lambda stopped"
        );
        ExitCode::SUCCESS
    })
}

/// Lambda entry point for lookup and remediation-action pools (PLAN.md 8.9).
pub fn lookup_lambda_main(pool: &LookupPool, explicit_mode: Option<&str>) -> ExitCode {
    let mode = resolved_mode(explicit_mode, "lookups");
    let mut telemetry = ace_pool::telemetry::init(&format!("ace-rs-{mode}-lambda"), "info");
    let runtime = match LambdaRuntimeClient::from_env() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Lambda Runtime API config failed: {e}");
            return ExitCode::from(2);
        }
    };
    if !matches!(mode.as_str(), "lookups" | "actions") {
        return report_init_error(
            Some(&runtime),
            &format!("unknown lookup Lambda mode {mode:?}; expected lookups or actions"),
        );
    }
    let client = match lambda_client(false) {
        Ok(c) => c,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    let loaded = match pools::overlay(pools::overlay_path().as_deref()).and_then(|mut ov| {
        let _mirrored = crate::s3_config::materialize_overlay_s3_files_from_env(
            &mut ov,
            &crate::s3_config::mirror_dir(),
        )?;
        Ok(ov)
    }) {
        Ok(ov) => ov,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };

    if mode == "actions" {
        let handlers = match pools::handlers(pool, &loaded, &ace_pool::secrets::process_env) {
            Ok(h) => Arc::new(h),
            Err(e) => return report_init_error(Some(&runtime), &e),
        };
        if let Err(e) = telemetry.start_export() {
            eprintln!("no span export: {e}");
        }
        let handler = ActionLambdaHandler::new(client, handlers);
        return pools::with_runtime(async move {
            let stop = pools::stop_on_signal();
            let stats = run_sqs_loop(&runtime, &handler, stop, None).await;
            tracing::info!(
                invocations = stats.invocations,
                records = stats.records,
                failures = stats.failures,
                "action Lambda stopped"
            );
            ExitCode::SUCCESS
        });
    }

    let modules = match pools::components(&pool.registry, &loaded, None)
        .map_err(|e| e.to_string())
        .and_then(|components| {
            let secrets = ace_pool::secrets::resolve_components(
                &pool.name,
                &components,
                &loaded,
                &ace_pool::secrets::process_env,
            );
            pool.registry
                .build(&components, &secrets)
                .map_err(|e| e.to_string())
        }) {
        Ok(m) => ModulesHandle::new(m),
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let concurrency = pools::number("ACE_RS_CONCURRENCY", 10);
    let handler = LookupLambdaHandler::new(client, modules, concurrency);
    pools::with_runtime(async move {
        let stop = pools::stop_on_signal();
        let stats = run_sqs_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            invocations = stats.invocations,
            records = stats.records,
            failures = stats.failures,
            "lookup Lambda stopped"
        );
        ExitCode::SUCCESS
    })
}

/// Lambda entry point for the Docker-free `phishkit` scanner function (PLAN.md 8.8 & 8.9).
pub fn scanner_lambda_main(pool: &ScannerPool) -> ExitCode {
    let mut telemetry = ace_pool::telemetry::init(&format!("ace-rs-{}-lambda", pool.name), "info");
    let runtime = match LambdaRuntimeClient::from_env() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Lambda Runtime API config failed: {e}");
            return ExitCode::from(2);
        }
    };
    let client = match lambda_client(false) {
        Ok(c) => c,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let config = ScannerPoolConfig::new(
        &pools::var("ACE_RS_STACK", "ace-rs"),
        host.trim(),
        &pool.scanners,
        &|name| std::env::var(name).ok(),
    );
    let mut backend = LocalProcessBackend::from_env();
    if std::env::var(SCANNER_TMP_DIR_VAR)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .is_none()
    {
        backend = backend.with_wipe_tmp_dir("/tmp");
    }
    let handler = ScannerLambdaHandler::new(client, Arc::new(backend), config);
    pools::with_runtime(async move {
        let stop = pools::stop_on_signal();
        let stats = run_sqs_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            invocations = stats.invocations,
            records = stats.records,
            failures = stats.failures,
            "scanner Lambda stopped"
        );
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_mode_prefers_explicit_arg_over_default() {
        assert_eq!(resolved_mode(Some("yara"), "parsers"), "yara");
        assert_eq!(resolved_mode(Some("  actions "), "lookups"), "actions");
    }
}
