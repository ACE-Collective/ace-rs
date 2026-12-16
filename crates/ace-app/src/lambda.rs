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

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ace_pool::ContainmentMode;
use ace_pool::client::LeaseClient;
use ace_pool::commands::CommandConfig;
use ace_pool::lambda::{
    ActionLambdaHandler, Invocation, LAMBDA_RUNTIME_API_VAR, LambdaHandler, LambdaHandlerError,
    LambdaRuntimeClient, LookupLambdaHandler, ParserLambdaHandler, PreBatchHook,
    ScannerLambdaHandler, run_lambda_loop, run_sqs_loop,
};
use ace_pool::modules::ModulesHandle;
use ace_pool::rulesets::RulesetWatcher;
use ace_pool::scanners::local::SCANNER_TMP_DIR_VAR;
use ace_pool::scanners::{LocalProcessBackend, ScannerPoolConfig};
use ace_pool::supervisor::SupervisorConfig;
use anyhow::Context as _;
use clap::Subcommand;
use tokio_util::sync::CancellationToken;

use crate::collector::{CollectorLambdaHandler, CollectorTrigger};
use crate::pools;
use crate::{App, LookupPool, ParserPool, Rulesets, ScannerPool};

/// Default small Postgres connection pool cap for collector, hunter and scheduler Lambdas
/// (PLAN.md 8.10, 0007 Q31; overridable with `ACE_RS_DATABASE_MAX_CONNECTIONS`).
pub const LAMBDA_DB_MAX_CONNECTIONS: u32 = 2;

/// Optional environment variable selecting the Lambda handler role when one pool binary serves
/// multiple Lambda functions (e.g. `parsers` / `yara` / `commands`, or `lookups` / `actions`).
pub const LAMBDA_MODE_VAR: &str = "ACE_RS_LAMBDA_MODE";
/// Optional `s3://bucket/key` URI for loading the compiled YARA ruleset directly from S3 at cold
/// start (falls back to `RulesetWatcher` against `/api/worker/v1/ruleset/current` when unset).
pub const RULESET_S3_VAR: &str = "ACE_RS_RULESET_S3";
/// Scratch directory wiped unconditionally after each parser/sandbox/YARA task (defaults to
/// `/tmp`, or `/tmp/ace-rs-task-tmp` for YARA so cached rulesets survive warm reuse).
pub const TASK_TMP_DIR_VAR: &str = "ACE_RS_TASK_TMP_DIR";

/// Optional secret reference (`aws-secret:<name>`, `file:<path>`, `env:<VAR>`) resolving the
/// pool's lease API bearer token at cold start without storing a plaintext secret in Lambda
/// environment variables (PLAN.md 8.12). Falls back to `ACE_RS_POOL_TOKEN` when unset.
pub const POOL_TOKEN_SECRET_VAR: &str = "ACE_RS_POOL_TOKEN_SECRET";

/// Optional number of concurrent Lambda runtime loops inside one container (defaults to 1,
/// matching AWS Lambda's single-invocation microVM; set higher in local Compose so `parsers` and
/// `sandbox` process parallel batches cleanly with isolated per-worker scratch directories).
pub const LAMBDA_WORKERS_VAR: &str = "ACE_RS_LAMBDA_WORKERS";

const LAMBDA_HEARTBEAT_PATH: &str = "/tmp/ace-rs-health";
const LAMBDA_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Writes `/tmp/ace-rs-health` immediately and every 5 seconds until `stop`, matching the
/// Docker Compose pool healthcheck.
fn spawn_health_heartbeat(stop: CancellationToken) -> tokio::task::JoinHandle<()> {
    let touch = || {
        if let Err(e) = std::fs::write(LAMBDA_HEARTBEAT_PATH, b"ok\n") {
            tracing::debug!("writing {LAMBDA_HEARTBEAT_PATH} failed: {e}");
        }
    };
    touch();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(LAMBDA_HEARTBEAT_INTERVAL) => touch(),
            }
        }
    })
}

/// True when the process was launched by AWS Lambda (`AWS_LAMBDA_RUNTIME_API` is non-empty).
pub fn is_lambda_env() -> bool {
    std::env::var(LAMBDA_RUNTIME_API_VAR)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

/// Resolves the Lambda pool bearer token from `ACE_RS_POOL_TOKEN_SECRET` (`aws-secret:`, `file:`,
/// or `env:` via [`ace_pool::secrets::resolve_source`]) or `ACE_RS_POOL_TOKEN`.
fn resolve_pool_token(
    allow_empty_token: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let token = if let Some(raw_source) = env(POOL_TOKEN_SECRET_VAR)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    {
        let source = ace_sdk::SecretSource::try_from(raw_source)
            .map_err(|e| format!("{POOL_TOKEN_SECRET_VAR}: {e}"))?;
        ace_pool::secrets::resolve_source(&source, env)
            .map_err(|e| format!("{POOL_TOKEN_SECRET_VAR}: {e:#}"))?
            .expose()
            .trim()
            .to_owned()
    } else {
        env("ACE_RS_POOL_TOKEN").unwrap_or_default()
    };
    if !allow_empty_token && token.trim().is_empty() {
        return Err(format!(
            "neither {POOL_TOKEN_SECRET_VAR} nor ACE_RS_POOL_TOKEN is set"
        ));
    }
    Ok(token)
}

/// Builds a `LeaseClient` for Lambda, optionally allowing an empty `ACE_RS_POOL_TOKEN` (for parser
/// and sandbox Lambdas whose SQS messages carry per-task `report_token`s, PLAN.md 8.7).
fn lambda_client(allow_empty_token: bool) -> Result<LeaseClient, String> {
    let base = std::env::var("ACE_RS_API_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "ACE_RS_API_URL isn't set".to_owned())?;
    let token = resolve_pool_token(allow_empty_token, &|k| std::env::var(k).ok())?;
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

/// Whether a parser Lambda needs to fetch and sync a YARA ruleset, and whether it may start
/// without a pool bearer token (relying on per-task SQS dispatch tokens instead).
///
/// - `mode == "yara"` always loads a ruleset (from `ACE_RS_RULESET_S3` or `/ruleset/current`).
/// - `mode == "parsers"` with YARA registered only loads a ruleset when a source is configured
///   (`ACE_RS_RULESET_S3` or a pool token for `/ruleset/current`, as in local Compose). On AWS,
///   isolated `parsers` Lambdas have neither because YARA runs in its own `yara` Lambda.
fn parser_ruleset_policy(
    is_yara: bool,
    has_rulesets: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> (bool, bool) {
    let has_non_empty = |k: &str| env(k).is_some_and(|v| !v.trim().is_empty());
    let has_ruleset_s3 = has_non_empty(RULESET_S3_VAR);
    let has_pool_token = has_non_empty(POOL_TOKEN_SECRET_VAR) || has_non_empty("ACE_RS_POOL_TOKEN");
    let needs_ruleset = is_yara || (has_rulesets && (has_ruleset_s3 || has_pool_token));
    let allow_empty_token = !needs_ruleset || has_ruleset_s3;
    (needs_ruleset, allow_empty_token)
}

/// Loads a YARA ruleset at cold start either directly from `ACE_RS_RULESET_S3` (`s3://bucket/key`)
/// or through `RulesetWatcher` against `/api/worker/v1/ruleset/current`, and returns an optional
/// throttled pre-batch refresh hook for warm invocations.
async fn init_yara_ruleset(
    client: &LeaseClient,
    rulesets: Rulesets,
    dir: &Path,
    stop: CancellationToken,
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
        tracing::info!(uri = %uri, "the first ruleset loaded");
        return Ok(None);
    }

    let poll = Duration::from_secs(pools::number("ACE_RS_RULESET_POLL_SECONDS", 60) as u64);
    let watcher = Arc::new(
        RulesetWatcher::new(client.clone(), dir, check)
            .prepare(prepare)
            .every(poll),
    );
    let loaded_first = Arc::new(std::sync::atomic::AtomicBool::new(false));
    match watcher.refresh().await {
        Ok(Some(_)) => {
            loaded_first.store(true, std::sync::atomic::Ordering::Release);
            tracing::info!("the first ruleset loaded");
        }
        Ok(None) => {
            tracing::warn!(
                "no compiled YARA ruleset is published on the core yet; polling until ready"
            );
        }
        Err(e) => return Err(format!("loading initial YARA ruleset from core: {e}")),
    }

    let bg_watcher = watcher.clone();
    let bg_loaded = loaded_first.clone();
    tokio::spawn(async move {
        loop {
            let delay = if bg_loaded.load(std::sync::atomic::Ordering::Acquire) {
                poll
            } else {
                poll.min(Duration::from_secs(2))
            };
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(delay) => {}
            }
            match bg_watcher.refresh().await {
                Ok(Some(_)) => {
                    if !bg_loaded.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        tracing::info!("the first ruleset loaded");
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!("polling YARA ruleset failed: {e:#}");
                }
            }
        }
    });

    let last_checked = Arc::new(Mutex::new(Instant::now()));
    let hook: PreBatchHook = Arc::new(move || {
        let watcher = watcher.clone();
        let last_checked = last_checked.clone();
        let loaded_first = loaded_first.clone();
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
                    if !loaded_first.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        tracing::info!("the first ruleset loaded");
                    }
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
            let _hb = spawn_health_heartbeat(stop.clone());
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
    let (needs_ruleset, allow_empty_token) =
        parser_ruleset_policy(is_yara, pool.rulesets.is_some(), &|k| std::env::var(k).ok());
    let client = match lambda_client(allow_empty_token) {
        Ok(c) => c,
        Err(e) => return report_init_error(Some(&runtime), &e),
    };
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }

    let handle = ModulesHandle::new(modules);
    let cache_probes = Arc::new(ace_pool::cache::probe_modules(&handle.now(), &pool.tools));
    let workers = pools::number(LAMBDA_WORKERS_VAR, 1).max(1);
    // Keep YARA's cached ruleset in `/tmp/ace-rs-rulesets` and `/tmp/ace-rs-health` out of the
    // wiped task scratch dir.
    let default_tmp = if needs_ruleset || workers > 1 {
        "/tmp/ace-rs-task-tmp"
    } else {
        "/tmp"
    };
    let base_tmp_dir = PathBuf::from(pools::var(TASK_TMP_DIR_VAR, default_tmp));
    let base_config = SupervisorConfig {
        program,
        args: task_args,
        user: None,
        concurrency: 1,
        read_paths: Vec::new(),
        tools,
        tool_args: Vec::new(),
        cache_probes,
        containment: ContainmentMode::Lambda,
        tmp_dir: Some(base_tmp_dir.clone()),
    };
    let yara_init = if needs_ruleset {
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
        let stop = pools::stop_on_signal();
        let pre_batch = if let Some((rulesets, dir)) = yara_init {
            match init_yara_ruleset(&client, rulesets, &dir, stop.clone()).await {
                Ok(hook) => hook,
                Err(e) => {
                    tracing::error!("YARA Lambda init failed: {e}");
                    if let Err(post_err) = runtime.post_init_error("InitError", &e).await {
                        tracing::error!("posting /init/error failed: {post_err}");
                    }
                    return ExitCode::from(2);
                }
            }
        } else {
            None
        };
        let _hb = spawn_health_heartbeat(stop.clone());
        let mut loops = tokio::task::JoinSet::new();
        for idx in 0..workers {
            let mut cfg = base_config.clone();
            if workers > 1 {
                cfg.tmp_dir = Some(base_tmp_dir.join(format!("worker-{idx}")));
            }
            let mut handler = ParserLambdaHandler::new(client.clone(), handle.clone(), cfg);
            if let Some(hook) = pre_batch.clone() {
                handler = handler.with_pre_batch(hook);
            }
            let rt = runtime.clone();
            let s = stop.clone();
            loops.spawn(async move { run_sqs_loop(&rt, &handler, s, None).await });
        }
        let mut total = ace_pool::lambda::LambdaLoopStats::default();
        // Bounded by `stop` (SIGINT/SIGTERM cancels every `run_sqs_loop` and exits cleanly).
        while let Some(res) = loops.join_next().await {
            if let Ok(stats) = res {
                total.invocations += stats.invocations;
                total.records += stats.records;
                total.failures += stats.failures;
                total.runtime_errors += stats.runtime_errors;
            }
        }
        tracing::info!(
            mode = %mode,
            workers,
            invocations = total.invocations,
            records = total.records,
            failures = total.failures,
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
            let _hb = spawn_health_heartbeat(stop.clone());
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
        let _hb = spawn_health_heartbeat(stop.clone());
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
        let _hb = spawn_health_heartbeat(stop.clone());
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

/// `ace lambda ...` subcommands for collectors, hunts and the scheduler tick (PLAN.md 8.10).
#[derive(Subcommand)]
pub enum LambdaCommand {
    /// Run a collector as an AWS Lambda handler (EventBridge pass or SQS event source mapping).
    Collect {
        /// The collector, as the binary names it.
        name: String,
        /// Trigger mode: `auto` (detect SQS `"Records"`), `schedule` (one bounded pass), or `sqs`
        /// (SQS partial batch returning `batchItemFailures`, e.g. for an email collector).
        #[arg(long, value_enum, default_value_t = CollectorTrigger::Auto)]
        trigger: CollectorTrigger,
    },
    /// Run one hunter pass per Lambda invocation (EventBridge schedule).
    Hunter,
    /// Run one scheduler tick per Lambda invocation (EventBridge once-a-minute rule: claims due
    /// `scheduler.tasks` rows and releases expired `run_after` delays).
    Scheduler,
    /// Run the local AWS stand-in bridge (TLS proxy to AWS Emulator + SQS-to-Lambda Runtime API
    /// stand-in with `ReportBatchItemFailures` and EventBridge ticks, PLAN.md 8.11).
    Bridge(Box<crate::lambda_bridge::BridgeArgs>),
}

/// Dispatches `ace lambda <subcommand>`.
pub fn run_cli_lambda(
    app: &App,
    command: LambdaCommand,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> anyhow::Result<ExitCode> {
    match command {
        LambdaCommand::Collect { name, trigger } => {
            collector_lambda_main(app, &name, trigger, telemetry)
        }
        LambdaCommand::Hunter => hunter_lambda_main(app, telemetry),
        LambdaCommand::Scheduler => scheduler_lambda_main(app, telemetry),
        LambdaCommand::Bridge(args) => crate::lambda_bridge::run(*args, telemetry),
    }
}

/// AWS Lambda handler for the scheduler tick (PLAN.md 8.10): runs `Scheduler::tick_once` on each
/// EventBridge invocation, claiming due tasks from `scheduler.tasks` (with schedules from the site
/// overlay) and releasing expired/due `run_after` delays.
pub struct SchedulerLambdaHandler {
    scheduler: Arc<crate::scheduler::Scheduler>,
}

impl SchedulerLambdaHandler {
    pub fn new(scheduler: Arc<crate::scheduler::Scheduler>) -> Self {
        Self { scheduler }
    }
}

impl LambdaHandler for SchedulerLambdaHandler {
    fn handle<'a>(
        &'a self,
        _invocation: &'a Invocation,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, LambdaHandlerError>> + Send + 'a>>
    {
        Box::pin(async move {
            let report = self.scheduler.tick_once(shutdown).await;
            if !report.errors.is_empty() {
                return Err(LambdaHandlerError::new(
                    "SchedulerTickError",
                    report.errors.join("; "),
                ));
            }
            serde_json::to_value(&report)
                .map_err(|e| LambdaHandlerError::new("SerializeError", e.to_string()))
        })
    }
}

/// AWS Lambda handler for query hunts (PLAN.md 8.10): refreshes S3 signatures/config if active,
/// reloads hunts, and executes one pass of due hunts with Postgres state persistence.
pub struct HunterLambdaHandler {
    hunt_types: Vec<Arc<dyn ace_hunt::HuntType>>,
    config: crate::hunter::HunterConfig,
    hunter: Arc<crate::hunter::Hunter>,
    service: ace_service::Service,
    bucket: ace_core::bucket::Bucket,
    actor: ace_service::Actor,
    s3_watch: tokio::sync::Mutex<Option<crate::hunter::HunterS3Watch>>,
    /// Skip S3 refresh on the very first invocation because cold start already synced S3.
    warm: std::sync::atomic::AtomicBool,
}

impl HunterLambdaHandler {
    pub fn new(
        hunt_types: Vec<Arc<dyn ace_hunt::HuntType>>,
        config: crate::hunter::HunterConfig,
        hunter: Arc<crate::hunter::Hunter>,
        service: ace_service::Service,
        bucket: ace_core::bucket::Bucket,
        actor: ace_service::Actor,
    ) -> Self {
        Self {
            hunt_types,
            config,
            hunter,
            service,
            bucket,
            actor,
            s3_watch: tokio::sync::Mutex::new(None),
            warm: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn with_s3_watch(mut self, watch: crate::hunter::HunterS3Watch) -> Self {
        self.s3_watch = tokio::sync::Mutex::new(Some(watch));
        self
    }
}

impl LambdaHandler for HunterLambdaHandler {
    fn handle<'a>(
        &'a self,
        _invocation: &'a Invocation,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, LambdaHandlerError>> + Send + 'a>>
    {
        Box::pin(async move {
            let is_warm = self.warm.swap(true, std::sync::atomic::Ordering::AcqRel);
            if is_warm {
                let mut guard = self.s3_watch.lock().await;
                if let Some(watch) = guard.as_mut() {
                    watch.refresh_once().await;
                }
            }
            let hunts = crate::hunter::reload_hunts(
                &self.hunt_types,
                &self.hunter,
                &self.service,
                &self.actor,
                &self.config,
            )
            .await;
            let report = crate::hunter::run_one_pass(
                self.hunter.clone(),
                self.service.clone(),
                self.actor.clone(),
                self.bucket.clone(),
                &hunts,
                self.config.concurrency,
                &shutdown,
            )
            .await;
            serde_json::to_value(report)
                .map_err(|e| LambdaHandlerError::new("SerializeError", e.to_string()))
        })
    }
}

/// Runs a collector Lambda (`ace lambda collect <name>` or `ace collect <name>` on Lambda).
pub fn collector_lambda_main(
    app: &App,
    name: &str,
    trigger: CollectorTrigger,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> anyhow::Result<ExitCode> {
    let runtime = LambdaRuntimeClient::from_env()
        .context("configuring AWS Lambda Runtime API for collector")?;
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = rt.block_on(async move {
        let prepared =
            match crate::collector::prepare_collector(app, name, LAMBDA_DB_MAX_CONNECTIONS).await {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("{e:#}");
                    tracing::error!(collector = name, "collector Lambda init failed: {msg}");
                    if let Err(post_err) = runtime.post_init_error("InitError", &msg).await {
                        tracing::error!("posting /init/error failed: {post_err}");
                    }
                    return ExitCode::from(2);
                }
            };
        let handler = CollectorLambdaHandler::new(
            prepared.collector,
            prepared.submitter,
            prepared.settings,
            trigger,
        );
        let stop = pools::stop_on_signal();
        let stats = run_lambda_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            collector = name,
            invocations = stats.invocations,
            failures = stats.failures,
            "collector Lambda stopped"
        );
        ExitCode::SUCCESS
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    Ok(code)
}

/// Runs the hunter Lambda (`ace lambda hunter` or `ace hunter` on Lambda).
pub fn hunter_lambda_main(
    app: &App,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> anyhow::Result<ExitCode> {
    let runtime =
        LambdaRuntimeClient::from_env().context("configuring AWS Lambda Runtime API for hunter")?;
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = rt.block_on(async move {
        let prepared = match crate::hunter::prepare_runtime(app, LAMBDA_DB_MAX_CONNECTIONS).await {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("{e:#}");
                tracing::error!("hunter Lambda init failed: {msg}");
                if let Err(post_err) = runtime.post_init_error("InitError", &msg).await {
                    tracing::error!("posting /init/error failed: {post_err}");
                }
                return ExitCode::from(2);
            }
        };
        let handler = HunterLambdaHandler::new(
            app.hunt_types().to_vec(),
            prepared.config,
            prepared.hunter,
            prepared.service,
            prepared.bucket,
            prepared.actor,
        )
        .with_s3_watch(prepared.s3_watch);
        let stop = pools::stop_on_signal();
        let stats = run_lambda_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            invocations = stats.invocations,
            failures = stats.failures,
            "hunter Lambda stopped"
        );
        ExitCode::SUCCESS
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    Ok(code)
}

/// Runs the scheduler tick Lambda (`ace lambda scheduler`, invoked once a minute by EventBridge).
pub fn scheduler_lambda_main(
    app: &App,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> anyhow::Result<ExitCode> {
    let runtime = LambdaRuntimeClient::from_env()
        .context("configuring AWS Lambda Runtime API for scheduler")?;
    if let Err(e) = telemetry.start_export() {
        eprintln!("no span export: {e}");
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = rt.block_on(async move {
        let scheduler = match prepare_scheduler(app).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let msg = format!("{e:#}");
                tracing::error!("scheduler Lambda init failed: {msg}");
                if let Err(post_err) = runtime.post_init_error("InitError", &msg).await {
                    tracing::error!("posting /init/error failed: {post_err}");
                }
                return ExitCode::from(2);
            }
        };
        let handler = SchedulerLambdaHandler::new(scheduler);
        let stop = pools::stop_on_signal();
        let _hb = spawn_health_heartbeat(stop.clone());
        let stats = run_lambda_loop(&runtime, &handler, stop, None).await;
        tracing::info!(
            invocations = stats.invocations,
            failures = stats.failures,
            "scheduler Lambda stopped"
        );
        ExitCode::SUCCESS
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    Ok(code)
}

async fn prepare_scheduler(app: &App) -> anyhow::Result<crate::scheduler::Scheduler> {
    use ace_core::db::Db;
    use ace_core::email_archive::ArchiveConfig;

    let overlay = crate::cli::overlay(app)?;
    let scheduled = crate::scheduler::configure(&app.scheduled_tasks(), &overlay.scheduler)
        .map_err(anyhow::Error::msg)
        .context("configuring scheduled tasks from the site overlay")?;
    let archive_config = ArchiveConfig::from_env()
        .map_err(anyhow::Error::msg)
        .context("email archive configuration")?;
    let db_config = crate::cli::db_config("ace-scheduler", LAMBDA_DB_MAX_CONNECTIONS)?;
    let db = Db::connect(&db_config)
        .await
        .context("connecting to Postgres")?;
    crate::database::verify_startup(&db, &["scheduler"]).await?;
    let bucket = crate::cli::submitting_bucket(&db, "ace-rs-scheduler-cache").await?;
    let service = crate::cli::submitting_service(app, &overlay, db.clone())?;
    Ok(
        crate::scheduler::Scheduler::new(db, service, bucket, scheduled)
            .with_overlay(overlay)
            .with_archive(archive_config),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ace_core::bucket::{Bucket, BucketSettings};
    use ace_core::eligibility::Catalog;
    use ace_core::modes::Modes;
    use ace_core::orchestrator::Orchestrator;
    use ace_core::queue;
    use ace_core::submit::Origin;
    use ace_core::testing::TestDb;
    use ace_core::tree::{self, NewRoot, upsert_observable};
    use ace_hunt::search::{HuntSearch, Ran, SearchLimits, Searched, Stop};
    use ace_hunt::{Hunt, HuntType};
    use ace_pool::lambda::{SqsEvent, SqsRecord};
    use ace_results::{NewObservable, ObservableKind};
    use ace_sdk::actions::{ActionSpec, Remediator as _, TestRemediator};
    use ace_store::{BucketConfig, NodeCache, Store};
    use serde::{Deserialize, Serialize};
    use serde_json::{Map as JsonMap, Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::collector::{
        Collector, CollectorLambdaHandler, CollectorTrigger, Item, Pass, PassFuture, Retry,
        RunSettings, Submitter,
    };
    use crate::scheduler::{Scheduler, Task};

    #[test]
    fn resolved_mode_prefers_explicit_arg_over_default() {
        assert_eq!(resolved_mode(Some("yara"), "parsers"), "yara");
        assert_eq!(resolved_mode(Some("  actions "), "lookups"), "actions");
    }

    struct QueuedInvocation {
        request_id: String,
        payload: Vec<u8>,
    }

    #[derive(Default)]
    struct RuntimeState {
        queue: VecDeque<QueuedInvocation>,
        responses: BTreeMap<String, Value>,
        errors: BTreeMap<String, (String, String)>,
    }

    struct SimulatedRuntime {
        endpoint: String,
        state: Arc<Mutex<RuntimeState>>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for SimulatedRuntime {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl SimulatedRuntime {
        async fn start(invocations: Vec<QueuedInvocation>) -> Self {
            let state = Arc::new(Mutex::new(RuntimeState {
                queue: invocations.into(),
                ..Default::default()
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("binds simulated Lambda Runtime API");
            let addr = listener.local_addr().expect("addr");
            let st = state.clone();
            let server = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st = st.clone();
                    tokio::spawn(async move {
                        let Some((method, path, body)) = read_http_request(&mut stream).await
                        else {
                            return;
                        };
                        let resp = if method == "GET"
                            && path == "/2018-06-01/runtime/invocation/next"
                        {
                            let next = st.lock().expect("lock").queue.pop_front();
                            match next {
                                Some(inv) => {
                                    let deadline = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis()
                                        + 60_000;
                                    let mut out = format!(
                                        "HTTP/1.1 200 OK\r\n\
                                         Lambda-Runtime-Aws-Request-Id: {}\r\n\
                                         Lambda-Runtime-Deadline-Ms: {deadline}\r\n\
                                         Content-Type: application/json\r\n\
                                         Content-Length: {}\r\n\
                                         Connection: close\r\n\r\n",
                                        inv.request_id,
                                        inv.payload.len()
                                    )
                                    .into_bytes();
                                    out.extend_from_slice(&inv.payload);
                                    out
                                }
                                None => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                            }
                        } else if method == "POST"
                            && let Some(rest) = path.strip_prefix("/2018-06-01/runtime/invocation/")
                        {
                            if let Some(id) = rest.strip_suffix("/response") {
                                let val: Value =
                                    serde_json::from_slice(&body).unwrap_or(Value::Null);
                                st.lock()
                                    .expect("lock")
                                    .responses
                                    .insert(id.to_owned(), val);
                            } else if let Some(id) = rest.strip_suffix("/error") {
                                let val: Value =
                                    serde_json::from_slice(&body).unwrap_or(Value::Null);
                                st.lock().expect("lock").errors.insert(
                                    id.to_owned(),
                                    (
                                        val["errorType"].as_str().unwrap_or("").to_owned(),
                                        val["errorMessage"].as_str().unwrap_or("").to_owned(),
                                    ),
                                );
                            }
                            b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec()
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        };
                        if let Err(e) = stream.write_all(&resp).await {
                            eprintln!("simulated Lambda Runtime API write: {e}");
                        }
                    });
                }
            });
            Self {
                endpoint: format!("127.0.0.1:{}", addr.port()),
                state,
                server,
            }
        }

        fn client(&self) -> LambdaRuntimeClient {
            LambdaRuntimeClient::new(&self.endpoint).expect("runtime client")
        }

        fn response(&self, id: &str) -> Value {
            self.state
                .lock()
                .expect("lock")
                .responses
                .get(id)
                .cloned()
                .unwrap_or_else(|| panic!("no response recorded for {id}"))
        }

        fn error(&self, id: &str) -> Option<(String, String)> {
            self.state.lock().expect("lock").errors.get(id).cloned()
        }
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, Vec<u8>)> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = std::str::from_utf8(&raw[..header_end]).ok()?;
        let mut lines = header_str.lines();
        let mut req_line = lines.next()?.split_whitespace();
        let method = req_line.next()?.to_owned();
        let path = req_line.next()?.to_owned();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        while raw.len() < header_end + content_length {
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[header_end..raw.len().min(header_end + content_length)].to_vec();
        Some((method, path, body))
    }

    struct TestEnv {
        test_db: TestDb,
        bucket: Bucket,
        service: ace_service::Service,
        _cache: tempfile::TempDir,
    }

    impl TestEnv {
        async fn new() -> Self {
            let test_db = TestDb::new().await;
            let cache = tempfile::tempdir().expect("cache dir");
            let store = Store::new(
                &BucketConfig::from_env().expect("bucket config"),
                NodeCache::new(cache.path(), 64 << 20).expect("node cache"),
            )
            .await;
            let bucket = Bucket::new(test_db.db().clone(), store, BucketSettings::default());
            let orchestrator = Orchestrator::new(Catalog::new([]), Modes::ace3());
            let service = ace_service::Service::new(test_db.db().clone(), orchestrator);
            Self {
                test_db,
                bucket,
                service,
                _cache: cache,
            }
        }
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    struct Cursor {
        next_index: usize,
    }

    /// Stateless collector that resumes from `collection.collector_state` in Postgres and pauses
    /// cleanly when `submitter.stopping()` fires at the pass time limit.
    struct StatefulItemCollector {
        items: Vec<String>,
        /// When set, once `cursor.next_index` reaches this count, block directly on
        /// `submitter.stopped()` instead of racing a wall-clock sleep against `pass_limit`.
        pause_after: Option<usize>,
    }

    impl Collector for StatefulItemCollector {
        fn collect<'a>(&'a self, submitter: &'a Submitter) -> PassFuture<'a> {
            Box::pin(async move {
                let mut cursor: Cursor = submitter
                    .load_state()
                    .await
                    .map_err(|e| format!("{e:#}"))?
                    .unwrap_or_default();
                while cursor.next_index < self.items.len() {
                    if let Some(limit) = self.pause_after
                        && cursor.next_index >= limit
                    {
                        // Wait for run_one_pass's pass_limit timer to fire rather than sleeping
                        // per item, so fast machines never drain the whole list before pass_limit.
                        submitter.stopped().await;
                        submitter
                            .save_state(&cursor)
                            .await
                            .map_err(|e| format!("{e:#}"))?;
                        return Ok(Pass::More);
                    }
                    // Under heavy load, pass_limit can fire before item 0 finishes; finish at
                    // least one item before yielding so partial progress is always persisted.
                    if submitter.stopping() && cursor.next_index > 0 {
                        submitter
                            .save_state(&cursor)
                            .await
                            .map_err(|e| format!("{e:#}"))?;
                        return Ok(Pass::More);
                    }
                    let label = &self.items[cursor.next_index];
                    let item = Item {
                        key: Some(format!("item-{label}")),
                        submission: serde_json::from_value(json!({
                            "description": format!("collected {label}"),
                            "analysis_mode": "analysis",
                        }))
                        .expect("submission"),
                        origin: Origin::default(),
                        files: Vec::new(),
                    };
                    submitter
                        .submit(&item)
                        .await
                        .map_err(|e| format!("submit {label}: {e:?}"))?;
                    cursor.next_index += 1;
                    submitter
                        .save_state(&cursor)
                        .await
                        .map_err(|e| format!("{e:#}"))?;
                }
                Ok(Pass::Drained)
            })
        }
    }

    /// PLAN.md 8.10: a collector returns before its pass limit with its position stored in
    /// Postgres, and a fresh stateless invocation resumes from that stored position.
    #[tokio::test]
    async fn collector_lambda_pass_limit_persists_position_in_postgres_and_resumes() {
        let env = TestEnv::new().await;
        let items: Vec<String> = (0..6).map(|i| format!("n{i}")).collect();

        // Pass 1: pause deterministically after 2 items until pass_limit cancels the pass.
        let submitter1 = Submitter::new(
            "feed",
            env.service.clone(),
            env.bucket.clone(),
            ace_service::DEFAULT_KEY_LIFETIME,
            Retry::default(),
            CancellationToken::new(),
        )
        .expect("submitter");
        let settings1 = RunSettings {
            key_lifetime: ace_service::DEFAULT_KEY_LIFETIME,
            poll: Duration::from_secs(1),
            retry: Retry::default(),
            stop_wait: Duration::from_secs(5),
            pass_limit: Duration::from_millis(50),
        };
        let collector1 = Arc::new(StatefulItemCollector {
            items: items.clone(),
            pause_after: Some(2),
        });
        let handler1 = CollectorLambdaHandler::new(
            collector1,
            submitter1,
            settings1,
            CollectorTrigger::Schedule,
        );
        let sim1 = SimulatedRuntime::start(vec![QueuedInvocation {
            request_id: "col-pass-1".to_owned(),
            payload: br#"{"source":"aws.events"}"#.to_vec(),
        }])
        .await;
        let stats1 =
            run_lambda_loop(&sim1.client(), &handler1, CancellationToken::new(), Some(1)).await;
        assert_eq!(stats1.failures, 0);
        let resp1 = sim1.response("col-pass-1");
        assert_eq!(resp1["collector"], "feed");
        assert_eq!(resp1["outcome"], "more");
        assert_eq!(resp1["limit_reached"], true);

        // Verify the position is persisted in `collection.collector_state` in Postgres.
        let stored: Value = sqlx::query_scalar(
            "SELECT state FROM collection.collector_state WHERE collector = 'feed' AND key = ''",
        )
        .fetch_one(env.test_db.db().pool())
        .await
        .expect("cursor row in Postgres");
        let saved_idx = stored["next_index"].as_u64().expect("next_index") as usize;
        assert!(
            saved_idx > 0 && saved_idx < items.len(),
            "expected partial progress saved before pass limit, got {saved_idx}"
        );

        // Pass 2: brand-new collector instance (zero in-memory state) finishes the remaining items.
        let submitter2 = Submitter::new(
            "feed",
            env.service.clone(),
            env.bucket.clone(),
            ace_service::DEFAULT_KEY_LIFETIME,
            Retry::default(),
            CancellationToken::new(),
        )
        .expect("submitter 2");
        let settings2 = RunSettings {
            pass_limit: Duration::from_secs(30),
            ..settings1
        };
        let collector2 = Arc::new(StatefulItemCollector {
            items: items.clone(),
            pause_after: None,
        });
        let handler2 = CollectorLambdaHandler::new(
            collector2,
            submitter2,
            settings2,
            CollectorTrigger::Schedule,
        );
        let sim2 = SimulatedRuntime::start(vec![QueuedInvocation {
            request_id: "col-pass-2".to_owned(),
            payload: b"{}".to_vec(),
        }])
        .await;
        let stats2 =
            run_lambda_loop(&sim2.client(), &handler2, CancellationToken::new(), Some(1)).await;
        assert_eq!(stats2.failures, 0);
        let resp2 = sim2.response("col-pass-2");
        assert_eq!(resp2["outcome"], "drained");
        assert_eq!(resp2["limit_reached"], false);

        let final_state: Value = sqlx::query_scalar(
            "SELECT state FROM collection.collector_state WHERE collector = 'feed' AND key = ''",
        )
        .fetch_one(env.test_db.db().pool())
        .await
        .expect("final cursor");
        assert_eq!(final_state["next_index"], json!(items.len()));

        let root_count: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
            .fetch_one(env.test_db.db().pool())
            .await
            .expect("count roots");
        assert_eq!(root_count, items.len() as i64);
    }

    /// Email-style collector triggered directly by an SQS event source mapping.
    struct SqsEmailCollector;

    impl Collector for SqsEmailCollector {
        fn collect<'a>(&'a self, _submitter: &'a Submitter) -> PassFuture<'a> {
            Box::pin(async { Ok(Pass::Drained) })
        }

        fn collect_sqs_record<'a>(
            &'a self,
            record: &'a SqsRecord,
            submitter: &'a Submitter,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                let payload: Value = serde_json::from_str(&record.body)
                    .map_err(|e| format!("bad email SQS record: {e}"))?;
                let subject = payload["subject"]
                    .as_str()
                    .ok_or_else(|| "missing subject".to_owned())?;
                let item = Item {
                    key: Some(record.message_id.clone()),
                    submission: serde_json::from_value(json!({
                        "description": format!("email: {subject}"),
                        "analysis_mode": "email",
                    }))
                    .expect("submission"),
                    origin: Origin::default(),
                    files: Vec::new(),
                };
                submitter
                    .submit(&item)
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("{e:?}"))
            })
        }
    }

    /// PLAN.md 8.10: the email collector can be triggered directly by an SQS event source mapping
    /// and reports only failed message ids in `batchItemFailures`.
    #[tokio::test]
    async fn collector_lambda_sqs_event_source_mapping_reports_only_failed_records() {
        let env = TestEnv::new().await;
        let submitter = Submitter::new(
            "email",
            env.service.clone(),
            env.bucket.clone(),
            ace_service::DEFAULT_KEY_LIFETIME,
            Retry::default(),
            CancellationToken::new(),
        )
        .expect("submitter");
        let settings =
            RunSettings::from_section(&ace_sdk::CollectorSection::default()).expect("defaults");
        let handler = CollectorLambdaHandler::new(
            Arc::new(SqsEmailCollector),
            submitter,
            settings,
            CollectorTrigger::Sqs,
        );

        let sqs_event = SqsEvent {
            records: vec![
                SqsRecord {
                    message_id: "email-1".to_owned(),
                    body: r#"{"subject":"Invoice 1"}"#.to_owned(),
                    ..Default::default()
                },
                SqsRecord {
                    message_id: "email-bad".to_owned(),
                    body: "not json".to_owned(),
                    ..Default::default()
                },
                SqsRecord {
                    message_id: "email-2".to_owned(),
                    body: r#"{"subject":"Invoice 2"}"#.to_owned(),
                    ..Default::default()
                },
            ],
        };
        let sim = SimulatedRuntime::start(vec![
            QueuedInvocation {
                request_id: "sqs-batch-1".to_owned(),
                payload: serde_json::to_vec(&sqs_event).expect("json"),
            },
            QueuedInvocation {
                request_id: "sqs-malformed".to_owned(),
                payload: b"not-even-json".to_vec(),
            },
        ])
        .await;

        let stats =
            run_lambda_loop(&sim.client(), &handler, CancellationToken::new(), Some(2)).await;
        assert_eq!(stats.invocations, 2);
        assert_eq!(stats.failures, 2);

        let resp = sim.response("sqs-batch-1");
        assert_eq!(
            resp,
            json!({"batchItemFailures": [{"itemIdentifier": "email-bad"}]})
        );
        let err = sim.error("sqs-malformed").expect("error reported");
        assert_eq!(err.0, "InvalidSqsEvent");

        let root_count: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
            .fetch_one(env.test_db.db().pool())
            .await
            .expect("roots");
        assert_eq!(root_count, 2);
    }

    struct StubSearch {
        seen_timeout: Arc<Mutex<Option<Duration>>>,
        runs: Arc<AtomicUsize>,
    }

    impl HuntSearch for StubSearch {
        fn search<'a>(
            &'a self,
            _hunt: &'a Hunt,
            _home: &'a Path,
            _window: &'a ace_hunt::query::schedule::Window,
            limits: SearchLimits,
            _stop: Stop,
        ) -> ace_hunt::search::BoxFuture<'a, Searched> {
            Box::pin(async move {
                *self.seen_timeout.lock().expect("lock") = Some(limits.query_timeout);
                self.runs.fetch_add(1, Ordering::SeqCst);
                let mut row = JsonMap::new();
                row.insert("src_ip".to_owned(), json!("198.51.100.7"));
                Searched {
                    ran: Some(Ran {
                        query: "index=test".to_owned(),
                        link: None,
                        search_id: Some("sid-1".to_owned()),
                        tool_instance: "stub".to_owned(),
                        sent: None,
                    }),
                    rows: Ok(vec![row]),
                }
            })
        }
    }

    /// PLAN.md 8.10: a hunt defaults to a 25-minute `query_timeout`, and the hunter Lambda runs
    /// one pass per invocation keeping hunt state in Postgres.
    #[tokio::test]
    async fn hunter_lambda_runs_one_pass_with_twenty_five_minute_default_timeout() {
        let env = TestEnv::new().await;
        let sig_dir = tempfile::tempdir().expect("sig dir");
        let rule_dir = sig_dir.path().join("hunts/splunk");
        std::fs::create_dir_all(&rule_dir).expect("mkdir");
        // Omit `query_timeout` to verify the 25-minute default flows all the way into `HuntSearch`.
        std::fs::write(
            rule_dir.join("default_timeout.yaml"),
            r#"rule:
  uuid: 11111111-1111-1111-1111-111111111111
  enabled: true
  name: lambda_default_timeout
  description: test default 25m timeout
  type: splunk
  alert_type: hunter - splunk - test
  instance_types: [PRODUCTION]
  frequency: "01:00:00"
  time_range: "00:05:00"
  full_coverage: false
  use_index_time: true
  query: "index=test"
  splunk_config: default
  observable_mapping:
    - field: src_ip
      type: ipv4
"#,
        )
        .expect("write hunt");

        let config = crate::hunter::HunterConfig {
            signatures: sig_dir.path().to_path_buf(),
            rule_dirs: BTreeMap::from([("splunk".to_owned(), vec![PathBuf::from("hunts/splunk")])]),
            instance_type: "PRODUCTION".to_owned(),
            tick_seconds: 5,
            reload_seconds: 60,
            poll_seconds: 1.0,
            concurrency: 2,
            correlation_cache_bytes: 1 << 20,
            scripts: BTreeMap::new(),
        };
        let seen_timeout = Arc::new(Mutex::new(None));
        let search_runs = Arc::new(AtomicUsize::new(0));
        let stub_search: Arc<dyn HuntSearch> = Arc::new(StubSearch {
            seen_timeout: seen_timeout.clone(),
            runs: search_runs.clone(),
        });
        let splunk_type: Arc<dyn HuntType> = Arc::new(ace_hunt::types::Splunk {
            instances: Some(vec!["default".to_owned()]),
        });
        let test_app = App::new()
            .hunt_type(ace_hunt::types::Splunk {
                instances: Some(vec!["default".to_owned()]),
            })
            .hunt_search("splunk", &[], move |_| Ok(stub_search.clone()));
        let hunter = Arc::new(
            crate::hunter::Hunter::for_app(
                config.clone(),
                &ace_sdk::Secrets::new(),
                &test_app,
                &ace_sdk::Overlay::default(),
            )
            .expect("hunter"),
        );
        let actor = ace_service::Actor::Internal {
            id: ace_service::Component::new("hunter").expect("component"),
        };
        let loaded = hunter.load(splunk_type.as_ref());
        assert_eq!(loaded.len(), 1, "expected 1 hunt file");
        loaded[0].result.as_ref().expect("hunt loads cleanly");

        let handler = HunterLambdaHandler::new(
            vec![splunk_type],
            config,
            hunter,
            env.service.clone(),
            env.bucket.clone(),
            actor,
        );

        let sim = SimulatedRuntime::start(vec![
            QueuedInvocation {
                request_id: "hunt-inv-1".to_owned(),
                payload: b"{}".to_vec(),
            },
            QueuedInvocation {
                request_id: "hunt-inv-2".to_owned(),
                payload: b"{}".to_vec(),
            },
        ])
        .await;

        let stats =
            run_lambda_loop(&sim.client(), &handler, CancellationToken::new(), Some(2)).await;
        assert_eq!(stats.failures, 0);

        // First invocation runs the due hunt with 25-minute default `query_timeout` and creates 1 root.
        let r1 = sim.response("hunt-inv-1");
        assert_eq!(r1["loaded"], 1);
        assert_eq!(r1["ran"], 1);
        assert_eq!(r1["roots"], 1);
        assert_eq!(
            *seen_timeout.lock().expect("lock"),
            Some(Duration::from_secs(25 * 60))
        );
        assert_eq!(search_runs.load(Ordering::SeqCst), 1);

        // Second immediate invocation sees Postgres hunt state and skips (frequency is 1 hour).
        let r2 = sim.response("hunt-inv-2");
        assert_eq!(r2["loaded"], 1);
        assert_eq!(r2["ran"], 0);
        assert_eq!(r2["skipped"], 1);
        assert_eq!(search_runs.load(Ordering::SeqCst), 1);
    }

    /// PLAN.md 8.10: one scheduler tick Lambda invocation claims due `scheduler.tasks` rows
    /// configured from the site overlay and releases expired `run_after` rows in `queue.tasks`
    /// and `queue.actions`.
    #[tokio::test]
    async fn scheduler_lambda_tick_claims_due_tasks_and_releases_expired_run_after_rows() {
        let env = TestEnv::new().await;
        let db = env.test_db.db();

        let ran_due = Arc::new(AtomicUsize::new(0));
        let ran_future = Arc::new(AtomicUsize::new(0));
        let ran_disabled = Arc::new(AtomicUsize::new(0));

        let due_flag = ran_due.clone();
        let future_flag = ran_future.clone();
        let disabled_flag = ran_disabled.clone();
        let tasks = vec![
            Task::new("due_job", "* * * * *", Duration::from_secs(30), move |_| {
                let flag = due_flag.clone();
                Box::pin(async move {
                    flag.fetch_add(1, Ordering::SeqCst);
                    Ok(crate::scheduler::Done::ok(json!({"ran": true})))
                })
            }),
            Task::new(
                "future_job",
                "0 0 1 1 *",
                Duration::from_secs(30),
                move |_| {
                    let flag = future_flag.clone();
                    Box::pin(async move {
                        flag.fetch_add(1, Ordering::SeqCst);
                        Ok(crate::scheduler::Done::ok(json!({})))
                    })
                },
            ),
            Task::new(
                "disabled_job",
                "* * * * *",
                Duration::from_secs(30),
                move |_| {
                    let flag = disabled_flag.clone();
                    Box::pin(async move {
                        flag.fetch_add(1, Ordering::SeqCst);
                        Ok(crate::scheduler::Done::ok(json!({})))
                    })
                },
            ),
        ];
        // Site overlay disables `disabled_job` and keeps the other two schedules.
        let overlay = ace_sdk::Overlay::from_yaml("scheduler: {disabled_job: {enabled: false}}")
            .expect("overlay");
        let configured = crate::scheduler::configure(&tasks, &overlay.scheduler).expect("cfg");

        // Pre-seed `due_job` as already due in Postgres.
        sqlx::query(
            "INSERT INTO scheduler.tasks (name, schedule, due_at)
             VALUES ('due_job', '* * * * *', now() - interval '2 minutes')",
        )
        .execute(db.pool())
        .await
        .expect("seed due_job");

        // Seed 3 delayed `queue.tasks` rows (expired, soon within 15m, far future > 15m)
        // plus 1 expired `queue.actions` row.
        let root = NewRoot::new("analysis");
        let mut tx = db.begin().await.expect("tx");
        tree::create_root(&mut tx, &root).await.expect("root");
        let obs1 = upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, "expired.example"),
        )
        .await
        .expect("obs1")
        .id;
        let obs2 = upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, "soon.example"),
        )
        .await
        .expect("obs2")
        .id;
        let obs3 = upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, "far.example"),
        )
        .await
        .expect("obs3")
        .id;
        let t_expired = queue::enqueue(&mut tx, root.id, obs1, "mod_expired")
            .await
            .expect("enqueue")
            .expect("id");
        let t_soon = queue::enqueue(&mut tx, root.id, obs2, "mod_soon")
            .await
            .expect("enqueue")
            .expect("id");
        let t_far = queue::enqueue(&mut tx, root.id, obs3, "mod_far")
            .await
            .expect("enqueue")
            .expect("id");
        sqlx::query(
            "UPDATE queue.tasks SET state = 'delayed', run_after = now() - interval '1 minute', sqs_sent_at = NULL WHERE id = $1",
        )
        .bind(t_expired.0)
        .execute(tx.conn())
        .await
        .expect("set expired");
        sqlx::query(
            "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '5 minutes', sqs_sent_at = NULL WHERE id = $1",
        )
        .bind(t_soon.0)
        .execute(tx.conn())
        .await
        .expect("set soon");
        sqlx::query(
            "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '2 hours', sqs_sent_at = NULL WHERE id = $1",
        )
        .bind(t_far.0)
        .execute(tx.conn())
        .await
        .expect("set far");

        let spec: &'static ActionSpec = TestRemediator.spec();
        let catalog = ace_core::actions::ActionCatalog::new(&[spec]).expect("catalog");
        let actor_json = json!({"kind": "user", "id": "analyst"});
        let action_id = ace_core::actions::queue_remediation(
            &mut tx,
            &catalog,
            &ace_core::actions::NewRemediation {
                handler: spec.name,
                observable_type: "test",
                observable_value: "SUCCESS",
                action: ace_sdk::actions::RemediationAction::Remove,
                restore_key: None,
                requested_by: &actor_json,
                user: None,
            },
        )
        .await
        .expect("queue action");
        sqlx::query(
            "UPDATE queue.actions SET run_after = now() - interval '30 seconds', sqs_sent_at = NULL WHERE id = $1",
        )
        .bind(action_id)
        .execute(tx.conn())
        .await
        .expect("age action");
        tx.commit().await.expect("commit");

        let mut sqs_sub = db
            .notifications()
            .subscribe("ace_rs_sqs")
            .await
            .expect("subscribe ace_rs_sqs");

        let scheduler = Arc::new(
            Scheduler::new(
                db.clone(),
                env.service.clone(),
                env.bucket.clone(),
                configured,
            )
            .with_overlay(overlay),
        );
        let handler = SchedulerLambdaHandler::new(scheduler);
        let sim = SimulatedRuntime::start(vec![QueuedInvocation {
            request_id: "sched-tick-1".to_owned(),
            payload: br#"{"source":"aws.events","detail-type":"Scheduled Event"}"#.to_vec(),
        }])
        .await;

        let stats =
            run_lambda_loop(&sim.client(), &handler, CancellationToken::new(), Some(1)).await;
        assert_eq!(stats.failures, 0);

        let resp = sim.response("sched-tick-1");
        assert_eq!(resp["claimed"], json!(["due_job"]));
        assert_eq!(resp["finished"], json!(["due_job"]));
        assert_eq!(resp["delays"]["tasks_released"], 1);
        assert_eq!(resp["delays"]["tasks_notified_soon"], 1);
        assert_eq!(resp["delays"]["actions_notified"], 1);
        assert_eq!(ran_due.load(Ordering::SeqCst), 1);
        assert_eq!(ran_future.load(Ordering::SeqCst), 0);
        assert_eq!(ran_disabled.load(Ordering::SeqCst), 0);

        // Verify `due_job` recorded `succeeded` in `scheduler.runs`.
        let runs = ace_core::scheduler::runs(db, "due_job", 5)
            .await
            .expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"));

        // Verify expired delayed task transitioned to `queued`, while > 15m task stayed `delayed`.
        let expired_state: String =
            sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
                .bind(t_expired.0)
                .fetch_one(db.pool())
                .await
                .expect("expired state");
        let far_state: String =
            sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
                .bind(t_far.0)
                .fetch_one(db.pool())
                .await
                .expect("far state");
        assert_eq!(expired_state, "queued");
        assert_eq!(far_state, "delayed");

        // Verify `ace_rs_sqs` received wakeups for the released task, soon task, and due action.
        let mut notified = std::collections::BTreeSet::new();
        // hang guard: notifications were committed before `run_lambda_loop` returned
        while notified.len() < 3 {
            let notice = tokio::time::timeout(Duration::from_secs(5), sqs_sub.recv())
                .await
                .expect("notification before timeout");
            if let ace_core::notify::Notice::Payload(payload) = notice {
                notified.insert(payload);
            }
        }
        assert!(notified.contains("mod_expired"), "{notified:?}");
        assert!(notified.contains("mod_soon"), "{notified:?}");
        assert!(notified.contains(&spec.pool_entry()), "{notified:?}");
    }

    #[test]
    fn pool_token_resolves_from_secret_source_or_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "secret-pool-token\n").expect("write token");
        let file_ref = format!("file:{}", token_file.display());

        let from_secret = resolve_pool_token(false, &|k| match k {
            POOL_TOKEN_SECRET_VAR => Some(file_ref.clone()),
            "ACE_RS_POOL_TOKEN" => Some("fallback-ignored".to_owned()),
            _ => None,
        })
        .expect("secret source");
        assert_eq!(from_secret, "secret-pool-token");

        let from_env = resolve_pool_token(false, &|k| match k {
            "ACE_RS_POOL_TOKEN" => Some("plain-token".to_owned()),
            _ => None,
        })
        .expect("plain env");
        assert_eq!(from_env, "plain-token");

        assert_eq!(
            resolve_pool_token(true, &|_| None).expect("empty allowed"),
            ""
        );
        assert!(resolve_pool_token(false, &|_| None).is_err());
    }

    #[test]
    fn parser_ruleset_policy_keeps_isolated_parsers_tokenless() {
        // AWS isolated parsers Lambda: no S3 ruleset and no pool token -> skips YARA init and
        // starts tokenless (YARA runs in its own `yara` Lambda).
        assert_eq!(parser_ruleset_policy(false, true, &|_| None), (false, true));

        // AWS yara Lambda with S3 ruleset: loads ruleset and stays tokenless.
        assert_eq!(
            parser_ruleset_policy(true, true, &|k| {
                (k == RULESET_S3_VAR).then(|| "s3://bucket/rulesets/current.yara-x".to_owned())
            }),
            (true, true)
        );

        // AWS yara Lambda misconfigured without S3 or pool token: requires a pool token.
        assert_eq!(parser_ruleset_policy(true, true, &|_| None), (true, false));

        // Local Compose parsers Lambda with pool token: loads ruleset from /ruleset/current.
        assert_eq!(
            parser_ruleset_policy(false, true, &|k| {
                (k == "ACE_RS_POOL_TOKEN").then(|| "tok".to_owned())
            }),
            (true, false)
        );

        // Sandbox Lambda without rulesets: skips YARA init and stays tokenless.
        assert_eq!(
            parser_ruleset_policy(false, false, &|_| None),
            (false, true)
        );
    }
}
