//! `ace serve`: the lease API workers call (PLAN.md 2.14), the JSON API people and their scripts call
//! (5.5, `ace-api`), the reaper that takes back tasks whose lease expired, the recorder of YARA QA
//! matches (2.27), the worker that runs the core's hooks at the end of a root's pass (7.6,
//! `ace_core::hooks`), the worker that routes an alert to its queue when its pass completes (7.13,
//! `ace_service::routing`), the indexer that keeps an alert's text searchable (7.11, `ace_search`,
//! `ace_service::search`) when `ACE_RS_SEARCH_MODEL` names the embedding model's directory, the
//! scheduler of ace3's maintenance tasks (6.7, `crate::scheduler`), and the ruleset
//! builder (2.25) when `ACE_RS_SIGNATURES_REPO` names the signatures repository's checkout
//! (`SignatureRepo::from_env`), every `ACE_RS_RULESET_POLL_SECONDS` (60), and SVS's YARA validation workers
//! (7.10 batch 3, `ace_core::svs::validations`) when the overlay's `svs.yara` names a repository, each
//! validation's scans in this binary again, contained.
//!
//! The scheduler is here, not a process of its own: its tasks need the database and the bucket, which
//! `ace serve` already holds, and no data source's secret. Every replica runs it, and the tasks'
//! rows in Postgres give each due run to one of them.
//!
//! It reads `ACE_RS_DATABASE_URL`, the `ACE_RS_BUCKET_*` variables, the pools and their tokens
//! (`ACE_RS_POOLS`, by default the binary's own; `ACE_RS_POOL_TOKEN_<POOL>`, see `ApiConfig::from_env`),
//! `ACE_RS_API_LISTEN` for the lease API (default `0.0.0.0:8080`), `ACE_RS_WEB_LISTEN` for the JSON API and
//! the GUI (default `0.0.0.0:8000`), `ACE_RS_WEB_TLS` (`false`), `ACE_RS_MAX_SUBMISSION_BYTES` (1 GiB), `ACE_RS_CACHE_DIR` for the node's bucket
//! cache, the site overlay at `ACE_RS_OVERLAY` (`site`), and the email archive's key in
//! `ACE_RS_ENCRYPTION_KEY`, 64 hex digits, with its retention (`ace_core::email_archive::ArchiveConfig`).
//! Only this process holds the key: the core seals and opens archived emails for the workers, which
//! never see it.
//!
//! The two APIs listen apart. A pool holds a token for the lease API and nothing else, and the lease
//! API's dev tokens are defaults in this repository, while the JSON API takes 5.4's keys and sessions.
//! So Compose publishes only the JSON API's port, and the lease API is reachable only on the stack's
//! own network; a deployment can put TLS and a proxy in front of the one people use, and keep the
//! other private. The cost is a second port and a second server to stop. One listener with two path
//! prefixes would expose the lease API, and its `/api/admin/v1` replay, wherever people reach ACE.
//! 5.7's GUI (`ace-gui`) joins the JSON API's listener, so its pages and the API share an origin and a
//! cookie. Its session cookie is `Transport::Plain` until TLS comes (PLAN.md's Deferred), and then
//! `ACE_RS_WEB_TLS=true` (`WebConfig::transport`) turns on `Secure` for both.

use std::process::ExitCode;
use std::time::Duration;

use ace_core::api::{Api, ApiConfig};
use ace_core::bucket::{Bucket, BucketSettings};
use ace_core::db::Db;
use ace_core::eligibility::Catalog;
use ace_core::orchestrator::Orchestrator;
use ace_core::queue::run_reaper;
use ace_core::rulesets::{SignatureRepo, run_builder};
use ace_store::{BucketConfig, DEFAULT_CACHE_MAX_BYTES, NodeCache, Store};
use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;

use crate::App;

/// How long `ace serve` waits at shutdown for open requests: a little over the longest a lease
/// request waits.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(25);
/// How often the observable modifier's rules file is read again, to take an analyst's change. ace3
/// looks at its file's mtime each time the module runs.
const RULES_FILE_POLL: Duration = Duration::from_secs(10);

/// The core's pool, which its transactions and the lease API's claims share; its listeners have a
/// connection of their own (`ace_core::notify`). Until #41 they held 5 of a pool of 10, so the rest had
/// 5. With all 10 the ends queued on the root's lock instead, and a task's end got slower; at 5 the
/// latencies are HEAD's, and at 6 they already rise (docs/measurements/task-cost.md, *The listeners
/// taken out of the pool (#41)*). After #32 shortened the root's lock it was measured again at 3, 5,
/// 8 and 10: no run was faster at any of them, and past 5 the queue on the lock only grew (*Core pool
/// size after #32*).
const CORE_POOL: u32 = 5;

/// Environment variable selecting which surfaces `ace serve` runs (`all`, `core`, or `web`).
pub const SERVE_MODE_VAR: &str = "ACE_RS_SERVE_MODE";
/// Environment variable overriding the GUI's SSE keepalive interval in seconds (default 15 s).
pub const SSE_KEEPALIVE_VAR: &str = "ACE_RS_SSE_KEEPALIVE_SECONDS";
/// Environment variable controlling whether `ace serve` runs the in-process scheduler (`true` by
/// default). Set to `false` when an external scheduler trigger (e.g. AWS EventBridge + Lambda)
/// runs scheduled ticks instead.
pub const SCHEDULER_VAR: &str = "ACE_RS_SCHEDULER";

/// Which surfaces `ace serve` runs from the one `ace` image (PLAN.md 8.5, 0007 *Fargate*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ServeMode {
    /// Both the internal core (lease API and background workers) and the public JSON API / GUI.
    #[default]
    All,
    /// Internal core only: migrations, lease API (`ACE_RS_API_LISTEN`), reaper, QA recorder, hooks
    /// worker, alert router, search indexer, scheduler, SVS validation workers and YARA ruleset
    /// builder. Does not bind `ACE_RS_WEB_LISTEN` or serve the JSON API or GUI.
    Core,
    /// Public API and GUI only (`ACE_RS_WEB_LISTEN`): JSON API, GUI (with SSE keepalives) and live
    /// config watchers for its orchestrator catalog and modifier rules. Does not bind
    /// `ACE_RS_API_LISTEN` or run migrations, the lease API, or background workers.
    Web,
}

impl ServeMode {
    pub fn from_env() -> Result<Self, String> {
        Self::from_str_opt(std::env::var(SERVE_MODE_VAR).ok().as_deref())
    }

    pub(crate) fn from_str_opt(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(ServeMode::All);
        };
        match raw.to_ascii_lowercase().as_str() {
            "all" => Ok(ServeMode::All),
            "core" => Ok(ServeMode::Core),
            "web" => Ok(ServeMode::Web),
            other => Err(format!(
                "{SERVE_MODE_VAR} must be one of `all`, `core`, or `web` (got {other:?})"
            )),
        }
    }

    pub fn runs_core(self) -> bool {
        matches!(self, ServeMode::All | ServeMode::Core)
    }

    pub fn runs_web(self) -> bool {
        matches!(self, ServeMode::All | ServeMode::Web)
    }
}

fn sse_keepalive() -> Duration {
    std::env::var(SSE_KEEPALIVE_VAR)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(ace_gui::alert::DEFAULT_SSE_KEEPALIVE)
}

fn scheduler_enabled() -> Result<bool, String> {
    scheduler_enabled_opt(std::env::var(SCHEDULER_VAR).ok().as_deref())
}

pub(crate) fn scheduler_enabled_opt(raw: Option<&str>) -> Result<bool, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(true);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(format!(
            "{SCHEDULER_VAR} must be a boolean (`true` or `false`, got {other:?})"
        )),
    }
}

pub fn run(
    app: &App,
    mode: ServeMode,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> Result<ExitCode> {
    telemetry.start_export().context("starting span export")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = runtime.block_on(serve(app, mode));
    // a ruleset compile still running on a blocking thread doesn't hold the exit up
    runtime.shutdown_timeout(Duration::from_secs(5));
    code
}

async fn serve(app: &App, mode: ServeMode) -> Result<ExitCode> {
    let db_app = match mode {
        ServeMode::All => "ace",
        ServeMode::Core => "ace-core",
        ServeMode::Web => "ace-web",
    };
    let db = Db::connect(&crate::cli::db_config(db_app, CORE_POOL)?)
        .await
        .context("connecting to Postgres")?;
    let cache_dir = std::env::var("ACE_RS_CACHE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("ace-rs-cache"));
    let store = Store::new(
        &BucketConfig::from_env()?,
        NodeCache::new(&cache_dir, DEFAULT_CACHE_MAX_BYTES)
            .with_context(|| format!("the cache in {}", cache_dir.display()))?,
    )
    .await;
    let bucket = Bucket::new(db.clone(), store, BucketSettings::default());
    let api_listener = if mode.runs_core() {
        let listen =
            std::env::var("ACE_RS_API_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .with_context(|| format!("binding {listen}"))?;
        eprintln!("ace: the lease API listens on {listen}");
        Some(listener)
    } else {
        None
    };
    let web_listener = if mode.runs_web() {
        let web_listen =
            std::env::var("ACE_RS_WEB_LISTEN").unwrap_or_else(|_| "0.0.0.0:8000".to_owned());
        let listener = tokio::net::TcpListener::bind(&web_listen)
            .await
            .with_context(|| format!("binding {web_listen}"))?;
        eprintln!("ace: the JSON API and the GUI listen on {web_listen}");
        Some(listener)
    } else {
        None
    };
    let stop = CancellationToken::new();
    let stopping = stop.clone();
    // Compose and Docker stop a container with SIGTERM, a terminal with SIGINT
    tokio::spawn(async move {
        wait_for_stop().await;
        stopping.cancel();
    });
    serve_with(app, mode, db, bucket, api_listener, web_listener, stop).await
}

async fn serve_with(
    app: &App,
    mode: ServeMode,
    db: Db,
    bucket: Bucket,
    api_listener: Option<tokio::net::TcpListener>,
    web_listener: Option<tokio::net::TcpListener>,
    stop: CancellationToken,
) -> Result<ExitCode> {
    if mode.runs_core() {
        db.migrate().await.context("migrating")?;
    } else {
        // Web mode runs no DDL; verify core has migrated Postgres to this binary's version.
        let expected = ace_core::db::latest_migration();
        let found = ace_service::ai::role::schema_version(&db)
            .await
            .context("reading the database's migration")?;
        if found != Some(expected) {
            anyhow::bail!(
                "the database is at migration {}, and this binary was built for {expected}: run \
                 `ace serve --mode core` (or `ace serve`) to migrate it before starting web mode",
                found.map_or_else(|| "none".to_owned(), |version| version.to_string())
            );
        }
    }
    // the email archive's key stays in this process: workers ask the core to seal and open
    let archive_config = ace_core::email_archive::ArchiveConfig::from_env()
        .map_err(anyhow::Error::msg)
        .context("the email archive's settings")?;
    if archive_config.key.is_none() {
        tracing::warn!(
            "ACE_RS_ENCRYPTION_KEY isn't set: the email archive can't archive or open an email"
        );
    }
    let archive = ace_core::email_archive::EmailArchive::new(
        db.clone(),
        bucket.clone(),
        archive_config.clone(),
    );
    let signatures = mode.runs_core().then(SignatureRepo::from_env).flatten();
    let s3_signatures = if mode.runs_core() {
        match crate::s3_config::signatures_s3_from_env() {
            Some(uri) => {
                let settings = ace_store::s3_config::S3ConfigSettings::from_env()
                    .context("S3 signatures configuration")?;
                let prefix = ace_store::s3_config::S3Uri::parse_prefix(&uri)
                    .context("ACE_RS_SIGNATURES_S3")?;
                let dest = crate::s3_config::mirror_dir().join("signatures");
                let client = ace_store::s3_config::S3ConfigClient::new(&settings)
                    .await
                    .context("building S3 signatures client")?;
                let mut state = ace_store::s3_config::SyncState::default();
                let report = client
                    .sync_prefix(
                        &prefix,
                        &dest,
                        &mut state,
                        ace_store::s3_config::SyncLimits::default(),
                    )
                    .await
                    .with_context(|| format!("syncing signatures from {prefix}"))?;
                tracing::info!(
                    uri = %prefix,
                    dest = %dest.display(),
                    downloaded = report.downloaded,
                    removed = report.removed,
                    unchanged = report.unchanged,
                    "synced signatures data from S3"
                );
                Some((prefix, dest, state, settings))
            }
            None => None,
        }
    } else {
        None
    };
    let (overlay, mirrored_files) = crate::cli::overlay_with_s3_files(app)?;
    let s3_files_settings = if mirrored_files.is_empty() {
        None
    } else {
        Some(
            ace_store::s3_config::S3ConfigSettings::from_env()
                .context("S3 config settings for mirrored files")?,
        )
    };
    let components = crate::cli::components(&app.registry(), &overlay)?;
    let scheduled = crate::scheduler::configure(&app.scheduled_tasks(), &overlay.scheduler)
        .map_err(anyhow::Error::msg)
        .context("the overlay's scheduler section")?;
    let modes = app.modes_with(&components, &overlay);
    // ace3's `cleanup` (PLAN.md decision 56): `root_cleanup` deletes these modes' finished roots that
    // never became alerts
    tracing::info!(
        modes = ?modes.cleanup_modes(),
        "finished roots that never became alerts are deleted in these modes"
    );
    // a rule that doesn't compile is logged and skipped, as ace3 does
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    // the YARA export of the detections (PLAN.md 7.16), checked even when no repository is built
    let yara_export = ace_core::rulesets::export_config(&overlay.yara_export)
        .map_err(anyhow::Error::msg)
        .context("the overlay's yara_export section")?;
    let dispositions = ace_service::Dispositions::configured(&overlay)
        .map_err(anyhow::Error::msg)
        .context("the overlay's disposition sections")?;
    let (tp, fp) = dispositions.classes().lists();
    let set_by_ace = dispositions.classes().set_by_ace_list();
    let names = dispositions.names();
    // changing it relabels every detection at once, so a site's own is a warning, as ace3 logs it
    if dispositions == ace_service::Dispositions::ace3() {
        tracing::info!(
            ?names,
            ?tp,
            ?fp,
            ?set_by_ace,
            "dispositions and their classification in effect: ace3's"
        );
    } else {
        tracing::warn!(
            ?names,
            ?tp,
            ?fp,
            ?set_by_ace,
            "dispositions and their classification in effect: the overlay's"
        );
    }
    // the run page's link to the site's log search (PLAN.md 7.10)
    let log_search =
        ace_core::svs::log_search::LogSearchTemplate::parse(overlay.svs.log_search_url.as_deref())
            .map_err(anyhow::Error::msg)
            .context("the overlay's svs section")?;
    // the site's actions on the alert page (PLAN.md decision 55): a refused one stops startup
    let alert_actions = app
        .alert_actions_for(&overlay)
        .map_err(anyhow::Error::msg)
        .context("the overlay's alert_actions section")?;
    // YARA validation (PLAN.md 7.10 batch 3): its repositories, bounds and workers
    let validation = ace_core::svs::yara::ValidationConfig::from_section(&overlay.svs.yara)
        .map_err(anyhow::Error::msg)
        .context("the overlay's svs.yara section")?;
    // the repositories' SSH keys, and no other secret (PLAN.md 2.24)
    let validation = crate::svs::with_ssh_keys(validation, &overlay);
    for (name, repository) in &validation.repositories {
        tracing::info!(repository = name, branch = %repository.branch, "svs validates this repository");
    }
    // the Atomic Red Team catalog and the ATT&CK release (PLAN.md 7.10 batch 4): a release this build has
    // no extract of stops startup, as ace3's config refuses one whose file is missing
    let attack = ace_core::svs::attack::attack_catalog(&overlay.svs.attack_release)
        .map_err(anyhow::Error::msg)
        .context("the overlay's svs.attack_release")?;
    let catalog = ace_core::svs::catalog::CatalogConfig::from_section(&overlay.svs.catalog)
        .map_err(anyhow::Error::msg)
        .context("the overlay's svs.catalog section")?;
    let catalog = crate::svs::catalog_with_ssh_keys(catalog, &overlay);
    let runs = ace_core::svs::runs::RunsConfig::from_section(&overlay.svs.runs)
        .map_err(anyhow::Error::msg)
        .context("the overlay's svs.runs section")?;
    // SVS's hook, ace3's `svs_alert_tagger`, judges an alert at the end of a pass (PLAN.md 7.10 batch 6)
    let hooks = hooks.with_svs(ace_core::svs::attribution::HookConfig {
        attribution_extra: runs.windows.attribution_extra,
    });
    for name in hooks.names() {
        tracing::info!(hook = name, "running a hook in the core");
    }
    for (name, repository) in &catalog.repositories {
        tracing::info!(repository = name, branch = %repository.branch, "svs reads its test catalog from this repository");
    }
    // alert routing (PLAN.md 7.13): the built-in router, the binary's and the overlay's
    let routers = app
        .alert_routers(&overlay)
        .map_err(anyhow::Error::msg)
        .context("the overlay's alert_routers section")?;
    for (name, priority) in routers.names() {
        tracing::info!(router = name, priority, "routing alerts with this router");
    }
    // the modules' declarations of what they take, applied or only audited (PLAN.md decision 23)
    let takes = ace_core::takes::TakesMode::from_env().map_err(anyhow::Error::msg)?;
    if takes == ace_core::takes::TakesMode::Audit {
        tracing::warn!(
            "ACE_RS_TAKES_AUDIT is set: every task is queued, and the ones a module's declaration declines are marked"
        );
    }
    for component in components.iter().filter(|c| !c.takes.is_everything()) {
        tracing::info!(module = %component.key, takes = %component.takes, "the module declares what it takes");
    }
    // the observables no module analyzes, ace3's `observable_exclusions`
    let exclusions = crate::cli::exclusions(&overlay)?;
    for (kind, values) in exclusions.iter() {
        tracing::info!(r#type = kind, values = ?values, "no module analyzes these observables");
    }
    // the analysis cache, ace3's `analysis_cache` (PLAN.md decision 26)
    let cache = crate::cli::analysis_cache(&overlay, &components)?;
    // a limit naming a module the binary hasn't leaves what it limits unanalyzed (PLAN.md decision 59)
    for unknown in app.unknown_limits(&components, &hooks) {
        tracing::warn!("{unknown}: what it limits is analyzed by nothing");
    }
    // the same rules the orchestrator holds: a reload is seen by both
    let rules_file = hooks.modifier().filter(|m| m.has_file()).cloned();
    let orchestrator = Orchestrator::new(Catalog::of(components), modes)
        .with_hooks(hooks)
        .with_takes(takes)
        .with_exclusions(exclusions)
        .with_cache(cache);
    // a pool that lists a module leases its overlay instances too
    // the remediators, probes and collectors the pools host decide their actions' tries (PLAN.md 7.9),
    // those the overlay turns on (decision 28)
    let actions = app
        .action_catalog_for(&overlay)
        .map_err(anyhow::Error::msg)
        .context("the action handlers")?;
    let api_config = if mode.runs_core() {
        let task_token_key = match ace_core::task_token::TaskTokenKey::from_env()
            .map_err(anyhow::Error::msg)
            .context(ace_core::task_token::TASK_TOKEN_KEY_VAR)?
        {
            Some(key) => key,
            None => {
                tracing::warn!(
                    "{} isn't set: generated an ephemeral per-process task token key (set it identically on all core replicas in multi-core deployments)",
                    ace_core::task_token::TASK_TOKEN_KEY_VAR
                );
                ace_core::task_token::TaskTokenKey::random()
            }
        };
        let task_token_ttl = match std::env::var(ace_core::task_token::TASK_TOKEN_TTL_SECONDS_VAR) {
            Ok(raw) if !raw.trim().is_empty() => {
                let secs: u64 = raw.trim().parse().with_context(|| {
                    format!(
                        "{} must be a positive integer (got {raw:?})",
                        ace_core::task_token::TASK_TOKEN_TTL_SECONDS_VAR
                    )
                })?;
                anyhow::ensure!(
                    secs > 0,
                    "{} must be > 0",
                    ace_core::task_token::TASK_TOKEN_TTL_SECONDS_VAR
                );
                Duration::from_secs(secs)
            }
            _ => ace_core::task_token::DEFAULT_TASK_TOKEN_TTL,
        };
        let config = ApiConfig::from_env(&app.pool_list())
            .with_instances(&orchestrator.catalog())
            .archive(archive_config.clone())
            .actions(actions.clone())
            // what SVS's capture reads as graded (PLAN.md 7.10)
            .classified(tp.iter().chain(&fp).cloned())
            .task_token_key(task_token_key)
            .task_token_ttl(task_token_ttl);
        for pool in &config.pools {
            tracing::info!(pool = %pool.name, modules = ?pool.modules, "serving a pool");
        }
        Some(config)
    } else {
        None
    };
    // the alert automation rules (PLAN.md 7.22): a rule that fails its checks is logged and doesn't run
    let automation =
        ace_service::AlertAutomation::load(&overlay.alert_automation, &dispositions, &actions)
            .map_err(anyhow::Error::msg)
            .context("the overlay's alert_automation section")?;
    // the types the alert list's Commonalities panel lists first (PLAN.md 7.23)
    let ranking =
        ace_service::commonalities::Ranking::new(overlay.gui.commonalities_priority_types.clone());
    for name in ranking.types() {
        if name.parse::<ace_results::ObservableKind>().is_err() {
            tracing::warn!(r#type = %name, "gui.commonalities_priority_types names a type this node doesn't have, which ranks nothing until a types file adds it");
        }
    }
    let service = ace_service::Service::new(db.clone(), orchestrator.clone())
        .with_alert_automation(automation)
        .with_commonality_ranking(ranking)
        .with_actions(actions)
        .with_dispositions(dispositions)
        .with_log_search(log_search)
        // the GUI's deletion of an SVS sample purges its bytes (PLAN.md 7.10)
        .with_bucket(bucket.clone())
        .with_validation(validation.clone())
        .with_catalog(catalog)
        // coverage is computed against the pinned ATT&CK release (PLAN.md 7.10 batch 8)
        .with_attack_catalog(attack)
        .with_runs(runs)
        .with_routers(routers)
        // what an analyst may add to an observable (PLAN.md decision 31)
        .with_directives(
            app.directive_list()
                .map_err(|e| anyhow::anyhow!("the binary's directives: {e}"))?,
        );
    if mode.runs_core() {
        crate::user::bootstrap_first_user_from_env(&service).await?;
    }
    // the AI investigation API (PLAN.md 7.15) is `ace serve-ai`'s, a process of its own
    crate::ai::custody::not_ace_serve_s(&overlay).map_err(anyhow::Error::msg)?;
    // search (PLAN.md 7.11): the index in Postgres, with the embedding model the image carries. The
    // model is read here once, each file checked against its pinned hash, and nothing is downloaded.
    // With no model named, alerts aren't indexed and a search runs its exact lane and its listings.
    let search_model = tokio::task::spawn_blocking(ace_search::Model::from_env)
        .await
        .context("loading the embedding model")?
        .with_context(|| format!("the embedding model {} names", ace_search::model::MODEL_VAR))?;
    let indexing = search_model.is_some();
    let service = match search_model {
        Some(model) => {
            tracing::info!(
                model = ace_search::model::MODEL_NAME,
                "search embeds with this model, in this process"
            );
            service.with_search(
                std::sync::Arc::new(ace_search::PgIndex::new(
                    db.clone(),
                    Some(bucket.clone()),
                    model,
                )),
                ace_service::search::SearchConfig::default(),
            )
        }
        None => {
            tracing::warn!(
                "{} isn't set: alerts aren't indexed, and a search finds exact matches only",
                ace_search::model::MODEL_VAR
            );
            service
        }
    };
    // each scan runs in this binary again, contained (`ace yara replay --contained`)
    let validators = (mode.runs_core() && !validation.repositories.is_empty())
        .then(|| -> Result<ace_core::svs::validations::Workers> {
            let replayer = ace_core::svs::yara::replay::Replayer {
                db: db.clone(),
                bucket: bucket.clone(),
                config: validation.clone(),
                tp: tp.clone(),
                fp: fp.clone(),
                child: ace_core::svs::yara::replay::Child::this_binary()
                    .map_err(anyhow::Error::msg)?,
            };
            let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "core".to_owned());
            Ok(ace_core::svs::validations::Workers {
                db: db.clone(),
                config: validation.clone(),
                replay: std::sync::Arc::new(replayer),
                tp: tp.clone(),
                fp: fp.clone(),
                node: format!("{host}/{}", std::process::id()),
            })
        })
        .transpose()?;
    let run_scheduler = scheduler_enabled().map_err(anyhow::Error::msg)?;
    let scheduler = if mode.runs_core() && run_scheduler {
        Some(
            crate::scheduler::Scheduler::new(
                db.clone(),
                service.clone(),
                bucket.clone(),
                scheduled,
            )
            .with_overlay(overlay.clone())
            .with_archive(archive_config),
        )
    } else {
        if mode.runs_core() {
            tracing::info!("in-process scheduler disabled via {SCHEDULER_VAR}");
        }
        None
    };
    let routing_service = service.clone();
    let indexing_service = service.clone();
    let hooks_orchestrator = orchestrator.clone();

    let web_router = if mode.runs_web() {
        let web_config = ace_api::WebConfig::from_env().map_err(anyhow::Error::msg)?;
        for (module, name, version) in app.modules_without_a_view() {
            tracing::warn!(
                module,
                name,
                version,
                "a module's results have no analysis view, so they draw as JSON"
            );
        }
        let gui = ace_gui::Gui::new(service.clone(), web_config.transport)
            .with_sse_keepalive(sse_keepalive())
            .with_shutdown(stop.clone())
            .with_views(app.views().clone())
            .with_actions(app.actions().clone())
            .with_alert_actions(alert_actions)
            .with_summaries(app.alert_summaries().clone())
            .with_icons(app.pivot_link_icons().clone())
            .with_submission_limits(ace_gui::analyze::SubmissionLimits {
                max_bytes: web_config.max_submission_bytes,
                max_files: web_config.max_submitted_files,
            });
        let web = ace_api::Web::new(service, bucket.clone(), web_config)
            .with_email_archive(archive)
            .with_hunts(ace_api::HuntSupport {
                types: app.hunt_types().to_vec(),
                valid_type: |t| t.parse::<ace_results::ObservableKind>().is_ok(),
                // with their connections' settings and none of their secrets, which only `ace hunter`
                // holds (PLAN.md 2.24)
                command_types: std::sync::Arc::new(
                    app.command_types_for(&overlay, &ace_sdk::Secrets::new()),
                ),
                // the same for the query sources, which refuse to run a query here (decision 40)
                sources: std::sync::Arc::new(crate::hunter::validation_sources(app, &overlay)),
            });
        Some(web.router().merge(gui.router()))
    } else {
        None
    };

    let sqs_dispatcher = match api_config.as_ref() {
        Some(config) => match ace_core::sqs::SqsSettings::from_env_for_pools(&config.pools)
            .context("SQS delivery configuration")?
        {
            Some(settings) => {
                let input_modules = orchestrator
                    .catalog()
                    .iter()
                    .filter(|c| {
                        c.manifest.kind == ace_sdk::ModuleKind::Parser
                            || c.manifest.reads_input_file
                    })
                    .map(|c| c.key.clone())
                    .collect();
                Some(
                    ace_core::sqs::SqsDispatcher::new(db.clone(), &settings)
                        .await
                        .context("building SQS dispatcher")?
                        .with_bucket(bucket.clone(), config.url_expiry)
                        .with_input_modules(input_modules)
                        .with_task_tokens(
                            config.task_token_key_ref().clone(),
                            config.task_token_ttl,
                        ),
                )
            }
            None => None,
        },
        None => None,
    };
    let api = match api_config {
        Some(config) => Some(Api::new(db.clone(), bucket.clone(), orchestrator, config).await?),
        None => None,
    };
    let stopping_api = api.clone();

    // a file's type step whose lease runs out on its last attempt ends as any other end of it does
    let sqs_task = sqs_dispatcher
        .map(|dispatcher| tokio::spawn(dispatcher.run(Duration::from_secs(5), stop.clone())));
    let reaper = api.as_ref().map(|api| {
        tokio::spawn(run_reaper(
            db.clone(),
            Duration::from_secs(5),
            stop.clone(),
            Some(api.task_ended()),
        ))
    });
    let recorder = mode.runs_core().then(|| {
        tokio::spawn(ace_core::yara_qa::run_recorder(
            ace_core::yara_qa::recorder_worker(db.clone()),
            bucket.clone(),
            Duration::from_secs(5),
            stop.clone(),
        ))
    });
    let s3_files_watcher = s3_files_settings.map(|settings| {
        tokio::spawn(crate::s3_config::watch_mirrored_files(
            mirrored_files,
            settings,
            crate::s3_config::poll_interval(),
            stop.clone(),
        ))
    });
    let s3_signatures_watcher = s3_signatures.map(|(prefix, dest, state, settings)| {
        tokio::spawn(crate::s3_config::watch_signatures_s3(
            prefix,
            dest,
            state,
            settings,
            crate::s3_config::poll_interval(),
            stop.clone(),
        ))
    });
    // the observable modifier's rules file, read again when it changes, as ace3 watches it
    let rules_watcher = rules_file.map(|rules| {
        tokio::spawn(ace_core::hooks::watch_rules(
            rules,
            RULES_FILE_POLL,
            stop.clone(),
        ))
    });
    // the modules' settings files, read again when they change, so the core's declarations and
    // cache periods follow what the pools now run (PLAN.md decision 65)
    let settings_watcher = {
        let orchestrator = hooks_orchestrator.clone();
        let manifests = app.registry().manifests();
        let overlay = overlay.clone();
        let files = ace_sdk::overlay::settings_files(&overlay);
        let stop = stop.clone();
        tokio::spawn(async move {
            crate::pools::on_settings_change(files, stop, &|files| match overlay
                .components(&manifests)
            {
                Ok(components) => {
                    orchestrator.replace_catalog(Catalog::of(components));
                    tracing::info!(
                        ?files,
                        "a settings file changed; the core's catalog is made again with it"
                    );
                }
                Err(e) => tracing::error!(
                    ?files,
                    "a settings file changed and the overlay's components don't load, so the \
                         catalog running stays: {e}"
                ),
            })
            .await
        })
    };
    let hook_runner = mode.runs_core().then(|| {
        tokio::spawn(ace_core::hooks::run_worker(
            hooks_orchestrator,
            ace_core::hooks::hooks_worker(db.clone()),
            Duration::from_secs(5),
            stop.clone(),
        ))
    });
    let router = mode.runs_core().then(|| {
        tokio::spawn(ace_service::routing::run_worker(
            routing_service,
            Duration::from_secs(5),
            stop.clone(),
        ))
    });
    let indexer = (mode.runs_core() && indexing).then(|| {
        tokio::spawn(ace_service::search::run_worker(
            indexing_service,
            Duration::from_secs(5),
            stop.clone(),
        ))
    });
    let scheduler = scheduler.map(|scheduler| tokio::spawn(scheduler.run(stop.clone())));
    let validators = validators.map(|workers| tokio::spawn(workers.run(stop.clone())));
    let builder = signatures.map(|repo| {
        let every = std::env::var("ACE_RS_RULESET_POLL_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(60);
        tracing::info!(repo = %repo.repo.display(), every, "building rulesets");
        tokio::spawn(run_builder(
            db,
            bucket,
            repo,
            yara_export,
            Duration::from_secs(every),
            stop.clone(),
        ))
    });
    let server = match (api_listener, api) {
        (Some(listener), Some(api)) => {
            let stopping = stop.clone();
            Some(tokio::spawn(ace_core::api::serve(
                listener,
                api,
                async move {
                    stopping.cancelled().await;
                },
            )))
        }
        _ => None,
    };
    let web_server = match (web_listener, web_router) {
        (Some(listener), Some(router)) => {
            let stopping = stop.clone();
            Some(tokio::spawn(ace_api::serve(listener, router, async move {
                stopping.cancelled().await;
            })))
        }
        _ => None,
    };

    stop.cancelled().await;
    if let Some(stopping_api) = stopping_api {
        stopping_api.shut_down();
    }
    // a lease request may wait up to its limit for a task; shutdown waits no longer than this
    if let Some(server) = server {
        match tokio::time::timeout(SHUTDOWN_DEADLINE, server).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => tracing::error!("serving failed: {e:#}"),
            Ok(Err(e)) => tracing::error!("the server's task failed: {e:#}"),
            Err(_) => tracing::warn!("requests were still open at the shutdown deadline"),
        }
    }
    if let Some(web_server) = web_server {
        match tokio::time::timeout(Duration::from_secs(5), web_server).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => tracing::error!("serving the JSON API failed: {e:#}"),
            Ok(Err(e)) => tracing::error!("the JSON API's task failed: {e:#}"),
            Err(_) => {
                tracing::warn!("JSON API requests were still open 5 seconds after the deadline")
            }
        }
    }
    join_workers([
        ("SQS dispatcher", Duration::from_secs(5), sqs_task),
        ("reaper", Duration::from_secs(5), reaper),
        ("QA recorder", Duration::from_secs(5), recorder),
        (
            "S3 config files watcher",
            Duration::from_secs(5),
            s3_files_watcher,
        ),
        (
            "S3 signatures watcher",
            Duration::from_secs(5),
            s3_signatures_watcher,
        ),
        ("rules file watcher", Duration::from_secs(5), rules_watcher),
        (
            "settings files watcher",
            Duration::from_secs(5),
            Some(settings_watcher),
        ),
        ("hooks worker", Duration::from_secs(5), hook_runner),
        ("routing worker", Duration::from_secs(5), router),
        // an alert the indexer was embedding stays due: its claim lapses, and the next start takes it
        ("search indexer", Duration::from_secs(5), indexer),
        // the scheduler stops its running tasks and waits STOP_WAIT for their ends to be recorded
        (
            "scheduler",
            crate::scheduler::STOP_WAIT + Duration::from_secs(5),
            scheduler,
        ),
        // a running validation's scan is killed and the validation goes back to the queue
        (
            "svs validation workers",
            Duration::from_secs(10),
            validators,
        ),
        ("ruleset builder", Duration::from_secs(5), builder),
    ])
    .await;
    Ok(ExitCode::SUCCESS)
}

/// Joins every background worker handle concurrently, each bounded by its own `timeout`.
///
/// Every worker shares the same `CancellationToken` and already begins stopping at once, so
/// polling them concurrently bounds the worker shutdown phase at `max(timeouts)` (15 s) instead of
/// `sum(timeouts)` (80 s).
async fn join_workers(
    workers: impl IntoIterator<Item = (&'static str, Duration, Option<tokio::task::JoinHandle<()>>)>,
) {
    let mut pending: Vec<_> = workers
        .into_iter()
        .filter_map(|(name, timeout, handle)| {
            handle.map(|handle| Box::pin(join_worker(name, timeout, handle)))
        })
        .collect();
    // Each inner future is bounded by `join_worker`'s `tokio::time::timeout`.
    std::future::poll_fn(|cx| {
        pending.retain_mut(|fut| std::future::Future::poll(fut.as_mut(), cx).is_pending());
        if pending.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// Waits up to `timeout` for a background worker task to finish during shutdown.
///
/// Logs an `ERROR` record if the task panicked or was aborted, and a `WARN` record if it did not
/// stop before `timeout`.
async fn join_worker(name: &str, timeout: Duration, handle: tokio::task::JoinHandle<()>) {
    match tokio::time::timeout(timeout, handle).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!(
            worker = name,
            error = &e as &dyn std::error::Error,
            "worker task failed during shutdown"
        ),
        Err(_) => tracing::warn!(
            worker = name,
            timeout = ?timeout,
            "worker task didn't stop within {timeout:?}"
        ),
    }
}

/// Returns at SIGTERM or SIGINT.
pub(crate) async fn wait_for_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(e) => {
            tracing::error!("no SIGTERM handler: {e}");
            if let Err(e) = tokio::signal::ctrl_c().await {
                tracing::error!("waiting for a signal failed: {e}");
            }
        }
    }
    tracing::info!("stopping");
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_bucket(db: &Db) -> (Bucket, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("cache dir");
        let store = Store::new(
            &BucketConfig::from_env().expect("ACE_RS_BUCKET_*"),
            NodeCache::new(dir.path(), 1 << 28).expect("cache"),
        )
        .await;
        (
            Bucket::new(db.clone(), store, BucketSettings::default()),
            dir,
        )
    }

    #[test]
    fn serve_mode_parses_env_values_and_rejects_unknown() {
        assert_eq!(ServeMode::from_str_opt(None).unwrap(), ServeMode::All);
        assert_eq!(ServeMode::from_str_opt(Some("")).unwrap(), ServeMode::All);
        assert_eq!(
            ServeMode::from_str_opt(Some("all")).unwrap(),
            ServeMode::All
        );
        assert_eq!(
            ServeMode::from_str_opt(Some("CORE")).unwrap(),
            ServeMode::Core
        );
        assert_eq!(
            ServeMode::from_str_opt(Some(" web ")).unwrap(),
            ServeMode::Web
        );
        assert!(ServeMode::from_str_opt(Some("worker")).is_err());

        assert!(ServeMode::All.runs_core() && ServeMode::All.runs_web());
        assert!(ServeMode::Core.runs_core() && !ServeMode::Core.runs_web());
        assert!(!ServeMode::Web.runs_core() && ServeMode::Web.runs_web());
    }

    /// PLAN.md 8.5 / 0007 *Fargate*: `ServeMode::Core` serves only the internal lease API and
    /// background workers, never the JSON API or GUI.
    #[tokio::test]
    async fn serve_mode_core_serves_only_internal_api_and_workers() {
        ace_results::install_types(&[]).expect("types");
        let test_db = ace_core::testing::TestDb::new().await;
        let db = test_db.db().clone();
        let (bucket, _cache) = test_bucket(&db).await;

        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind api");
        let addr = api_listener.local_addr().expect("addr");
        let stop = CancellationToken::new();
        let stopping = stop.clone();

        let task = tokio::spawn(async move {
            let app = App::new();
            serve_with(
                &app,
                ServeMode::Core,
                db,
                bucket,
                Some(api_listener),
                None,
                stopping,
            )
            .await
        });

        let http = reqwest::Client::new();
        // Wait for the lease API listener to answer /healthz.
        let started = std::time::Instant::now();
        loop {
            if let Ok(resp) = http.get(format!("http://{addr}/healthz")).send().await {
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "core lease API did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // JSON API and GUI routes are not served in core mode.
        let ping = http
            .get(format!("http://{addr}/api/health/v1/ping"))
            .send()
            .await
            .expect("ping");
        assert_eq!(ping.status(), reqwest::StatusCode::NOT_FOUND);
        let login = http
            .get(format!("http://{addr}/login"))
            .send()
            .await
            .expect("login");
        assert_eq!(login.status(), reqwest::StatusCode::NOT_FOUND);

        stop.cancel();
        let code = tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("core mode stopped cleanly")
            .expect("core task did not panic")
            .expect("core returned Ok");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    /// PLAN.md 8.5 / 0007 *Fargate*: `ServeMode::Web` serves only the public JSON API and GUI,
    /// without binding or serving the internal lease API or running background core workers.
    #[tokio::test]
    async fn serve_mode_web_serves_only_json_api_and_gui_without_lease_api() {
        ace_results::install_types(&[]).expect("types");
        let test_db = ace_core::testing::TestDb::new().await;
        let db = test_db.db().clone();
        let (bucket, _cache) = test_bucket(&db).await;

        let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind web");
        let addr = web_listener.local_addr().expect("addr");
        let stop = CancellationToken::new();
        let stopping = stop.clone();

        let task = tokio::spawn(async move {
            let app = App::new();
            serve_with(
                &app,
                ServeMode::Web,
                db,
                bucket,
                None,
                Some(web_listener),
                stopping,
            )
            .await
        });

        let http = reqwest::Client::new();
        // Wait for the web listener to answer /api/health/v1/ping.
        let started = std::time::Instant::now();
        loop {
            if let Ok(resp) = http
                .get(format!("http://{addr}/api/health/v1/ping"))
                .send()
                .await
            {
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "web listener did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // GUI is served on the web listener.
        let login = http
            .get(format!("http://{addr}/login"))
            .send()
            .await
            .expect("login");
        assert_eq!(login.status(), reqwest::StatusCode::OK);

        // Internal lease API routes are not mounted in web mode.
        let healthz = http
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .expect("healthz");
        assert_eq!(healthz.status(), reqwest::StatusCode::NOT_FOUND);
        let lease = http
            .post(format!("http://{addr}/api/worker/v1/lease"))
            .send()
            .await
            .expect("lease");
        assert_eq!(lease.status(), reqwest::StatusCode::NOT_FOUND);

        stop.cancel();
        let code = tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("web mode stopped cleanly")
            .expect("web task did not panic")
            .expect("web returned Ok");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    /// Issue #107: cancelling `stop` closes open `/alerts/{id}/live` SSE streams with EOF so
    /// `web_server` drains cleanly instead of stalling for the 5-second timeout.
    #[tokio::test]
    async fn serve_mode_web_drains_open_live_alert_stream_on_shutdown() {
        ace_results::install_types(&[]).expect("types");
        let captured = ace_testkit::LogCapture::this_thread();
        let test_db = ace_core::testing::TestDb::new().await;
        let db = test_db.db().clone();
        let (bucket, _cache) = test_bucket(&db).await;

        let setup_service = ace_service::Service::new(
            db.clone(),
            Orchestrator::new(Catalog::new(vec![]), ace_core::modes::Modes::ace3()),
        );
        let bootstrap = ace_service::Actor::Internal {
            id: ace_service::Component::new("bootstrap").expect("component"),
        };
        let alice_id = setup_service
            .create_user(
                &bootstrap,
                &ace_service::Username::new("alice").expect("username"),
                ace_service::Password::new("correct horse battery staple"),
                &ace_service::Profile::default(),
            )
            .await
            .expect("creates user");
        setup_service
            .grant(
                &bootstrap,
                &ace_service::Holder::User(alice_id),
                &ace_service::PermissionPattern::new("alert", "read").expect("pattern"),
                ace_service::Effect::Allow,
            )
            .await
            .expect("grants alert:read");

        let root = ace_core::tree::NewRoot {
            description: "Shutdown stream test".to_owned(),
            ..ace_core::tree::NewRoot::new("correlation")
        };
        let mut tx = db.begin().await.expect("begins");
        ace_core::tree::create_root(&mut tx, &root)
            .await
            .expect("creates root");
        tx.commit().await.expect("commits");
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(root.id)
            .execute(db.pool())
            .await
            .expect("marks alerted");

        let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind web");
        let addr = web_listener.local_addr().expect("addr");
        let origin = format!("http://{addr}");
        let stop = CancellationToken::new();
        let stopping = stop.clone();

        let task = tokio::spawn(async move {
            let app = App::new();
            serve_with(
                &app,
                ServeMode::Web,
                db,
                bucket,
                None,
                Some(web_listener),
                stopping,
            )
            .await
        });

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        // Wait for the web listener to answer /api/health/v1/ping.
        let started = std::time::Instant::now();
        loop {
            if let Ok(resp) = http
                .get(format!("{origin}/api/health/v1/ping"))
                .send()
                .await
            {
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "web listener did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let login = http
            .post(format!("{origin}/login"))
            .header("origin", &origin)
            .header("content-type", "application/x-www-form-urlencoded")
            .body("username=alice&password=correct+horse+battery+staple")
            .send()
            .await
            .expect("login answered");
        assert_eq!(login.status(), reqwest::StatusCode::SEE_OTHER);
        let session_cookie = login
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|raw| {
                raw.split(';')
                    .next()
                    .filter(|s| s.starts_with("ace_rs_session="))
            })
            .expect("session cookie")
            .to_owned();

        let mut stream = http
            .get(format!("{origin}/alerts/{}/live", root.id))
            .header("cookie", &session_cookie)
            .header("datastar-request", "true")
            .send()
            .await
            .expect("live stream answered");
        assert_eq!(stream.status(), reqwest::StatusCode::OK);
        // Wait for the initial tree event so the stream is actively parked in `Streaming::next`.
        let first = tokio::time::timeout(Duration::from_secs(15), stream.chunk())
            .await
            .expect("initial SSE chunk arrived")
            .expect("chunk ok")
            .expect("non-empty initial chunk");
        assert!(
            String::from_utf8_lossy(&first).contains("datastar-patch-elements"),
            "expected initial tree patch"
        );

        captured.clear();
        stop.cancel();

        // Drain any remaining chunks and expect clean EOF.
        let eof = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(_chunk) = stream.chunk().await.expect("chunk ok") {}
        })
        .await;
        assert!(
            eof.is_ok(),
            "live alert stream did not end with EOF on shutdown"
        );

        let code = tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .expect("web mode stopped cleanly")
            .expect("web task did not panic")
            .expect("web returned Ok");
        assert_eq!(code, ExitCode::SUCCESS);

        let logs = captured.text();
        assert!(
            logs.contains("an alert stream ended on shutdown")
                && logs.contains(&format!("root={}", root.id)),
            "expected stream shutdown log for root {} in:\n{logs}",
            root.id
        );
        assert!(
            !logs.contains("JSON API requests were still open 5 seconds after the deadline"),
            "web_server stalled on shutdown:\n{logs}"
        );
    }

    #[test]
    fn scheduler_enabled_opt_defaults_true_and_parses_booleans() {
        assert_eq!(scheduler_enabled_opt(None), Ok(true));
        assert_eq!(scheduler_enabled_opt(Some("")), Ok(true));
        assert_eq!(scheduler_enabled_opt(Some("true")), Ok(true));
        assert_eq!(scheduler_enabled_opt(Some("1")), Ok(true));
        assert_eq!(scheduler_enabled_opt(Some("FALSE")), Ok(false));
        assert_eq!(scheduler_enabled_opt(Some("0")), Ok(false));
        assert_eq!(scheduler_enabled_opt(Some("no")), Ok(false));
        assert!(scheduler_enabled_opt(Some("maybe")).is_err());
    }

    #[tokio::test]
    async fn join_worker_logs_nothing_when_worker_stops_cleanly() {
        let captured = ace_testkit::LogCapture::this_thread();
        let handle = tokio::spawn(async {});

        join_worker("reaper", Duration::from_secs(5), handle).await;

        let logs = captured.text();
        assert!(logs.is_empty(), "expected no logs, got:\n{logs}");
    }

    #[tokio::test]
    async fn join_worker_logs_error_when_worker_panics() {
        let captured = ace_testkit::LogCapture::this_thread();
        let handle = tokio::spawn(async {
            panic!("worker exploded");
        });

        join_worker("reaper", Duration::from_secs(5), handle).await;

        let logs = captured.text();
        assert!(
            logs.contains("ERROR")
                && !logs.contains("WARN")
                && logs.contains("worker=\"reaper\"")
                && logs.contains("worker exploded"),
            "expected ERROR record naming worker and panic reason, got:\n{logs}"
        );
    }

    #[tokio::test]
    async fn join_worker_logs_error_when_worker_is_aborted() {
        let captured = ace_testkit::LogCapture::this_thread();
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();

        join_worker("routing worker", Duration::from_secs(5), handle).await;

        let logs = captured.text();
        assert!(
            logs.contains("ERROR")
                && !logs.contains("WARN")
                && logs.contains("worker=\"routing worker\"")
                && logs.contains("cancelled"),
            "expected ERROR record naming worker and cancellation reason, got:\n{logs}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn join_worker_warns_when_worker_exceeds_timeout() {
        let captured = ace_testkit::LogCapture::this_thread();
        let handle = tokio::spawn(std::future::pending::<()>());
        let abort = handle.abort_handle();

        join_worker("scheduler", Duration::from_secs(15), handle).await;
        abort.abort();

        let logs = captured.text();
        assert!(
            logs.contains("WARN")
                && !logs.contains("ERROR")
                && logs.contains("worker=\"scheduler\"")
                && logs.contains("15s"),
            "expected WARN record naming worker and timeout, got:\n{logs}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn join_workers_waits_concurrently_up_to_longest_timeout() {
        let captured = ace_testkit::LogCapture::this_thread();
        let specs = [
            ("SQS dispatcher", Duration::from_secs(5)),
            ("reaper", Duration::from_secs(5)),
            ("QA recorder", Duration::from_secs(5)),
            ("S3 config files watcher", Duration::from_secs(5)),
            ("S3 signatures watcher", Duration::from_secs(5)),
            ("rules file watcher", Duration::from_secs(5)),
            ("settings files watcher", Duration::from_secs(5)),
            ("hooks worker", Duration::from_secs(5)),
            ("routing worker", Duration::from_secs(5)),
            ("search indexer", Duration::from_secs(5)),
            (
                "scheduler",
                crate::scheduler::STOP_WAIT + Duration::from_secs(5),
            ),
            ("svs validation workers", Duration::from_secs(10)),
            ("ruleset builder", Duration::from_secs(5)),
        ];
        let mut aborts = Vec::with_capacity(specs.len());
        let workers: Vec<_> = specs
            .iter()
            .map(|&(name, timeout)| {
                let handle = tokio::spawn(std::future::pending::<()>());
                aborts.push(handle.abort_handle());
                (name, timeout, Some(handle))
            })
            .collect();

        let started = tokio::time::Instant::now();
        let longest = crate::scheduler::STOP_WAIT + Duration::from_secs(5);
        // Under paused Tokio time, sequential joins sum to 80s while concurrent joins finish at
        // max(timeouts) (15s).
        let completed =
            tokio::time::timeout(longest + Duration::from_secs(1), join_workers(workers)).await;
        for abort in aborts {
            abort.abort();
        }
        assert!(
            completed.is_ok(),
            "join_workers exceeded max worker timeout ({longest:?}) under paused time: took {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() >= longest,
            "join_workers returned before the longest timeout ({longest:?}): took {:?}",
            started.elapsed()
        );

        let logs = captured.text();
        assert!(!logs.contains("ERROR"), "unexpected ERROR logs:\n{logs}");
        for &(name, _) in &specs {
            assert!(
                logs.contains(&format!("worker=\"{name}\"")),
                "expected WARN log for worker {name:?} in:\n{logs}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn join_workers_logs_errors_and_warnings_across_mixed_worker_outcomes() {
        let captured = ace_testkit::LogCapture::this_thread();
        let clean = tokio::spawn(async {});
        let panicked = tokio::spawn(async {
            panic!("worker exploded");
        });
        let aborted = tokio::spawn(std::future::pending::<()>());
        aborted.abort();
        let hung_short = tokio::spawn(std::future::pending::<()>());
        let hung_long = tokio::spawn(std::future::pending::<()>());
        let abort_short = hung_short.abort_handle();
        let abort_long = hung_long.abort_handle();

        let started = tokio::time::Instant::now();
        let longest = Duration::from_secs(15);
        let completed = tokio::time::timeout(
            longest + Duration::from_secs(1),
            join_workers([
                ("absent worker", Duration::from_secs(5), None),
                ("QA recorder", Duration::from_secs(5), Some(clean)),
                ("reaper", Duration::from_secs(5), Some(panicked)),
                ("routing worker", Duration::from_secs(5), Some(aborted)),
                (
                    "svs validation workers",
                    Duration::from_secs(10),
                    Some(hung_short),
                ),
                ("scheduler", longest, Some(hung_long)),
            ]),
        )
        .await;
        abort_short.abort();
        abort_long.abort();

        assert!(
            completed.is_ok(),
            "join_workers exceeded max worker timeout ({longest:?}): took {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() >= longest,
            "join_workers returned before longest timeout ({longest:?}): took {:?}",
            started.elapsed()
        );

        let logs = captured.text();
        assert!(!logs.contains("absent worker"), "unexpected log:\n{logs}");
        assert!(!logs.contains("QA recorder"), "unexpected log:\n{logs}");
        let line_for = |worker: &str| -> &str {
            logs.lines()
                .find(|line| line.contains(&format!("worker=\"{worker}\"")))
                .unwrap_or_else(|| panic!("missing log for worker {worker:?} in:\n{logs}"))
        };
        let reaper_line = line_for("reaper");
        assert!(
            reaper_line.contains("ERROR") && reaper_line.contains("worker exploded"),
            "expected ERROR with panic reason for reaper, got: {reaper_line}"
        );
        let router_line = line_for("routing worker");
        assert!(
            router_line.contains("ERROR") && router_line.contains("cancelled"),
            "expected ERROR with cancel reason for routing worker, got: {router_line}"
        );
        let validators_line = line_for("svs validation workers");
        assert!(
            validators_line.contains("WARN") && validators_line.contains("10s"),
            "expected WARN with 10s timeout for svs validation workers, got: {validators_line}"
        );
        let scheduler_line = line_for("scheduler");
        assert!(
            scheduler_line.contains("WARN") && scheduler_line.contains("15s"),
            "expected WARN with 15s timeout for scheduler, got: {scheduler_line}"
        );
    }
}
