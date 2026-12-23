//! `ace data-health`: the scheduled data health jobs (ace3's `data_health_monitor/service.py`).
//! The parser watches and the full check run on their intervals, a check also soon after the
//! signatures checkout changes, and analysts' verifications run within seconds. Findings and parser
//! changes are routed as the checkout's `routes.yaml` says. It needs a plugin set
//! ([`crate::App::data_health`]) and the overlay's `data_health:` section.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ace_data_health::check::{CheckOptions, Checked, check_source};
use ace_data_health::evidence::{finding_evidence, parser_evidence, tunable};
use ace_data_health::expect::Expectations;
use ace_data_health::judge::report;
use ace_data_health::lifecycle::{self, Scope, State, Tracked, Tracking};
use ace_data_health::parsers::{self, ParserChange, ParserProvider, WatchOptions};
use ace_data_health::profile::ProfileRecord;
use ace_data_health::report::{Report, Severity, Status};
use ace_data_health::routing::{Routing, Subject, SubjectKind, Target};
use ace_data_health::rules::HealthRules;
use ace_data_health::senders::{self, SendersConfig};
use ace_data_health::signatures::{Role, Signatures};
use ace_data_health::{Plugins, Source};
use ace_service::data_health::{DataHealthStore, TUNING_MONITOR, Verification, VerificationKind};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::App;

/// What builds a site's data health plugins from the overlay's `data_health.plugins`.
pub type PluginsFactory =
    Arc<dyn Fn(&BTreeMap<String, String>) -> Result<Plugins, String> + Send + Sync>;

const CHECK_JOB: &str = "check";
/// How long a parser change is offered to its route, so a failed delivery is retried.
const CHANGE_ROUTING_WINDOW: TimeDelta = TimeDelta::days(7);
const TICK: Duration = Duration::from_secs(60);
/// How soon a verification an analyst asked for starts.
const VERIFY_TICK: Duration = Duration::from_secs(5);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// What a health check reads from the checkout, whose change brings the next check forward.
const CHECK_INPUTS: [&str; 3] = ["hunts", "docs", "analyst_data/data_health"];
const DATA_HEALTH_DIR: &str = "analyst_data/data_health";

#[derive(Debug, Clone, Copy)]
struct Settings {
    tracking: Tracking,
    check_interval: TimeDelta,
    check_timeout: Duration,
    check_on_change: Option<TimeDelta>,
    parsers_interval: TimeDelta,
    parsers_timeout: Duration,
    pins_per_run: usize,
}

/// A scheduled job: a parser watch (with its provider) or the check.
struct Job {
    name: String,
    provider: Option<Arc<dyn ParserProvider>>,
    interval: TimeDelta,
}

struct Process {
    settings: Settings,
    signatures_root: PathBuf,
    disabled_parsers: BTreeSet<String>,
    plugins: Plugins,
    store: DataHealthStore,
    service: ace_service::Service,
    bucket: ace_core::bucket::Bucket,
    actor: ace_service::Actor,
    /// A full check and a re-check both rewrite the report.
    report_lock: tokio::sync::Mutex<()>,
}

fn severity(text: Option<&str>) -> Result<Severity> {
    let text = text.unwrap_or("warning");
    Severity::ALL
        .into_iter()
        .find(|s| s.as_str() == text)
        .ok_or_else(|| {
            anyhow!("data_health.track_severity must be critical, warning or info, not {text:?}")
        })
}

fn minutes(value: Option<u64>, default: i64) -> TimeDelta {
    TimeDelta::minutes(value.and_then(|v| i64::try_from(v).ok()).unwrap_or(default))
}

fn settings(section: &ace_sdk::overlay::DataHealthSection) -> Result<Settings> {
    let on_change = minutes(section.check_on_change_minutes, 30);
    Ok(Settings {
        tracking: Tracking {
            threshold: severity(section.track_severity.as_deref())?,
            reminder: TimeDelta::hours(
                section
                    .reminder_hours
                    .and_then(|h| i64::try_from(h).ok())
                    .unwrap_or(24),
            ),
        },
        check_interval: minutes(section.check_interval_minutes, 180),
        check_timeout: Duration::from_secs(section.check_timeout_minutes.unwrap_or(150) * 60),
        check_on_change: (on_change > TimeDelta::zero()).then_some(on_change),
        parsers_interval: minutes(section.parsers_interval_minutes, 60),
        parsers_timeout: Duration::from_secs(section.parsers_timeout_minutes.unwrap_or(20) * 60),
        pins_per_run: section
            .pins_per_run
            .and_then(|p| usize::try_from(p).ok())
            .unwrap_or(15),
    })
}

fn parser_job(platform: &str) -> String {
    format!("parsers:{platform}")
}

/// A digest of the path, size and modification time of every file a check reads.
fn fingerprint(root: &Path, dirs: &[&str]) -> String {
    let mut files = Vec::new();
    let mut pending: Vec<PathBuf> = dirs.iter().map(|d| root.join(d)).collect();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(std::result::Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !name.starts_with('.')
                    && !["tests", "out", "__pycache__"].contains(&name.as_str())
                {
                    pending.push(entry.path());
                }
            } else if (name.ends_with(".yaml") || name.ends_with(".yml"))
                && let Ok(meta) = entry.metadata()
            {
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                files.push(format!(
                    "{}\0{modified}\0{}",
                    entry.path().display(),
                    meta.len()
                ));
            }
        }
    }
    files.sort();
    hex::encode(Sha256::digest(files.join("\n").as_bytes()))
}

/// Runs `work` until it ends, the timeout passes or a stop: `None` for a stop.
async fn bounded<T>(
    stop: &CancellationToken,
    timeout: Duration,
    work: impl Future<Output = Result<T>>,
) -> Option<Result<T>> {
    tokio::select! {
        () = stop.cancelled() => None,
        done = tokio::time::timeout(timeout, work) => Some(match done {
            Ok(result) => result,
            Err(_) => Err(anyhow!("timed out after {timeout:?}")),
        }),
    }
}

impl Process {
    fn data_health_dir(&self) -> PathBuf {
        self.signatures_root.join(DATA_HEALTH_DIR)
    }

    async fn read_signatures(&self) -> Result<Signatures> {
        let reader = self.plugins.reader.clone();
        let root = self.signatures_root.clone();
        let signatures = tokio::task::spawn_blocking(move || reader.read(&root))
            .await
            .context("reading the signatures checkout")?
            .map_err(anyhow::Error::msg)?;
        Ok(signatures)
    }

    /// Loads the checkout's docs into the telemetry store when they changed since the last load.
    async fn sync_docs(&self) -> Result<()> {
        let root = self.signatures_root.clone();
        let seen = tokio::task::spawn_blocking(move || fingerprint(&root, &["docs"]))
            .await
            .context("fingerprinting the docs")?;
        if self.store.document("docs_loaded").await? == Some(json!(seen)) {
            return Ok(());
        }
        let signatures = self.read_signatures().await?;
        let added = self.store.ingest_docs(&signatures).await?;
        self.store.put_document("docs_loaded", &json!(seen)).await?;
        tracing::info!(
            docs = signatures.docs.len(),
            added,
            "data health loaded the docs into telemetry"
        );
        Ok(())
    }

    /// Whether `job` is due: its interval passed, or (the check) its inputs changed long enough ago.
    async fn due(&self, job: &str, interval: TimeDelta) -> Result<bool> {
        let Some(row) = self.store.job(job).await? else {
            return Ok(true);
        };
        let Some(last) = row.last_started else {
            return Ok(true);
        };
        let since = Utc::now() - last;
        if since >= interval {
            return Ok(true);
        }
        if job == CHECK_JOB
            && let Some(gap) = self.settings.check_on_change
            && since >= gap
            && let Some(seen) = row.inputs
        {
            let root = self.signatures_root.clone();
            let now = tokio::task::spawn_blocking(move || fingerprint(&root, &CHECK_INPUTS))
                .await
                .context("fingerprinting the checkout")?;
            if now != seen {
                tracing::info!(
                    "the signatures checkout changed since the last health check: starting one now"
                );
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn start_job(&self, job: &str) -> Result<()> {
        let inputs = if job == CHECK_JOB {
            let root = self.signatures_root.clone();
            Some(
                tokio::task::spawn_blocking(move || fingerprint(&root, &CHECK_INPUTS))
                    .await
                    .context("fingerprinting the checkout")?,
            )
        } else {
            None
        };
        self.store.job_started(job, inputs.as_deref()).await?;
        Ok(())
    }

    /// One scheduled run of `job`, bounded and recorded.
    async fn run_job(
        &self,
        job: &str,
        provider: Option<&Arc<dyn ParserProvider>>,
        stop: &CancellationToken,
    ) -> Result<()> {
        self.start_job(job).await?;
        let started = std::time::Instant::now();
        let outcome = match provider {
            Some(provider) => {
                bounded(
                    stop,
                    self.settings.parsers_timeout,
                    self.watch_parsers(provider.as_ref()),
                )
                .await
            }
            None => bounded(stop, self.settings.check_timeout, self.full_check()).await,
        };
        let Some(outcome) = outcome else {
            self.store.job_cut_short(job).await?;
            return Ok(());
        };
        let failure = outcome.err().map(|e| format!("{e:#}"));
        let seconds = i64::try_from(started.elapsed().as_secs()).unwrap_or(i64::MAX);
        self.store
            .job_finished(job, seconds, failure.as_deref())
            .await?;
        Ok(())
    }

    async fn job_loop(self: Arc<Self>, job: Job, stop: CancellationToken) {
        let Job {
            name: job,
            provider,
            interval,
        } = job;
        while !stop.is_cancelled() {
            let run = async {
                if provider.is_none() {
                    // the telemetry pages going stale must not stop the checks
                    self.sync_docs().await.unwrap_or_else(log_docs_failure);
                }
                if self.due(&job, interval).await? {
                    self.run_job(&job, provider.as_ref(), &stop).await?;
                }
                anyhow::Ok(())
            };
            if let Err(e) = run.await {
                tracing::error!(job, "data health job loop: {e:#}");
            }
            tokio::select! {
                () = tokio::time::sleep(TICK) => {}
                () = stop.cancelled() => {}
            }
        }
    }

    fn rules(&self) -> Result<HealthRules> {
        Ok(HealthRules::load(
            &self.data_health_dir().join("health_rules.yaml"),
        )?)
    }

    fn routing(&self) -> Result<Routing> {
        Routing::load(&self.data_health_dir()).map_err(anyhow::Error::msg)
    }

    async fn check_sources(
        &self,
        sources: &[Source],
        expectations: &Expectations<'_>,
        rules: &HealthRules,
        checked_at: chrono::DateTime<Utc>,
    ) -> Vec<Checked> {
        let mut checked = Vec::with_capacity(sources.len());
        for (i, source) in sources.iter().enumerate() {
            let backend = self
                .plugins
                .backends
                .get(&source.backend)
                .map(AsRef::as_ref);
            let result = check_source(
                source,
                backend,
                expectations,
                rules,
                checked_at,
                CheckOptions::default(),
            )
            .await;
            tracing::info!(
                source = %source.id,
                status = result.health.status.as_str(),
                number = i + 1,
                of = sources.len(),
                "data health checked a source"
            );
            checked.push(result);
        }
        checked
    }

    async fn sender_census(&self, rules: &HealthRules) -> Result<Option<senders::Census>> {
        let path = self.data_health_dir().join("senders.yaml");
        let Some(backend) = &self.plugins.senders else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        let config = SendersConfig::load(&path).map_err(anyhow::Error::msg)?;
        let mut state: BTreeMap<String, Value> = self
            .store
            .document("sender_state")
            .await?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let census =
            senders::census(backend.as_ref(), &config, rules, &mut state, Utc::now()).await;
        self.store
            .put_document("sender_state", &serde_json::to_value(&state)?)
            .await?;
        Ok(Some(census))
    }

    async fn full_check(&self) -> Result<()> {
        let signatures = self.read_signatures().await?;
        let rules = self.rules()?;
        let routing = self.routing()?;
        let mut expectations = Expectations::build(&signatures, self.plugins.reader.as_ref());
        let mut notes = Vec::new();
        let mut sources = expectations.all_sources(&mut notes);
        sources.retain(|s| {
            let settings = rules.for_source(&s.id);
            if !settings.enabled {
                notes.push(format!(
                    "skipping {}: disabled in health rules ({})",
                    s.id, settings.reason
                ));
            }
            settings.enabled
        });
        for note in &notes {
            tracing::debug!("data health: {note}");
        }
        if sources.is_empty() {
            bail!("nothing to check: the checkout's hunts and docs name no source");
        }
        let checked_at = Utc::now();
        let checked = self
            .check_sources(&sources, &expectations, &rules, checked_at)
            .await;
        let profiles: Vec<ProfileRecord> =
            checked.iter().filter_map(|c| c.profile.clone()).collect();
        let census = self.sender_census(&rules).await?;
        let failed_queries = checked
            .iter()
            .filter(|c| c.health.status == Status::QueryError)
            .count();
        let total = checked.len();
        let mut result = report(checked.into_iter().map(|c| c.health).collect(), checked_at);
        if let Some(census) = census {
            for finding in census.feeds.iter().flat_map(|f| {
                f.findings
                    .iter()
                    .chain(f.senders.iter().flat_map(|s| &s.findings))
            }) {
                *result
                    .alerts
                    .entry(finding.severity.as_str().to_owned())
                    .or_default() += 1;
            }
            result.senders = Some(census);
        }
        for (source_id, finding) in routing.expired_findings(checked_at) {
            match result.sources.iter_mut().find(|s| s.source_id == source_id) {
                Some(source) => source.findings.push(finding),
                None => {
                    tracing::warn!(source = %source_id, "an expired suppression names a source not checked")
                }
            }
        }
        match self.store.ingest_profiles(&profiles).await {
            Ok(added) => tracing::info!(added, "data health added profiles to telemetry"),
            Err(e) => tracing::error!("data health telemetry profile load: {e:#}"),
        }
        self.store.prune_profiles().await?;

        let _held = self.report_lock.lock().await;
        let (state, transitions) = self
            .store
            .apply_report(&result, self.settings.tracking, Scope::Full)
            .await?;
        log_transitions(&transitions);
        self.store
            .put_document("health_report", &serde_json::to_value(&result)?)
            .await?;
        if let Some(revision) = &signatures.revision {
            self.store
                .put_document("revision", &json!(revision))
                .await?;
        }
        let duration = (Utc::now() - checked_at).num_seconds();
        self.store
            .add_run(&lifecycle::run_summary(
                &result,
                &state,
                Utc::now(),
                Some(duration),
            ))
            .await?;
        self.route_findings(&routing, &state, &signatures).await?;
        // a check that could not query most of its sources says nothing about them
        if failed_queries * 2 > total {
            bail!("{failed_queries} of {total} sources could not be queried");
        }
        Ok(())
    }

    async fn watch_parsers(&self, provider: &dyn ParserProvider) -> Result<()> {
        let platform = provider.platform().to_owned();
        let signatures = self.read_signatures().await?;
        let key = format!("parser_state:{platform}");
        let state = self.store.document(&key).await?.unwrap_or(Value::Null);
        let options = WatchOptions {
            replay: None,
            pins_per_run: self.settings.pins_per_run,
        };
        let outcome = parsers::watch(provider, state, &signatures, &options).await;
        let report = outcome.report;
        // stored before the state moves past them, so a failure here detects them again
        self.store.add_parser_changes(&report.changes).await?;
        if !report.failed {
            self.store.put_document(&key, &outcome.state).await?;
        }
        self.store
            .put_document(
                &format!("parsers_report:{platform}"),
                &json!({"checked_at": report.checked_at, "census_checked_at": report.checked_at,
                        "watched": report.watched, "errors": report.errors, "baseline": report.baseline,
                        "parsers_listed": report.parsers_listed, "parsers_watched": report.parsers_watched}),
            )
            .await?;
        if report.baseline {
            tracing::info!(
                platform,
                watched = report.parsers_watched,
                "data health parser watch started"
            );
        }
        for change in &report.changes {
            tracing::warn!(
                platform,
                parser = %change.parser,
                severity = change.severity.as_str(),
                hunts = change.hunts.len(),
                "data health found a parser change"
            );
        }
        let routing = self.routing()?;
        // routed from the store, so what could not be delivered is tried again on the next run
        let recent = self
            .store
            .parser_changes_since(&platform, Utc::now() - CHANGE_ROUTING_WINDOW)
            .await?;
        self.route_changes(&routing, &recent, &signatures).await?;
        if !report.errors.is_empty() {
            bail!("{}", report.errors.join("; "));
        }
        Ok(())
    }

    async fn send_tuning(
        &self,
        key: &str,
        hunt_uuid: &str,
        reference: &str,
        comment: &str,
        revision: Option<&str>,
    ) {
        let sent = async {
            if self.store.sent_at(key).await?.is_some() {
                return anyhow::Ok(());
            }
            let (item, created) = self
                .service
                .request_monitor_tuning(
                    &self.actor,
                    hunt_uuid,
                    Some("hunt"),
                    revision,
                    TUNING_MONITOR,
                    reference,
                    Some(comment),
                )
                .await?;
            self.store
                .record_sent(
                    key,
                    &json!({"item_id": item, "created": created, "by": "routes"}),
                )
                .await?;
            Ok(())
        };
        if let Err(e) = sent.await {
            tracing::error!(
                hunt_uuid,
                reference,
                "data health could not request tuning: {e:#}"
            );
        }
    }

    /// Submits the route's alert, again only after `repeat`.
    async fn send_alert(
        &self,
        key: &str,
        queue: &str,
        repeat: Option<TimeDelta>,
        title: &str,
        details: Value,
    ) {
        let sent = async {
            if let Some(at) = self.store.sent_at(key).await?
                && repeat.is_none_or(|r| Utc::now() - at < r)
            {
                return anyhow::Ok(());
            }
            let alert = self
                .service
                .data_health_submit_alert(&self.actor, &self.bucket, queue, title, details)
                .await?;
            self.store
                .record_sent(key, &json!({"alert_uuid": alert, "queue": queue}))
                .await?;
            tracing::info!(alert_uuid = %alert, queue, "data health submitted an alert");
            Ok(())
        };
        if let Err(e) = sent.await {
            tracing::error!(queue, key, "data health could not submit an alert: {e:#}");
        }
    }

    async fn route_findings(
        &self,
        routing: &Routing,
        state: &BTreeMap<String, Tracked>,
        signatures: &Signatures,
    ) -> Result<()> {
        let now = Utc::now();
        let roles: BTreeMap<&str, &BTreeMap<String, Role>> = signatures
            .hunts
            .iter()
            .map(|h| (h.name.as_str(), &h.roles))
            .collect();
        let mut suppressed = Vec::new();
        for finding in state.values().filter(|f| f.status == State::Open) {
            if routing
                .suppressed(&finding.source_id, Some(&finding.rule), now)
                .is_some()
            {
                suppressed.push(finding.id.clone());
                continue;
            }
            let field_roles: Vec<Role> = finding
                .hunt_refs
                .iter()
                .filter_map(|h| roles.get(h.name.as_str()))
                .flat_map(|r| finding.fields.iter().filter_map(|f| r.get(f).copied()))
                .collect();
            let subject = Subject {
                kind: SubjectKind::Finding,
                rule: Some(&finding.rule),
                severity: finding.severity,
                roles: &field_roles,
                source_id: &finding.source_id,
                open_since: finding.first_seen,
                runs: finding.seen_runs,
            };
            let Some(decision) = routing.decide(&subject, now) else {
                continue;
            };
            match decision.target {
                Target::Dashboard => {}
                Target::TuningQueue if tunable(finding) => {
                    let reference = format!("finding:{}", finding.id);
                    for hunt in &finding.hunt_refs {
                        if let Some(uuid) = &hunt.uuid {
                            self.send_tuning(
                                &format!("tuning:{reference}:{uuid}"),
                                uuid,
                                &reference,
                                &finding_evidence(finding, hunt),
                                signatures.revision.as_deref(),
                            )
                            .await;
                        }
                    }
                }
                Target::TuningQueue => {}
                Target::Alert { queue } => {
                    let title = format!(
                        "Data health: {} on {}: {}",
                        finding.rule, finding.source_id, finding.message
                    );
                    self.send_alert(
                        &format!("alert:finding:{}", finding.id),
                        &queue,
                        decision.repeat,
                        &title.chars().take(1000).collect::<String>(),
                        json!({"data_health": finding}),
                    )
                    .await;
                }
            }
        }
        self.store
            .put_document(
                "routing",
                &json!({"suppressions": routing.suppressions, "suppressed_findings": suppressed}),
            )
            .await?;
        Ok(())
    }

    async fn route_changes(
        &self,
        routing: &Routing,
        changes: &[ParserChange],
        signatures: &Signatures,
    ) -> Result<()> {
        let now = Utc::now();
        for change in changes {
            if routing.suppressed(&change.parser, None, now).is_some() {
                continue;
            }
            let roles: Vec<Role> = change
                .hunts
                .iter()
                .flat_map(|h| h.at_risk.iter().map(|a| a.role))
                .collect();
            let subject = Subject {
                kind: SubjectKind::ParserChange,
                rule: None,
                severity: change.severity,
                roles: &roles,
                source_id: &change.parser,
                open_since: change.detected_at.unwrap_or(now),
                runs: 1,
            };
            let Some(decision) = routing.decide(&subject, now) else {
                continue;
            };
            match decision.target {
                Target::Dashboard => {}
                Target::TuningQueue => {
                    let reference = format!("parser:{}", change.id);
                    for hunt in change.hunts.iter().filter(|h| h.breaks()) {
                        if let Some(uuid) = &hunt.uuid {
                            self.send_tuning(
                                &format!("tuning:{reference}:{uuid}"),
                                uuid,
                                &reference,
                                &parser_evidence(change, hunt),
                                signatures.revision.as_deref(),
                            )
                            .await;
                        }
                    }
                }
                Target::Alert { queue } => {
                    let title = format!(
                        "Data health: the {} parser {} changed",
                        change.platform, change.parser
                    );
                    self.send_alert(
                        &format!("alert:parser:{}", change.id),
                        &queue,
                        None,
                        &title,
                        json!({"data_health": {"parser_change": change.id, "parser": change.parser}}),
                    )
                    .await;
                }
            }
        }
        Ok(())
    }

    /// Samples one source again and settles its findings as a run would.
    async fn recheck(&self, source_id: &str) -> Result<Value> {
        let signatures = self.read_signatures().await?;
        let rules = self.rules()?;
        let mut expectations = Expectations::build(&signatures, self.plugins.reader.as_ref());
        let source = expectations
            .all_sources(&mut Vec::new())
            .into_iter()
            .find(|s| s.id == source_id)
            .ok_or_else(|| {
                anyhow!("{source_id} is not a source the hunts read or the docs describe")
            })?;
        let checked_at = Utc::now();
        let checked = self
            .check_sources(&[source], &expectations, &rules, checked_at)
            .await;
        let profiles: Vec<ProfileRecord> =
            checked.iter().filter_map(|c| c.profile.clone()).collect();
        let result: Report = report(checked.into_iter().map(|c| c.health).collect(), checked_at);
        {
            let _held = self.report_lock.lock().await;
            let (_, transitions) = self
                .store
                .apply_report(&result, self.settings.tracking, Scope::Recheck)
                .await?;
            log_transitions(&transitions);
            if let Some(previous) = self.store.document("health_report").await? {
                let merged = lifecycle::merge_recheck(&serde_json::from_value(previous)?, &result);
                self.store
                    .put_document("health_report", &serde_json::to_value(&merged)?)
                    .await?;
            }
        }
        self.store.ingest_profiles(&profiles).await?;
        Ok(serde_json::to_value(&result)?)
    }

    /// Replays one parser change again; records no state.
    async fn replay(&self, target: &str) -> Result<Value> {
        let (platform, parser) = target
            .split_once('/')
            .ok_or_else(|| anyhow!("not a parser target: {target}"))?;
        let provider = self
            .plugins
            .parsers
            .iter()
            .find(|p| p.platform() == platform)
            .ok_or_else(|| anyhow!("no parser watch for platform {platform}"))?;
        let signatures = self.read_signatures().await?;
        let state = self
            .store
            .document(&format!("parser_state:{platform}"))
            .await?
            .unwrap_or(Value::Null);
        let options = WatchOptions {
            replay: Some(parser.to_owned()),
            pins_per_run: self.settings.pins_per_run,
        };
        let outcome = parsers::watch(provider.as_ref(), state, &signatures, &options).await;
        if outcome.report.verification.is_none() {
            bail!(
                "{}",
                outcome
                    .report
                    .errors
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "nothing to replay".to_owned())
            );
        }
        Ok(serde_json::to_value(outcome.report)?)
    }

    async fn verify(&self, verification: &Verification, stop: &CancellationToken) -> Result<()> {
        let work = async {
            match VerificationKind::parse(&verification.kind) {
                Some(VerificationKind::Source) => self.recheck(&verification.target).await,
                Some(VerificationKind::Parser) => self.replay(&verification.target).await,
                None => bail!("unknown verification kind {}", verification.kind),
            }
        };
        match bounded(stop, VERIFY_TIMEOUT, work).await {
            // left running: requeued when the process starts again
            None => Ok(()),
            Some(Ok(result)) => Ok(self
                .store
                .finish_verification(verification.id, Some(&result), None)
                .await?),
            Some(Err(e)) => {
                tracing::error!(
                    verification = %verification.id,
                    target = %verification.target,
                    "data health verification failed: {e:#}"
                );
                let error = format!("{e:#}");
                Ok(self
                    .store
                    .finish_verification(verification.id, None, Some(&error))
                    .await?)
            }
        }
    }

    async fn run_verifications(&self, stop: &CancellationToken) -> Result<()> {
        while !stop.is_cancelled() {
            let Some(verification) = self.store.claim_verification().await? else {
                break;
            };
            self.verify(&verification, stop).await?;
        }
        Ok(())
    }

    async fn verify_loop(self: Arc<Self>, stop: CancellationToken) {
        while !stop.is_cancelled() {
            if let Err(e) = self.run_verifications(&stop).await {
                tracing::error!("data health verification loop: {e:#}");
            }
            tokio::select! {
                () = tokio::time::sleep(VERIFY_TICK) => {}
                () = stop.cancelled() => {}
            }
        }
    }

    fn jobs(&self) -> Vec<Job> {
        let mut jobs: Vec<Job> = self
            .plugins
            .parsers
            .iter()
            .filter(|p| !self.disabled_parsers.contains(p.platform()))
            .map(|p| Job {
                name: parser_job(p.platform()),
                provider: Some(p.clone()),
                interval: self.settings.parsers_interval,
            })
            .collect();
        jobs.push(Job {
            name: CHECK_JOB.to_owned(),
            provider: None,
            interval: self.settings.check_interval,
        });
        jobs
    }
}

fn log_docs_failure(e: anyhow::Error) {
    tracing::error!("data health could not load the docs into telemetry: {e:#}");
}

fn log_transitions(t: &lifecycle::Transitions) {
    for (what, entries) in [
        ("opened", &t.opened),
        ("escalated", &t.escalated),
        ("resolved", &t.resolved),
        ("still critical", &t.reminders),
    ] {
        for f in entries {
            tracing::info!(finding = %f.id, source = %f.source_id, rule = %f.rule,
                severity = f.severity.as_str(), "data health finding {what}");
        }
    }
}

async fn prepare(app: &App) -> Result<Arc<Process>> {
    let factory = app
        .data_health_plugins()
        .ok_or_else(|| anyhow!("this binary has no data health plugins"))?;
    let overlay = crate::cli::overlay(app)?;
    let section = &overlay.data_health;
    let signatures_root = section.signatures.clone().ok_or_else(|| {
        anyhow!("the overlay's data_health.signatures names no signatures checkout")
    })?;
    let plugins = factory(&section.plugins).map_err(anyhow::Error::msg)?;
    let settings = settings(section)?;
    let disabled_parsers: BTreeSet<String> = section.disabled_parsers.iter().cloned().collect();
    let config = crate::cli::db_config("ace-data-health", 5)?;
    let db = ace_core::db::Db::connect(&config)
        .await
        .context("connecting to Postgres")?;
    // it writes what a hunt's run writes: alerts and tuning requests
    crate::database::verify_startup(&db, &["hunts"]).await?;
    let bucket = crate::cli::submitting_bucket(&db, "ace-rs-data-health-cache").await?;
    let service = crate::cli::submitting_service(app, &overlay, db)?;
    let store = service.data_health_store();
    Ok(Arc::new(Process {
        settings,
        signatures_root,
        disabled_parsers,
        plugins,
        store,
        service,
        bucket,
        actor: ace_service::Actor::Internal {
            id: ace_service::Component::new("data_health")?,
        },
        report_lock: tokio::sync::Mutex::new(()),
    }))
}

async fn serve(app: &App, once: bool) -> Result<ExitCode> {
    let process = prepare(app).await?;
    let stop = CancellationToken::new();
    let stopping = stop.clone();
    tokio::spawn(async move {
        crate::serve::wait_for_stop().await;
        stopping.cancel();
    });
    let requeued = process.store.requeue_verifications().await?;
    if requeued > 0 {
        tracing::info!(requeued, "data health requeued interrupted verifications");
    }
    let intervals: BTreeMap<String, i64> = process
        .jobs()
        .into_iter()
        .map(|job| (job.name, job.interval.num_minutes()))
        .collect();
    process
        .store
        .put_document(
            "config",
            &json!({"intervals": intervals, "track_severity": process.settings.tracking.threshold.as_str()}),
        )
        .await?;
    if once {
        process.sync_docs().await.unwrap_or_else(log_docs_failure);
        for job in process.jobs() {
            process
                .run_job(&job.name, job.provider.as_ref(), &stop)
                .await?;
        }
        process.run_verifications(&stop).await?;
        return Ok(ExitCode::SUCCESS);
    }
    tracing::info!(signatures = %process.signatures_root.display(), "data health started");
    let mut tasks = tokio::task::JoinSet::new();
    for job in process.jobs() {
        tasks.spawn(process.clone().job_loop(job, stop.clone()));
    }
    tasks.spawn(process.clone().verify_loop(stop.clone()));
    stop.cancelled().await;
    // each loop stops at its next step; a run in flight is dropped by its stop
    if tokio::time::timeout(Duration::from_secs(15), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!("data health jobs did not stop within 15 seconds");
    }
    Ok(ExitCode::SUCCESS)
}

pub fn run(
    app: &App,
    once: bool,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> Result<ExitCode> {
    telemetry.start_export().context("starting span export")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = runtime.block_on(serve(app, once));
    runtime.shutdown_timeout(Duration::from_secs(5));
    code
}
