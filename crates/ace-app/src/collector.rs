//! `ace collect <name>`: a collector, a long-running process that reads a source outside ACE and
//! submits roots (PLAN.md 6.1), ace3's `CollectorService` hosting a `Collector`.
//!
//! **What a collector is.** A site adds one with `App::collector`: a [`CollectorSpec`] (its name and
//! the secrets it reads) and a builder that makes the [`Collector`] from its [`CollectorSetup`]. ace-rs
//! ships none; `ace-site-example` has one over a directory, as a test of this. A collector's
//! [`Collector::collect`] runs one pass: it reads what its source has ready, hands each item to the
//! [`Submitter`], and tells the source it has the item only once [`Submitter::submit`] says the item
//! is in (submitted, or a duplicate of one that is). That is the order ace3's collectors keep: a
//! collector that reads a queue deletes a message only after its submissions came back from the
//! generator.
//!
//! **Where it runs.** Its own process of the `ace` binary, as `ace hunter` is (PLAN.md 6.4) and as
//! each of ace3's collectors is its own service. A collector holds its source's credentials, which
//! 2.24 keeps out of `ace serve`; a pool reaches only the lease API and the bucket, and can't make a
//! root. So `ace collect <name>` resolves the secrets its spec names, from the overlay's `secrets:`,
//! and no others, and reads only its own `collectors.<name>` section. It reads the database and the
//! bucket as the hunter does (`ACE_RS_DATABASE_URL`, `ACE_RS_BUCKET_*`, the overlay at `ACE_RS_OVERLAY`) and
//! submits through the service layer as the component `collector:<name>`, which holds what the class
//! `collector` is granted, `alert:create` and nothing else (migration 0074,
//! `ace_service::Component::class`). Every root records it in `submitted_by` and in its audit row.
//! Each collector is a Compose service of its own (below).
//!
//! **Duplicates.** An item has a key, as ace3's `Submission.key`, such as an S3 object's key. Its root
//! and its key are written in one transaction (`Service::submit_collected`), and a key that made a root
//! within the collector's `key_lifetime_seconds` (4 hours, ace3's) makes none: the earlier root is the
//! answer. So a redelivered item is submitted once, and so is one whose commit landed but whose
//! answer was lost, which ace3's mark-then-stage order can't promise. An item with no key is always
//! submitted. A collector that fetches an item's content separately, such as an article a feed links
//! to, asks [`Submitter::submitted`] first, so it doesn't fetch what it already submitted.
//!
//! **When the core can't take it.** A submission the core refuses as it is, such as one naming a mode
//! that doesn't exist, is [`NotSubmitted::Refused`] at once: trying it again can't help, and the
//! collector decides what its source does with it (a queue collector may delete a message it can't
//! read). Anything else, the database or the bucket unreachable, a timeout, a missing grant, is tried
//! again, `submit_attempts` times in all (5 by default), waiting 1, 2, 4 and 8 seconds between them, and
//! is then [`NotSubmitted::GivenBack`]: the collector leaves the item in its source, which offers it
//! again (a queue message's visibility timeout), and the key makes sure it lands once. Nothing is lost
//! and nothing is submitted twice. A pass that fails is logged and the next starts after the poll wait,
//! as ace3's loop does.
//!
//! **Stopping.** SIGTERM or SIGINT stops the process. A wait between passes or between two attempts
//! ends at once, and the item in it is given back. A submission under way runs to its end, since its
//! transaction is what decides whether the item is in. The pass then has `stop_seconds` (30 by
//! default) to return; past that it is dropped, which rolls back a transaction still open, so what it
//! held goes back to its source uncommitted, and the process exits 0. ace3's `stop` waits for its
//! threads without a bound.
//!
//! **Logs and metrics.** Each submission is a log line under the collector's name and, under the
//! target `ace_metrics` at INFO (`ace_core::metrics`), an event `METRICS (collector): ` with its JSON:
//! `event_type` `collector`, `collector`, `outcome` (`submitted`, `duplicate`, `refused` or
//! `given_back`), `root_uuid` when there is one, `attempts`, `seconds` from the first attempt to the
//! last answer, and `has_key`; ace3's line has the outcome and the stage times. Spans export as the
//! other processes' do when `ACE_RS_OTLP_ENDPOINT` is set.
//!
//! **A site's Compose service.** ace-rs's Compose file runs no collector, as ace-rs ships none. A site
//! runs each of its own as a service of its `ace` image, beside `ace`, with the same database and
//! bucket variables and only its own source's:
//!
//! ```text
//! journal-collector:
//!   image: site-ace:latest
//!   command: ["site-ace", "collect", "journal"]
//!   depends_on: {ace: {condition: service_healthy}}
//!   environment:
//!     ACE_RS_DATABASE_URL: ...      # as the ace service's
//!     ACE_RS_BUCKET_ENDPOINT: ...   # and the other ACE_RS_BUCKET_* variables
//!     ACE_RS_OVERLAY: /etc/ace-rs/overlay.yaml
//!     ACE_RS_LOG: info
//!     JOURNAL_QUEUE_TOKEN: ...    # what the overlay's secrets: names for this collector, and no other
//!   volumes: ["${ACE_RS_SITE}:/etc/ace-rs:ro"]
//!   restart: unless-stopped
//!   stop_grace_period: 40s        # more than its stop_seconds
//! ```

use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ace_core::bucket::Bucket;
/// What an [`Item`] is made of, so a site's collector needs no crate but this one for it.
pub use ace_core::submit::{Origin, Submission, SubmittedFile, SubmittedObservable};
use ace_pool::lambda::{
    Invocation, LambdaHandler, LambdaHandlerError, SqsBatchResponse, SqsEvent, SqsRecord,
    record_trace_metadata,
};
use ace_sdk::{CollectorSection, Secrets};
use anyhow::{Context as _, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use uuid::Uuid;

use crate::App;

/// Default maximum duration of a single collector pass before stop is signalled so the collector
/// saves its position in Postgres and returns cleanly (PLAN.md 8.10, 0007).
pub const DEFAULT_PASS_LIMIT: Duration = Duration::from_secs(5 * 60);

/// What a collector is, for `App::collector`: its name, which `ace collect` and the overlay's
/// `collectors:` call it and its component is named after, and the secrets it reads. A site builds
/// one with `CollectorSpec::new` and the methods after it, so a field added here doesn't break it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollectorSpec {
    pub name: &'static str,
    /// The names in the overlay's `secrets:` this collector is given, and no other.
    pub secrets: &'static [&'static str],
    /// The shared connections it takes (`ace_sdk::connections`), which its section binds with
    /// `connections:`; it is given their secrets too.
    pub connections: &'static [ace_sdk::ConnectionSlot],
}

impl CollectorSpec {
    /// A collector called `name`, which reads no secrets and takes no connections.
    pub const fn new(name: &'static str) -> CollectorSpec {
        CollectorSpec {
            name,
            secrets: &[],
            connections: &[],
        }
    }

    /// The secrets it reads.
    pub const fn secrets(mut self, secrets: &'static [&'static str]) -> CollectorSpec {
        self.secrets = secrets;
        self
    }

    /// The shared connections it takes.
    pub const fn connections(
        mut self,
        connections: &'static [ace_sdk::ConnectionSlot],
    ) -> CollectorSpec {
        self.connections = connections;
        self
    }
}

/// What a collector's builder is given: its overlay section's `settings`, and the secrets its spec
/// names that the overlay could resolve. A test builds one with `CollectorSetup::new` and the
/// methods after it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CollectorSetup {
    pub settings: Option<Value>,
    pub secrets: Secrets,
    /// The connections its section binds to its spec's slots, each with its own secrets.
    pub connections: ace_sdk::Connections,
}

impl CollectorSetup {
    /// A setup with `settings`, and no secrets or connections.
    pub fn new(settings: Option<Value>) -> CollectorSetup {
        CollectorSetup {
            settings,
            ..CollectorSetup::default()
        }
    }

    pub fn with_secrets(mut self, secrets: Secrets) -> CollectorSetup {
        self.secrets = secrets;
        self
    }

    pub fn with_connections(mut self, connections: ace_sdk::Connections) -> CollectorSetup {
        self.connections = connections;
        self
    }
}

/// What builds a collector from its setup, or says why it can't, which stops `ace collect`.
pub type CollectorFactory =
    Arc<dyn Fn(&CollectorSetup) -> Result<Arc<dyn Collector>, String> + Send + Sync>;

/// What one pass returns.
pub type PassFuture<'a> = Pin<Box<dyn Future<Output = Result<Pass, String>> + Send + 'a>>;

/// A source outside ACE that submits roots, ace3's `Collector`.
pub trait Collector: Send + Sync {
    /// One pass over the source: each item it has ready, handed to `submitter`. An item the source
    /// should offer again (one [`NotSubmitted::GivenBack`]) stays there. A pass should end soon
    /// after `submitter` says it is stopping (including when the pass time limit fires), saving
    /// any cursor/position to Postgres via [`Submitter::save_state`] before returning. An error is
    /// logged, and the next pass starts after the poll wait.
    fn collect<'a>(&'a self, submitter: &'a Submitter) -> PassFuture<'a>;

    /// Handles one SQS record delivered directly by an AWS Lambda SQS event source mapping
    /// (PLAN.md 8.10, 0007 *How work moves*), such as an email collector whose queue triggers
    /// Lambda directly. Returning `Err` reports only this record's `messageId` in
    /// `batchItemFailures` so SQS retries or redrives it without redelivering succeeded records.
    fn collect_sqs_record<'a>(
        &'a self,
        record: &'a SqsRecord,
        submitter: &'a Submitter,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let _ = (record, submitter);
        Box::pin(async {
            Err(
                "this collector does not support direct SQS event source mapping invocations"
                    .to_owned(),
            )
        })
    }
}

/// What a pass found of its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    /// It took everything the source had ready: the next pass waits `poll_seconds`.
    Drained,
    /// It took a bounded batch and there may be more, ace3's `collect_until_empty`: the next pass
    /// starts at once.
    More,
}

/// One item a collector submits: a root's submission and files, and its key.
#[derive(Debug)]
pub struct Item {
    /// What makes it the same item when the source offers it again, ace3's `Submission.key`.
    pub key: Option<String>,
    pub submission: Submission,
    /// What the API's submission doesn't carry, such as ace3's alert type and tool, which a root keeps
    /// in `analysis.roots.origin` (`ace_core::submit::Origin`).
    pub origin: Origin,
    /// Its files, spooled on this node with [`Submitter::spool_bytes`] or [`Submitter::spool_file`].
    pub files: Vec<SubmittedFile>,
}

/// An item that is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submitted {
    /// It made this root.
    New { root: Uuid },
    /// Its key made this root within the key's lifetime, so it made none.
    Duplicate { root: Uuid },
}

/// An item that isn't in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotSubmitted {
    /// The core refused the submission as it is, and would again: the collector decides what its
    /// source does with the item.
    Refused(String),
    /// The core couldn't take it for a reason that isn't the item's, after every attempt, or the
    /// process is stopping: the item must stay in its source, which offers it again.
    GivenBack(String),
}

/// How a submission is tried (`collectors.<name>`'s numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retry {
    /// Attempts in all, at least 1.
    pub attempts: u32,
    /// The wait after the first failed attempt, doubled after each one, to at most 30 seconds.
    pub first_wait: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Retry {
            attempts: 5,
            first_wait: Duration::from_secs(1),
        }
    }
}

/// An attempt's failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptError {
    /// The submission itself is the problem.
    Refused(String),
    /// Something else is: trying again may work.
    Transient(String),
}

/// What hands a collector's items to the core and persists its cursor position in Postgres.
#[derive(Clone)]
pub struct Submitter {
    name: String,
    service: ace_service::Service,
    bucket: Bucket,
    actor: ace_service::Actor,
    key_lifetime: chrono::TimeDelta,
    retry: Retry,
    stop: CancellationToken,
    pass_deadline: Option<Instant>,
}

impl Submitter {
    /// A submitter for the collector `name`, acting as `collector:<name>`.
    pub fn new(
        name: &str,
        service: ace_service::Service,
        bucket: Bucket,
        key_lifetime: chrono::TimeDelta,
        retry: Retry,
        stop: CancellationToken,
    ) -> Result<Submitter> {
        Ok(Submitter {
            name: name.to_owned(),
            actor: ace_service::Actor::Internal {
                id: ace_service::Component::new(format!("collector:{name}"))?,
            },
            service,
            bucket,
            key_lifetime,
            retry,
            stop,
            pass_deadline: None,
        })
    }

    /// Clones this submitter bound to a per-pass cancellation token and optional deadline.
    pub fn for_pass(&self, stop: CancellationToken, pass_deadline: Option<Instant>) -> Submitter {
        Submitter {
            stop,
            pass_deadline,
            ..self.clone()
        }
    }

    /// The collector's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// True once the process is stopping or the current pass has reached its time limit: a pass
    /// should save its position via [`Submitter::save_state`] and return, giving back what it
    /// hasn't submitted.
    pub fn stopping(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// Resolves once the process is stopping or the current pass's time limit fires, for a pass
    /// waiting on its source (a long poll).
    pub async fn stopped(&self) {
        self.stop.cancelled().await;
    }

    /// The instant when the current pass's time limit fires, if this pass is time-limited.
    pub fn pass_deadline(&self) -> Option<Instant> {
        self.pass_deadline
    }

    /// Time left until [`Self::pass_deadline`], or `Duration::ZERO` once reached.
    pub fn time_remaining(&self) -> Option<Duration> {
        self.pass_deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// Loads this collector's persisted position from Postgres (`collection.collector_state`,
    /// key `""`), or `None` when none has been saved yet (PLAN.md 8.10).
    pub async fn load_state<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        self.load_state_for("").await
    }

    /// Persists this collector's position in Postgres (`collection.collector_state`, key `""`) so
    /// stateless Lambda passes resume where the last pass stopped (PLAN.md 8.10). Runs even after
    /// [`Self::stopping`] becomes true so a pass hitting its time limit can flush its cursor.
    pub async fn save_state<T: Serialize>(&self, state: &T) -> Result<()> {
        self.save_state_for("", state).await
    }

    /// Loads a named cursor/position row for this collector from Postgres.
    pub async fn load_state_for<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let Some(raw) = self
            .service
            .collector_state(&self.actor, &self.name, key)
            .await?
        else {
            return Ok(None);
        };
        let value = serde_json::from_value(raw)
            .with_context(|| format!("decoding collector {} state for key {key:?}", self.name))?;
        Ok(Some(value))
    }

    /// Persists a named cursor/position row for this collector in Postgres.
    pub async fn save_state_for<T: Serialize>(&self, key: &str, state: &T) -> Result<()> {
        let raw = serde_json::to_value(state)
            .with_context(|| format!("encoding collector {} state for key {key:?}", self.name))?;
        self.service
            .save_collector_state(&self.actor, &self.name, key, &raw)
            .await?;
        Ok(())
    }

    /// Removes a named cursor/position row for this collector from Postgres.
    pub async fn delete_state_for(&self, key: &str) -> Result<bool> {
        Ok(self
            .service
            .delete_collector_state(&self.actor, &self.name, key)
            .await?)
    }

    /// Spools bytes on this node for an item's file.
    pub async fn spool_bytes(&self, bytes: &[u8]) -> Result<ace_store::Spooled> {
        Ok(self.bucket.store().spool_bytes(bytes).await?)
    }

    /// Spools a file on this node for an item's file.
    pub async fn spool_file(&self, path: &std::path::Path) -> Result<ace_store::Spooled> {
        Ok(self.bucket.store().spool_file(path).await?)
    }

    /// The root `key` made, if it made one within its lifetime: a collector asks before it fetches
    /// what an item would hold, so an item it already submitted costs one read, not a fetch and a
    /// spool (PLAN.md decision 54). It's advisory: [`Submitter::submit`] still decides, so an item two
    /// replicas fetch at once still makes one root. The root may since have gone; the key still holds.
    /// Tried once: an error is the caller's to handle, such as by fetching and submitting anyway.
    pub async fn submitted(&self, key: &str) -> Result<Option<Uuid>> {
        Ok(self
            .service
            .collected_key(&self.actor, &self.name, key)
            .await?)
    }

    /// Submits `item`, trying again while the core can't take it (the module docs). Once stopping, an
    /// item not yet tried is given back.
    pub async fn submit(&self, item: &Item) -> Result<Submitted, NotSubmitted> {
        let started = Instant::now();
        let mut attempts = 0;
        let result = retrying(self.retry, &self.stop, || {
            attempts += 1;
            self.attempt(item)
        })
        .await;
        let (outcome, root) = match &result {
            Ok(Submitted::New { root }) => ("submitted", Some(*root)),
            Ok(Submitted::Duplicate { root }) => ("duplicate", Some(*root)),
            Err(NotSubmitted::Refused(_)) => ("refused", None),
            Err(NotSubmitted::GivenBack(_)) => ("given_back", None),
        };
        match &result {
            Ok(_) => tracing::info!(
                collector = %self.name,
                key = item.key.as_deref().unwrap_or(""),
                outcome,
                root = %root.unwrap_or_default(),
                "collected a submission"
            ),
            Err(NotSubmitted::Refused(why)) => tracing::warn!(
                collector = %self.name,
                key = item.key.as_deref().unwrap_or(""),
                "the core refused a submission: {why}"
            ),
            Err(NotSubmitted::GivenBack(why)) => tracing::error!(
                collector = %self.name,
                key = item.key.as_deref().unwrap_or(""),
                attempts,
                "gave a submission back to its source: {why}"
            ),
        }
        CollectorMetrics {
            event_type: "collector",
            collector: &self.name,
            outcome,
            root_uuid: root,
            attempts,
            seconds: started.elapsed().as_secs_f64(),
            has_key: item.key.is_some(),
        }
        .emit();
        result
    }

    async fn attempt(&self, item: &Item) -> Result<Submitted, AttemptError> {
        let collected = self
            .service
            .submit_collected(
                &self.actor,
                &self.bucket,
                &self.name,
                item.key.as_deref(),
                self.key_lifetime,
                &item.submission,
                &item.origin,
                &item.files,
            )
            .await;
        match collected {
            Ok(ace_service::Collected::Submitted(submitted)) => Ok(Submitted::New {
                root: submitted.uuid,
            }),
            Ok(ace_service::Collected::Duplicate { root }) => Ok(Submitted::Duplicate { root }),
            Err(ace_service::ServiceError::InvalidRequest(why)) => Err(AttemptError::Refused(why)),
            Err(e) => Err(AttemptError::Transient(e.to_string())),
        }
    }
}

/// Runs `attempt` until it succeeds, is refused, or has failed `retry.attempts` times, waiting
/// between failures; a stop ends a wait at once and gives the item back. An attempt under way is never
/// cut short. No attempt starts once stopping.
pub async fn retrying<F, Fut>(
    retry: Retry,
    stop: &CancellationToken,
    mut attempt: F,
) -> Result<Submitted, NotSubmitted>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Submitted, AttemptError>>,
{
    let mut wait = retry.first_wait;
    let mut last = String::new();
    for tried in 1..=retry.attempts.max(1) {
        if stop.is_cancelled() {
            return Err(NotSubmitted::GivenBack(format!(
                "stopping, after {} attempts{}",
                tried - 1,
                if last.is_empty() {
                    String::new()
                } else {
                    format!(": {last}")
                }
            )));
        }
        match attempt().await {
            Ok(submitted) => return Ok(submitted),
            Err(AttemptError::Refused(why)) => return Err(NotSubmitted::Refused(why)),
            Err(AttemptError::Transient(why)) => last = why,
        }
        if tried < retry.attempts {
            tracing::warn!(
                attempt = tried,
                of = retry.attempts,
                "the core couldn't take a submission, trying again in {wait:?}: {last}"
            );
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.cancelled() => {}
            }
            wait = (wait * 2).min(Duration::from_secs(30));
        }
    }
    Err(NotSubmitted::GivenBack(format!(
        "{} attempts failed: {last}",
        retry.attempts.max(1)
    )))
}

/// A submission's metrics event (the module docs).
#[derive(Debug, Serialize)]
struct CollectorMetrics<'a> {
    event_type: &'static str,
    collector: &'a str,
    outcome: &'static str,
    root_uuid: Option<Uuid>,
    attempts: u32,
    seconds: f64,
    has_key: bool,
}

/// The prefix of a collector's metrics event's message.
pub const METRICS_PREFIX: &str = "METRICS (collector): ";

impl CollectorMetrics<'_> {
    fn emit(&self) {
        let json = serde_json::to_string(self).unwrap_or_default();
        tracing::info!(
            target: ace_core::metrics::TARGET,
            event_type = self.event_type,
            collector = self.collector,
            "{METRICS_PREFIX}{json}"
        );
    }
}

/// How the loop runs a collector: its overlay section's numbers, with ace3's defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSettings {
    pub key_lifetime: chrono::TimeDelta,
    pub poll: Duration,
    pub retry: Retry,
    pub stop_wait: Duration,
    /// Maximum time a single pass runs before stop is signalled so the collector saves its
    /// position and returns (PLAN.md 8.10; 5 minutes by default).
    pub pass_limit: Duration,
}

impl RunSettings {
    /// A section's numbers, each one left out its default: a key holds 4 hours
    /// (`ace_service::DEFAULT_KEY_LIFETIME`), a pass that had nothing more waits 1 second (ace3's
    /// `collection_frequency`), a submission is tried 5 times, a stop waits 30 seconds for the
    /// pass, and a pass runs at most 5 minutes ([`DEFAULT_PASS_LIMIT`]).
    pub fn from_section(section: &CollectorSection) -> Result<RunSettings, String> {
        let key_lifetime = match section.key_lifetime_seconds {
            None => ace_service::DEFAULT_KEY_LIFETIME,
            Some(0) => return Err("key_lifetime_seconds must be more than 0".to_owned()),
            Some(seconds) => i64::try_from(seconds)
                .ok()
                .and_then(chrono::TimeDelta::try_seconds)
                .ok_or("key_lifetime_seconds is too large")?,
        };
        if section.poll_seconds == Some(0) {
            return Err("poll_seconds must be at least 1".to_owned());
        }
        if section.submit_attempts == Some(0) {
            return Err("submit_attempts must be at least 1".to_owned());
        }
        if section.pass_limit_seconds == Some(0) {
            return Err("pass_limit_seconds must be at least 1".to_owned());
        }
        Ok(RunSettings {
            key_lifetime,
            poll: Duration::from_secs(section.poll_seconds.unwrap_or(1)),
            retry: Retry {
                attempts: section.submit_attempts.unwrap_or(5),
                ..Retry::default()
            },
            stop_wait: Duration::from_secs(section.stop_seconds.unwrap_or(30)),
            pass_limit: section
                .pass_limit_seconds
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_PASS_LIMIT),
        })
    }
}

/// Result of running one bounded collector pass ([`run_one_pass`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassOutcome {
    /// The pass returned before the stop grace deadline.
    Ended {
        result: Result<Pass, String>,
        limit_reached: bool,
    },
    /// The pass did not return within `settings.stop_wait` after stop or the pass limit fired and
    /// was dropped.
    TimedOut { limit_reached: bool },
}

/// Runs a single pass of `collector`, signalling stop at `settings.pass_limit` (or on `stop`) so
/// the collector can persist its position in Postgres and return cleanly (PLAN.md 8.10).
pub async fn run_one_pass(
    collector: &dyn Collector,
    submitter: &Submitter,
    settings: &RunSettings,
    stop: &CancellationToken,
) -> PassOutcome {
    let pass_stop = stop.child_token();
    let limit_reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let deadline = Instant::now() + settings.pass_limit;
    let pass_limit = settings.pass_limit;
    let timer_stop = pass_stop.clone();
    let timer_flag = limit_reached.clone();
    let timer_name = submitter.name().to_owned();
    let timer = tokio::spawn(async move {
        tokio::time::sleep(pass_limit).await;
        timer_flag.store(true, std::sync::atomic::Ordering::Release);
        tracing::info!(
            collector = %timer_name,
            pass_limit_seconds = pass_limit.as_secs(),
            "collector pass reached time limit; signalling stop so position can be saved"
        );
        timer_stop.cancel();
    });

    let pass_submitter = submitter.for_pass(pass_stop.clone(), Some(deadline));
    let pass = collector.collect(&pass_submitter);
    let stopped_long_ago = async {
        pass_stop.cancelled().await;
        tokio::time::sleep(settings.stop_wait).await;
    };
    let outcome = tokio::select! {
        ended = pass => PassOutcome::Ended {
            result: ended,
            limit_reached: limit_reached.load(std::sync::atomic::Ordering::Acquire),
        },
        () = stopped_long_ago => {
            let hit_limit = limit_reached.load(std::sync::atomic::Ordering::Acquire);
            tracing::warn!(
                collector = submitter.name(),
                limit_reached = hit_limit,
                "the pass didn't end within {:?} of the stop: what it held goes back to its source",
                settings.stop_wait
            );
            PassOutcome::TimedOut {
                limit_reached: hit_limit,
            }
        }
    };
    timer.abort();
    outcome
}

/// Runs `collector`'s passes until `stop`, signalling each pass at `settings.pass_limit` and
/// waiting at most `settings.stop_wait` after a stop (the module docs). Returns how many passes
/// ended.
pub async fn run_passes(
    collector: &dyn Collector,
    submitter: &Submitter,
    settings: &RunSettings,
    stop: &CancellationToken,
) -> u64 {
    let mut passes = 0;
    while !stop.is_cancelled() {
        let ended = match run_one_pass(collector, submitter, settings, stop).await {
            PassOutcome::Ended { result, .. } => result,
            PassOutcome::TimedOut { .. } => {
                if stop.is_cancelled() {
                    return passes;
                }
                Err(format!(
                    "pass exceeded stop grace ({:?}) after pass time limit",
                    settings.stop_wait
                ))
            }
        };
        passes += 1;
        let wait = match ended {
            Ok(Pass::More) => Duration::ZERO,
            Ok(Pass::Drained) => settings.poll,
            Err(e) => {
                tracing::error!(collector = submitter.name(), "a pass failed: {e}");
                settings.poll.max(Duration::from_secs(1))
            }
        };
        if !wait.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.cancelled() => {}
            }
        }
    }
    passes
}

/// How a collector Lambda invocation expects to be triggered (PLAN.md 8.10).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CollectorTrigger {
    /// Detect SQS events by the presence of a `"Records"` array; treat all other payloads as a
    /// scheduled pass.
    #[default]
    Auto,
    /// Always run one bounded collection pass (EventBridge schedule).
    Schedule,
    /// Always parse the payload as an SQS event batch and return `batchItemFailures` (email
    /// collector SQS event source mapping).
    Sqs,
}

/// AWS Lambda handler for a collector: runs either one time-bounded collection pass (EventBridge)
/// or an SQS partial-batch invocation (`Collector::collect_sqs_record`, PLAN.md 8.10).
pub struct CollectorLambdaHandler {
    collector: Arc<dyn Collector>,
    submitter: Submitter,
    settings: RunSettings,
    trigger: CollectorTrigger,
}

impl CollectorLambdaHandler {
    pub fn new(
        collector: Arc<dyn Collector>,
        submitter: Submitter,
        settings: RunSettings,
        trigger: CollectorTrigger,
    ) -> Self {
        Self {
            collector,
            submitter,
            settings,
            trigger,
        }
    }

    async fn handle_sqs(
        &self,
        event: SqsEvent,
        invocation_trace_id: Option<&str>,
        shutdown: CancellationToken,
    ) -> Value {
        let mut failed = Vec::new();
        let pass_submitter = self.submitter.for_pass(shutdown.clone(), None);
        for record in &event.records {
            if shutdown.is_cancelled() {
                tracing::warn!(
                    collector = self.submitter.name(),
                    message_id = %record.message_id,
                    "invocation cancelled before collector SQS record started; reporting failure"
                );
                failed.push(record.message_id.clone());
                continue;
            }
            let span = tracing::info_span!(
                "lambda.record",
                collector = self.submitter.name(),
                message_id = %record.message_id,
                kind = "collector",
            );
            let meta = record_trace_metadata(record, invocation_trace_id);
            ace_pool::telemetry::set_parent_from_metadata(&span, &meta);
            let result = self
                .collector
                .collect_sqs_record(record, &pass_submitter)
                .instrument(span)
                .await;
            if let Err(why) = result {
                tracing::error!(
                    collector = self.submitter.name(),
                    message_id = %record.message_id,
                    error = %why,
                    "collector SQS record failed"
                );
                failed.push(record.message_id.clone());
            }
        }
        let response = SqsBatchResponse::from_failed_ids(failed);
        serde_json::to_value(response)
            .unwrap_or_else(|_| serde_json::json!({"batchItemFailures": []}))
    }
}

impl LambdaHandler for CollectorLambdaHandler {
    fn handle<'a>(
        &'a self,
        invocation: &'a Invocation,
        shutdown: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LambdaHandlerError>> + Send + 'a>> {
        Box::pin(async move {
            let is_sqs = match self.trigger {
                CollectorTrigger::Sqs => true,
                CollectorTrigger::Schedule => false,
                CollectorTrigger::Auto => serde_json::from_slice::<Value>(&invocation.payload)
                    .ok()
                    .and_then(|v| v.get("Records").and_then(Value::as_array).map(|_| true))
                    .unwrap_or(false),
            };
            if is_sqs {
                let event: SqsEvent = serde_json::from_slice(&invocation.payload)
                    .map_err(|e| LambdaHandlerError::new("InvalidSqsEvent", e.to_string()))?;
                return Ok(self
                    .handle_sqs(event, invocation.trace_id.as_deref(), shutdown)
                    .await);
            }

            let mut pass_settings = self.settings;
            // Cap the pass limit below Lambda's remaining invocation budget minus stop_wait so
            // the collector always gets its save-position window before Lambda kills the runtime.
            if let Some(budget) = invocation.work_budget() {
                let safe_limit = budget.saturating_sub(pass_settings.stop_wait);
                if !safe_limit.is_zero() && safe_limit < pass_settings.pass_limit {
                    pass_settings.pass_limit = safe_limit;
                }
            }
            match run_one_pass(
                self.collector.as_ref(),
                &self.submitter,
                &pass_settings,
                &shutdown,
            )
            .await
            {
                PassOutcome::Ended {
                    result: Ok(pass),
                    limit_reached,
                } => Ok(serde_json::json!({
                    "collector": self.submitter.name(),
                    "outcome": match pass {
                        Pass::Drained => "drained",
                        Pass::More => "more",
                    },
                    "limit_reached": limit_reached,
                })),
                PassOutcome::Ended {
                    result: Err(e),
                    limit_reached,
                } => Err(LambdaHandlerError::new(
                    "CollectorPassError",
                    format!(
                        "collector {} pass failed (limit_reached={limit_reached}): {e}",
                        self.submitter.name()
                    ),
                )),
                PassOutcome::TimedOut { limit_reached } => Err(LambdaHandlerError::new(
                    "CollectorPassTimeout",
                    format!(
                        "collector {} pass did not finish within {:?} after stop (limit_reached={limit_reached})",
                        self.submitter.name(),
                        pass_settings.stop_wait,
                    ),
                )),
            }
        })
    }
}

/// Prepared collector runtime state shared by `ace collect` and `ace lambda collect`.
pub(crate) struct PreparedCollector {
    pub(crate) collector: Arc<dyn Collector>,
    pub(crate) submitter: Submitter,
    pub(crate) settings: RunSettings,
    pub(crate) stop: CancellationToken,
}

pub(crate) async fn prepare_collector(
    app: &App,
    name: &str,
    default_max_connections: u32,
) -> Result<PreparedCollector> {
    use ace_core::db::Db;

    let Some((spec, build)) = app.collectors.iter().find(|(spec, _)| spec.name == name) else {
        let names: Vec<&str> = app.collectors.iter().map(|(s, _)| s.name).collect();
        anyhow::bail!("this binary has no collector {name:?}; it has {names:?}");
    };
    let overlay = crate::cli::overlay(app)?;
    let section = overlay.collectors.get(name).cloned().unwrap_or_default();
    let settings = RunSettings::from_section(&section)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("the overlay's collectors.{name}"))?;
    let component = format!("collector:{name}");
    let bindings = overlay.bind(
        &format!("collectors.{name}.connections"),
        spec.connections,
        &section.connections,
    )?;
    let names: Vec<&str> = spec
        .secrets
        .iter()
        .copied()
        .chain(ace_sdk::connections::secret_names(&bindings))
        .collect();
    let resolved = ace_pool::secrets::resolve_names(
        &component,
        &names,
        &overlay,
        &ace_pool::secrets::process_env,
    );
    let collector = build(&CollectorSetup {
        settings: section.settings.clone(),
        secrets: resolved.only(spec.secrets),
        connections: ace_sdk::Connections::resolve(&bindings, &resolved),
    })
    .map_err(anyhow::Error::msg)
    .with_context(|| format!("building the collector {name}"))?;

    let db_config = crate::cli::db_config(&format!("ace-collect-{name}"), default_max_connections)?;
    let db = Db::connect(&db_config)
        .await
        .context("connecting to Postgres")?;
    crate::database::verify_startup(&db, &["collectors"]).await?;
    let bucket =
        crate::cli::submitting_bucket(&db, &format!("ace-rs-collect-{name}-cache")).await?;
    let service = crate::cli::submitting_service(app, &overlay, db)?;
    let stop = CancellationToken::new();
    let submitter = Submitter::new(
        name,
        service,
        bucket,
        settings.key_lifetime,
        settings.retry,
        stop.clone(),
    )?;
    Ok(PreparedCollector {
        collector,
        submitter,
        settings,
        stop,
    })
}

/// `ace collect <name>`. Enters Lambda mode automatically when `AWS_LAMBDA_RUNTIME_API` is set.
pub fn run(
    app: &App,
    name: &str,
    telemetry: &mut ace_pool::telemetry::Telemetry,
) -> Result<ExitCode> {
    if crate::lambda::is_lambda_env() {
        return crate::lambda::collector_lambda_main(app, name, CollectorTrigger::Auto, telemetry);
    }
    telemetry.start_export().context("starting span export")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = runtime.block_on(collect(app, name));
    runtime.shutdown_timeout(Duration::from_secs(5));
    code
}

async fn collect(app: &App, name: &str) -> Result<ExitCode> {
    let PreparedCollector {
        collector,
        submitter,
        settings,
        stop,
    } = prepare_collector(app, name, 10).await?;
    let stopping = stop.clone();
    tokio::spawn(async move {
        crate::serve::wait_for_stop().await;
        stopping.cancel();
    });
    tracing::info!(
        collector = name,
        key_lifetime_seconds = settings.key_lifetime.num_seconds(),
        poll_seconds = settings.poll.as_secs(),
        pass_limit_seconds = settings.pass_limit.as_secs(),
        submit_attempts = settings.retry.attempts,
        "collecting"
    );
    let passes = run_passes(collector.as_ref(), &submitter, &settings, &stop).await;
    tracing::info!(collector = name, passes, "collection ended");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests;
