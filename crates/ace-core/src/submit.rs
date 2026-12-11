//! Submissions (PLAN.md 2.28): a new root with its observables, files and analysis mode, and
//! its first tasks.
//!
//! `ace-api` takes them at `POST /api/analysis/v1/submit` (PLAN.md 5.5), and
//! `ace_service::Service::submit` records who made one, in the transaction this module writes in.
//! The core keeps what a submission does to the tree and the queue, as it keeps what a disposition
//! does (`Orchestrator::stop_for_disposition`), and can't make a root from a submission on its own.
//!
//! `prepare` checks a submission before anything is written. `create` then, in the caller's
//! transaction, creates the root, puts each file in the bucket's `alert_files` pool held by the
//! root, adds the observables and the file observables, and queues what is eligible in the root's
//! mode (`Orchestrator::start`). A file's path in the alert is the name it was sent with, and the
//! submission's `file_yara_meta` can give a file `yara_meta` tags.
//!
//! A root submitted in the `correlation` mode is an alert as it's created, whoever submits it, as
//! ace3's `remote_node.submit_local` and its API's `submit` call `ALERT` on one (PLAN.md decision 54).
//! A root submitted in another mode becomes an alert when a detection lands on it in a detectable
//! mode, a submitted detection included (`Orchestrator::start`).
//!
//! A submitter inside ACE, such as the hunter (PLAN.md 6.4), adds an [`Origin`]: what the API's
//! submission doesn't take yet. Its observables carry display types, relationships and detections,
//! its tags are the root's own (`analysis.roots.tags`, decision 54), and the rest of what the
//! submitter said about the root, such as ace3's alert type, tool, queue and details, is kept as it
//! said it in `analysis.roots.origin` until roots have columns for them. The queue has one (PLAN.md
//! 7.13): `Origin::queue` is the alert's first.

use std::collections::BTreeMap;

use ace_results::{AlertPath, Detection, FileRole, NewObservable, ObservableKind, YaraMeta};
use ace_store::Spooled;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bucket::{ALERT_FILES, Bucket, BucketError, Hold};
use crate::db::{DbError, Retryable, Tx};
use crate::observable_rules::Rewrites;
use crate::orchestrator::{Orchestrator, OrchestratorError};
use crate::queue::TaskId;
use crate::tree::{self, EventTime, NewRoot};

/// What a submitter sends in the `analysis` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub description: String,
    /// The root's analysis mode; the default mode when it's left out.
    #[serde(default)]
    pub analysis_mode: Option<String>,
    /// When the event happened. Left out, the root's event time is the time it was submitted.
    #[serde(default)]
    pub event_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub observables: Vec<SubmittedObservable>,
    /// `yara_meta` tags for submitted files, by the file's path in the alert: what a submitter
    /// that took the file from something else already knows it is, such as an email's
    /// attachment (`type=email.attachment`). YARA rules with `meta_tags` scan by these.
    #[serde(default)]
    pub file_yara_meta: BTreeMap<String, Vec<YaraMeta>>,
}

/// An observable the submission adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmittedObservable {
    #[serde(rename = "type")]
    pub kind: ObservableKind,
    pub value: String,
    #[serde(default)]
    pub time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub directives: Vec<String>,
    #[serde(default)]
    pub exclude_modules: Vec<String>,
}

/// What a submitter inside ACE adds to a [`Submission`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Origin {
    /// The event time is the time the submitter processed the event, ace3's `query_time`, because
    /// the event had no time of its own.
    pub event_time_from_query: bool,
    /// Observables with what the API's don't carry, added after the submission's own.
    pub observables: Vec<NewObservable>,
    /// What the submitter said about the root, kept as it is in `analysis.roots.origin`.
    pub details: Option<serde_json::Value>,
    /// The queue the alert starts in, such as a hunt's `queue`; `tree::DEFAULT_QUEUE` when None. A
    /// router's decision never takes an alert out of a queue a submitter named (PLAN.md 7.13).
    pub queue: Option<String>,
    /// The root's links out of ACE, such as those a hunt renders for its alert (ace3's
    /// `RootAnalysis.pivot_links`, PLAN.md decision 32 part (b)), which its alert's summary shows.
    pub pivot_links: Vec<ace_results::PivotLink>,
    /// The root's own tags, ace3's `RootAnalysis.add_tag`, such as a hunt's or a feed's: merged into
    /// `analysis.roots.tags`, where the alert shows them and the alert list's Tag filter finds them.
    /// An empty tag is left out.
    pub tags: Vec<String>,
}

/// A submitted file: its bytes, spooled on this node, and its path in the alert.
#[derive(Debug)]
pub struct SubmittedFile {
    pub path: AlertPath,
    pub spooled: Spooled,
}

/// What a submission made: the root and the tasks it queued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submitted {
    pub uuid: Uuid,
    pub queued: Vec<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    /// The submission can't be taken as it is, and nothing from it was written.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Bucket(#[from] BucketError),
    #[error(transparent)]
    Orchestrator(#[from] OrchestratorError),
}

impl From<DbError> for SubmitError {
    fn from(error: DbError) -> Self {
        SubmitError::Orchestrator(OrchestratorError::Db(error))
    }
}

impl Retryable for SubmitError {
    fn is_retryable(&self) -> bool {
        match self {
            SubmitError::Bucket(BucketError::Db(e)) => e.is_retryable(),
            SubmitError::Orchestrator(e) => e.is_retryable(),
            _ => false,
        }
    }
}

/// Checks a submission and makes the root it would create, in its mode or the default one. Nothing
/// is written.
pub fn prepare(
    orchestrator: &Orchestrator,
    submission: &Submission,
    origin: &Origin,
    files: &[SubmittedFile],
) -> Result<NewRoot, SubmitError> {
    let modes = orchestrator.modes();
    let mode = submission
        .analysis_mode
        .clone()
        .unwrap_or_else(|| modes.default_mode().to_owned());
    if modes.mode(&mode).is_none() {
        return Err(SubmitError::Invalid(format!("no analysis mode {mode:?}")));
    }
    // Postgres refuses a NUL in text. A submitter can change what it sends, unlike a task's end
    // (`without_nul` in `api`), so it's told, rather than a value in the alert being altered.
    let has_nul =
        |json: Result<String, serde_json::Error>| json.is_ok_and(|j| j.contains("\\u0000"));
    if has_nul(serde_json::to_string(submission))
        || has_nul(serde_json::to_string(&origin.observables))
        || has_nul(serde_json::to_string(&origin.details))
        || origin.tags.iter().any(|t| t.contains('\0'))
    {
        return Err(SubmitError::Invalid(
            "a submission can't hold a NUL character".to_owned(),
        ));
    }
    if let Some(queue) = &origin.queue {
        tree::check_queue_name(queue).map_err(SubmitError::Invalid)?;
    }
    if origin.pivot_links.len() > ace_results::MAX_PIVOT_LINKS {
        return Err(SubmitError::Invalid(format!(
            "a root holds at most {} pivot links",
            ace_results::MAX_PIVOT_LINKS
        )));
    }
    if let Some(why) = origin.pivot_links.iter().find_map(|l| l.refusal()) {
        return Err(SubmitError::Invalid(format!("a pivot link: {why}")));
    }
    if let Some(path) = submission
        .file_yara_meta
        .keys()
        .find(|path| !files.iter().any(|f| f.path.as_str() == path.as_str()))
    {
        return Err(SubmitError::Invalid(format!(
            "file_yara_meta names {path:?}, which isn't a submitted file"
        )));
    }
    Ok(NewRoot {
        description: submission.description.clone(),
        event_time: match submission.event_time {
            Some(time) if origin.event_time_from_query => EventTime::QueryTime(time),
            Some(time) => EventTime::Event(time),
            None => EventTime::Now(Utc::now()),
        },
        ..NewRoot::new(mode)
    })
}

fn observable_pairs<'a>(
    submission: &'a Submission,
    origin: &'a Origin,
) -> impl Iterator<Item = (ObservableKind, &'a str)> {
    submission
        .observables
        .iter()
        .map(|o| (o.kind, o.value.as_str()))
        .chain(
            origin
                .observables
                .iter()
                .map(|o| (o.kind, o.value.as_str())),
        )
}

fn delivery_values_from(
    submission: &Submission,
    origin: &Origin,
    rewrites: &Rewrites,
) -> Vec<String> {
    observable_pairs(submission, origin)
        .filter(|(kind, _)| *kind == ObservableKind::EmailDelivery)
        .filter_map(|(kind, value)| rewrites.kept(kind, value))
        .collect()
}

/// Normalized `email_delivery` values that [`create`] will insert for `submission` and `origin`,
/// for callers submitting multiple roots in one transaction to take level-1 shared locks once in
/// ascending order and pass the resulting [`crate::remediation_coverage::DeliveryLocks`] to
/// [`create_with_delivery_locks`].
pub fn delivery_values(submission: &Submission, origin: &Origin) -> Vec<String> {
    let rewrites = Rewrites::of(observable_pairs(submission, origin), |_, _, _| {});
    delivery_values_from(submission, origin, &rewrites)
}

/// Creates `prepare`'s root in the caller's transaction with the submission's observables and
/// files, and queues its first tasks. The caller commits, and may run this again on a retry. The
/// observables' directives are recorded as `from`'s (PLAN.md decision 44): a hunt's, or another
/// submitter's.
///
/// Acquires level-1 shared locks for the submission's `email_delivery` values before creating the
/// root. Callers submitting multiple roots in one transaction must pre-lock the union of all roots'
/// `email_delivery` values in ascending order and call [`create_with_delivery_locks`] instead.
#[allow(clippy::too_many_arguments)]
pub async fn create(
    tx: &mut Tx<'_>,
    bucket: &Bucket,
    orchestrator: &Orchestrator,
    root: &NewRoot,
    submission: &Submission,
    origin: &Origin,
    files: &[SubmittedFile],
    from: tree::DirectivesFrom<'_>,
) -> Result<Vec<TaskId>, SubmitError> {
    // ace3's API and hunter build each observable through its type's class, and leave out one it
    // refuses, saying so. Compute rewrites up front so email_delivery values can take level-1
    // shared locks before creating/locking the root.
    let rewrites = Rewrites::of(observable_pairs(submission, origin), |kind, value, why| {
        tracing::warn!(
            root = %root.id, observable_type = %kind, observable_value = value,
            "a submitted observable isn't added: {why}"
        );
    });
    let delivery_values = delivery_values_from(submission, origin, &rewrites);
    let refs: Vec<&str> = delivery_values.iter().map(String::as_str).collect();
    let delivery_locks =
        crate::remediation_coverage::lock_delivery_values_shared_in(tx, &refs).await?;
    create_in(
        tx,
        &delivery_locks,
        bucket,
        orchestrator,
        root,
        submission,
        origin,
        files,
        from,
        &rewrites,
    )
    .await
}

/// [`create`] for callers that already acquired level-1 shared locks for every `email_delivery`
/// value across one or more roots in `tx` via
/// [`crate::remediation_coverage::lock_delivery_values_shared_in`].
#[allow(clippy::too_many_arguments)]
pub async fn create_with_delivery_locks<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    bucket: &Bucket,
    orchestrator: &Orchestrator,
    root: &NewRoot,
    submission: &Submission,
    origin: &Origin,
    files: &[SubmittedFile],
    from: tree::DirectivesFrom<'_>,
) -> Result<Vec<TaskId>, SubmitError> {
    let rewrites = Rewrites::of(observable_pairs(submission, origin), |kind, value, why| {
        tracing::warn!(
            root = %root.id, observable_type = %kind, observable_value = value,
            "a submitted observable isn't added: {why}"
        );
    });
    let delivery_values = delivery_values_from(submission, origin, &rewrites);
    let refs: Vec<&str> = delivery_values.iter().map(String::as_str).collect();
    delivery_locks.ensure_locked(tx, &refs)?;
    create_in(
        tx,
        delivery_locks,
        bucket,
        orchestrator,
        root,
        submission,
        origin,
        files,
        from,
        &rewrites,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn create_in<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    bucket: &Bucket,
    orchestrator: &Orchestrator,
    root: &NewRoot,
    submission: &Submission,
    origin: &Origin,
    files: &[SubmittedFile],
    from: tree::DirectivesFrom<'_>,
    rewrites: &Rewrites,
) -> Result<Vec<TaskId>, SubmitError> {
    let hold = Hold::root(root.id);
    tree::create_root(tx, root).await?;
    // a correlation root is an alert at once (decision 54); a detection makes one in `start`
    let alerts = root.analysis_mode == crate::modes::CORRELATION;
    let tags: Vec<String> = origin
        .tags
        .iter()
        .filter(|t| !t.is_empty())
        .cloned()
        .collect();
    if origin.details.is_some() || alerts || !tags.is_empty() {
        sqlx::query!(
            "UPDATE analysis.roots
             SET origin = $2, alerted_at = CASE WHEN $3 THEN now() ELSE alerted_at END,
                 tags = analysis.merged(tags, $4)
             WHERE id = $1",
            root.id,
            origin.details,
            alerts,
            &tags,
        )
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
    }
    if !origin.pivot_links.is_empty() {
        sqlx::query!(
            "UPDATE analysis.roots SET pivot_links = $2 WHERE id = $1",
            root.id,
            serde_json::to_value(&origin.pivot_links)
                .map_err(|e| DbError::Decode(format!("the pivot links don't encode: {e}")))?,
        )
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
    }
    if let Some(queue) = &origin.queue {
        sqlx::query!(
            "UPDATE analysis.roots SET queue = $2 WHERE id = $1",
            root.id,
            queue,
        )
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
    }
    // Put bucket objects in ascending sha256 order so concurrent first uploads of the same new
    // objects cannot deadlock on `store.objects`'s primary key.
    let mut by_sha: Vec<&SubmittedFile> = files.iter().collect();
    by_sha.sort_unstable_by_key(|a| a.spooled.sha256);
    by_sha.dedup_by(|a, b| a.spooled.sha256 == b.spooled.sha256);
    for file in by_sha {
        bucket
            .put_in(tx, ALERT_FILES, &file.spooled, Some(&hold))
            .await?;
    }

    let mut submitted_observables = Vec::with_capacity(submission.observables.len());
    for observable in &submission.observables {
        let Some(value) = rewrites.kept(observable.kind, &observable.value) else {
            continue;
        };
        let mut new = NewObservable::new(observable.kind, value);
        new.time = observable.time;
        new.tags = observable.tags.clone();
        new.directives = observable.directives.clone();
        new.exclude_modules = observable.exclude_modules.clone();
        submitted_observables.push(new);
    }
    let mut origin_observables = Vec::with_capacity(origin.observables.len());
    for observable in &origin.observables {
        let mut observable = observable.clone();
        if !rewrites.observable(&mut observable) {
            continue;
        }
        origin_observables.push(observable);
    }
    let file_entries: Vec<(NewObservable, Vec<String>, Option<FileRole>)> = files
        .iter()
        .map(|file| {
            let observable = NewObservable::new(ObservableKind::File, file.spooled.sha256.to_hex());
            let yara_meta_tags = submission.file_yara_meta.get(file.path.as_str());
            let role = yara_meta_tags
                .into_iter()
                .flatten()
                .find_map(FileRole::of_yara_meta);
            let yara_meta: Vec<String> = yara_meta_tags
                .into_iter()
                .flatten()
                .map(|tag| tag.as_str().to_owned())
                .collect();
            (observable, yara_meta, role)
        })
        .collect();

    let (additions, theirs): (Vec<tree::ResultAddition<'_>>, Vec<&[Detection]>) =
        submitted_observables
            .iter()
            .map(|observable| {
                (
                    tree::ResultAddition {
                        observable,
                        file: None,
                    },
                    &[][..],
                )
            })
            .chain(origin_observables.iter().map(|observable| {
                (
                    tree::ResultAddition {
                        observable,
                        file: None,
                    },
                    observable.detections.as_slice(),
                )
            }))
            .chain(
                files
                    .iter()
                    .zip(&file_entries)
                    .map(|(file, (observable, yara_meta, role))| {
                        (
                            tree::ResultAddition {
                                observable,
                                file: Some(tree::AddedFile {
                                    path: file.path.as_str(),
                                    yara_meta,
                                    role: *role,
                                }),
                            },
                            &[][..],
                        )
                    }),
            )
            .unzip();

    let upserted =
        tree::add_submitted_locked(tx, delivery_locks, root.id, from, &additions, alerts).await?;
    let mut added = tree::Added::default();
    let mut detections: Vec<(tree::ObservableId, &Detection)> = Vec::new();
    for (upserted, obs_detections) in upserted.into_iter().zip(theirs) {
        let id = added.observable(upserted).id;
        detections.extend(obs_detections.iter().map(|d| (id, d)));
    }
    tree::add_detections(tx, root.id, None, &detections).await?;
    // before the start's pre rules read the counts
    added.count(tx, root.id).await?;
    Ok(orchestrator.start(tx, root.id).await?)
}
