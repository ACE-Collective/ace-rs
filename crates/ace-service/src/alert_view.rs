//! What the alert view (PLAN.md 5.8) reads: an alert's whole tree in one snapshot, and a watch that says
//! when a result lands on it, so an open page can draw it again.
//!
//! The tree is ace3's `TreeNode` walk (`app/analysis/views/index.py`) in rows: the observables the
//! submission added, each with its modules' results, each result with the observables it added
//! (`analysis.result_additions`), and so on down. The submission's observables are those added in the
//! transaction that made the root (`submit::create`), whose `created_at` is the root's, since both are
//! that transaction's `now()`; a result lands in a later one. An adapter draws it; this gives it every observable
//! with what's recorded about it, and which result added which. It's one read under `alert:read`, in one
//! repeatable-read transaction, so a page never shows half a landing. ace3 draws an alert of any size;
//! here a tree holds at most `MAX_TREE_OBSERVABLES`, and says when it was cut short.
//!
//! The watch is `LISTEN ace_rs_results`, which migration 0029's trigger notifies with a result's root and
//! id when it lands, and migration 0063's with the root when the alert's owner changes, so an open page
//! can say so. A notification is a wakeup and carries nothing to show: the watcher reads the tree
//! again through `alert_tree`, which checks its permission again. One feed serves every watch in the
//! process: it subscribes to the channel with the first watch and runs from then on, as the channel
//! stays listened to anyway. The subscription is on the `Db`'s listener (`ace_core::notify`), whose
//! one connection is outside the pool and shared with the core's listeners, so an open page takes no
//! connection from the transactions. Each watch holds one `watch` channel's
//! receiver, whose value is a count, so a burst of landings while the watcher is busy is one wakeup and
//! nothing queues up behind a slow one. Notifications go out at commit and aren't ordered by result id,
//! so a watcher reads the whole tree on every wakeup rather than results after an id.
//!
//! A notification sent while the listener reconnects is lost, so on reconnecting (`Notice::Missed`) the
//! feed wakes every watch.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ace_core::notify::{Notice, Subscription};
use tokio::sync::watch;
use uuid::Uuid;

use crate::alerts::{
    Alert, AlertObservable, ModuleResult, ObservableLoad, ResultDetails, alert_in, links,
    observable_display_label, observable_display_value, observables_in,
};
use crate::permission::ALERT_READ;
use crate::{Service, ServiceError};

/// The most observables a tree holds. ace3 has no limit; this keeps one page's read and its HTML
/// bounded, and a tree past it says it was cut short.
pub const MAX_TREE_OBSERVABLES: i64 = 5000;

/// The channel migration 0029's trigger notifies, with `<root>/<result id>`, and migration 0063's, with
/// `<root>/owner`.
pub const RESULTS_CHANNEL: &str = "ace_rs_results";

/// That a result added an observable to the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addition {
    pub result: i64,
    pub observable: i64,
}

/// The selected observable and, on a result page, the visible observables that result added.
pub struct AlertBranch {
    pub tree: AlertTree,
    pub added: Vec<ResultAddition>,
    pub more: bool,
}

/// Link text for an addition. Opening the link loads its own analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultAddition {
    pub id: i64,
    pub label: String,
    pub value: String,
    pub tags: Vec<String>,
}

/// One result of an alert together with the alert's tree skeleton (`Service::alert_result_tree`),
/// omitting unrelated result `details`, relationships, alert comments, SVS lookups, root counts,
/// root detections, and origin.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertResultTree {
    pub alert_id: Uuid,
    pub alert_title: String,
    /// Up to `MAX_TREE_OBSERVABLES` observables in the order they were added, each with its files,
    /// file type, results (`details` populated only for the selected result and `{}` otherwise),
    /// failed modules, and detections, without relationships.
    pub observables: Vec<AlertObservable>,
    /// The observables the submission or an analyst added, at the top of the tree, in id order.
    pub top: Vec<i64>,
    /// Which result added which observable, without those an observable modifier rule's `ignore`
    /// took out.
    pub additions: Vec<Addition>,
    /// Whether the alert has more observables than `MAX_TREE_OBSERVABLES`.
    pub truncated: bool,
}

/// One result of an alert with its alert title, observable display fields, and visible additions
/// (`Service::alert_result`), loaded without the rest of the alert tree.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertResult {
    pub alert_id: Uuid,
    pub alert_title: String,
    pub observable_id: i64,
    pub observable_label: String,
    pub observable_value: String,
    pub result: ModuleResult,
    pub added: Vec<ResultAddition>,
    pub more_added: bool,
}

async fn result_additions(
    tx: &mut ace_core::db::Tx<'_>,
    id: Uuid,
    result: i64,
) -> Result<(Vec<ResultAddition>, bool), ServiceError> {
    // Several file paths can name one observable. Count it once, at its first visible addition.
    let mut rows = sqlx::query!(
        r#"WITH added AS (
               SELECT a.observable_id, min(a.id) AS first_id
               FROM analysis.result_additions a
               JOIN analysis.observables o ON o.root_id = a.root_id AND o.id = a.observable_id
               WHERE a.root_id = $1 AND a.result_id = $2 AND NOT a.ignored AND NOT o.ignored
               GROUP BY a.observable_id ORDER BY first_id LIMIT $3
           )
           SELECT o.id, o.type, o.value, o.display_type, o.display_value, o.tags,
                  CASE WHEN o.type = 'file' THEN
                    (SELECT path FROM analysis.files f
                     WHERE f.root_id = $1 AND f.observable_id = o.id
                     ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1)
                  END AS path
           FROM added JOIN analysis.observables o ON o.root_id = $1 AND o.id = added.observable_id
           ORDER BY added.first_id"#,
        id,
        result,
        i64::from(crate::MAX_OBSERVABLES_PAGE) + 1,
    )
    .fetch_all(tx.conn())
    .await?;
    let limit = crate::MAX_OBSERVABLES_PAGE as usize;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let added = rows
        .into_iter()
        .map(|o| ResultAddition {
            id: o.id,
            label: observable_display_label(&o.r#type, o.display_type.as_deref()),
            value: observable_display_value(
                &o.value,
                o.path.as_deref(),
                o.display_value.as_deref(),
            ),
            tags: o.tags,
        })
        .collect();
    Ok((added, more))
}

/// An alert's tree, as one snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertTree {
    pub alert: Alert,
    /// Its observables in the order they were added, each with its results, files and detections.
    pub observables: Vec<AlertObservable>,
    /// The observables the submission added, at the top of the tree, in the order it added them.
    pub top: Vec<i64>,
    /// Which result added which observable, in the order each result listed them, without those an
    /// observable modifier rule's `ignore` took out.
    pub additions: Vec<Addition>,
    /// The detections on the alert itself rather than on one of its observables, such as
    /// `configuration_defined_tagging`'s (PLAN.md 7.6), in the order they were made.
    pub root_detections: Vec<crate::alerts::AlertDetection>,
    /// Whether the alert has more observables than `MAX_TREE_OBSERVABLES`, which this leaves out.
    pub truncated: bool,
    /// What the root's submitter said about it, as `analysis.roots.origin` keeps it: its alert type,
    /// tool and details, such as a hunt's query and matched events. Null when it said nothing. The
    /// alert page chooses its summary by the alert type and draws it from the details.
    pub origin: serde_json::Value,
}

impl AlertTree {
    /// The root's alert type, ace3's `alert_type`, such as `mailbox` or `hunter - splunk - v2`: its
    /// origin's `alert_type`, which is also what a module reads on the lease's tree. None when the
    /// submitter named none.
    pub fn alert_type(&self) -> Option<&str> {
        self.origin
            .get("alert_type")
            .and_then(|kind| kind.as_str())
            .filter(|kind| !kind.is_empty())
    }
}

/// One open watch on an alert. Dropping it stops it.
pub struct AlertWatch {
    root: Uuid,
    receiver: Option<watch::Receiver<u64>>,
    feed: Arc<FeedState>,
}

impl AlertWatch {
    /// Waits until a result lands on the alert, or the listener reconnected and may have missed one.
    /// Every landing since the last call is one wakeup.
    pub async fn changed(&mut self) {
        let Some(receiver) = self.receiver.as_mut() else {
            return std::future::pending().await;
        };
        if receiver.changed().await.is_err() {
            // the sender only goes when the last receiver does, which this is one of
            std::future::pending::<()>().await;
        }
    }

    pub fn root(&self) -> Uuid {
        self.root
    }
}

impl Drop for AlertWatch {
    fn drop(&mut self) {
        drop(self.receiver.take());
        let mut state = self.feed.lock();
        if state
            .roots
            .get(&self.root)
            .is_some_and(|sender| sender.receiver_count() == 0)
        {
            state.roots.remove(&self.root);
        }
    }
}

impl std::fmt::Debug for AlertWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertWatch")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// The process's feed and who it wakes. `Service` holds one, shared by its clones.
#[derive(Debug, Default)]
pub(crate) struct Feed {
    state: Arc<FeedState>,
    /// The feed's task, started by the first watch; two first watches start one.
    task: tokio::sync::OnceCell<tokio::task::JoinHandle<()>>,
}

impl Drop for Feed {
    fn drop(&mut self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }
}

#[derive(Debug, Default)]
struct FeedState {
    inner: Mutex<FeedInner>,
}

#[derive(Debug, Default)]
struct FeedInner {
    roots: HashMap<Uuid, watch::Sender<u64>>,
}

impl FeedState {
    fn lock(&self) -> std::sync::MutexGuard<'_, FeedInner> {
        // nothing panics while holding it, and the map is still whole if something did
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn wake(&self, root: Option<Uuid>) {
        let state = self.lock();
        match root {
            Some(root) => {
                if let Some(sender) = state.roots.get(&root) {
                    sender.send_modify(|count| *count = count.wrapping_add(1));
                }
            }
            None => {
                for sender in state.roots.values() {
                    sender.send_modify(|count| *count = count.wrapping_add(1));
                }
            }
        }
    }
}

/// The feed's loop: wakes the watches of each notified root, and every watch after a reconnect.
async fn listen(mut subscription: Subscription, state: Arc<FeedState>) {
    loop {
        match subscription.recv().await {
            Notice::Payload(payload) => {
                let root = payload
                    .split_once('/')
                    .and_then(|(root, _)| root.parse::<Uuid>().ok());
                match root {
                    Some(root) => state.wake(Some(root)),
                    None => tracing::warn!(payload, "an unreadable result notification"),
                }
            }
            // the listener reconnected, or this fell behind: what was sent meanwhile is lost
            Notice::Missed => state.wake(None),
        }
    }
}

impl Service {
    /// An alert's whole tree, as one snapshot, for the alert view. It needs `alert:read`.
    pub async fn alert_tree(
        &self,
        actor: &crate::Actor,
        id: Uuid,
    ) -> Result<AlertTree, ServiceError> {
        let comments = self.reads_comments();
        self.gate
            .read(actor, "alert_tree", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let alert = alert_in(tx, id, comments).await?;
                    let (observables, truncated) = observables_in(
                        tx,
                        id,
                        None,
                        MAX_TREE_OBSERVABLES,
                        ObservableLoad::full(true),
                        None,
                    )
                    .await?;
                    let additions = sqlx::query_as!(
                        Addition,
                        "SELECT result_id AS result, observable_id AS observable
                         FROM analysis.result_additions WHERE root_id = $1 AND NOT ignored
                         ORDER BY id",
                        id,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let root_detections = sqlx::query!(
                        "SELECT description, details FROM analysis.detections
                         WHERE root_id = $1 AND observable_id IS NULL ORDER BY id",
                        id,
                    )
                    .fetch_all(tx.conn())
                    .await?
                    .into_iter()
                    .map(|row| crate::alerts::AlertDetection {
                        description: row.description,
                        details: row.details,
                        module: None,
                    })
                    .collect();
                    let top = sqlx::query_scalar!(
                        "SELECT o.id FROM analysis.observables o
                         JOIN analysis.roots r ON r.id = o.root_id
                         WHERE o.root_id = $1
                           AND (o.created_at = r.created_at OR o.added_by IS NOT NULL)
                         ORDER BY o.id",
                        id,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let origin =
                        sqlx::query_scalar!("SELECT origin FROM analysis.roots WHERE id = $1", id,)
                            .fetch_optional(tx.conn())
                            .await?
                            .flatten()
                            .unwrap_or(serde_json::Value::Null);
                    Ok(AlertTree {
                        alert,
                        observables,
                        top,
                        additions,
                        root_detections,
                        truncated,
                        origin,
                    })
                })
            })
            .await
    }

    /// One observable and its results for links that can fall beyond the tree's page limit.
    pub async fn alert_branch(
        &self,
        actor: &crate::Actor,
        id: Uuid,
        observable: i64,
        result: Option<i64>,
    ) -> Result<AlertBranch, ServiceError> {
        self.gate
            .read(actor, "alert_branch", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let alert = alert_in(tx, id, false).await?;
                    // A keyset read can return the next observable if this one isn't in the alert.
                    let after = observable.saturating_sub(1);
                    let (observables, _) =
                        observables_in(tx, id, Some(after), 1, ObservableLoad::full(true), None)
                            .await?;
                    if observables.first().is_none_or(|o| o.id != observable) {
                        return Err(ServiceError::NotFound(format!(
                            "no observable {observable} in alert {id}"
                        )));
                    }
                    let (added, more) = match result {
                        Some(result) => {
                            if !observables[0].results.iter().any(|r| r.id == result) {
                                return Err(ServiceError::NotFound(format!(
                                    "no result {result} on observable {observable} in alert {id}"
                                )));
                            }
                            result_additions(tx, id, result).await?
                        }
                        None => (Vec::new(), false),
                    };
                    let tree = AlertTree {
                        alert,
                        observables,
                        top: vec![observable],
                        additions: Vec::new(),
                        root_detections: Vec::new(),
                        truncated: false,
                        origin: serde_json::Value::Null,
                    };
                    Ok(AlertBranch { tree, added, more })
                })
            })
            .await
    }

    /// One result of an alert with its alert title, observable display fields, and visible
    /// additions, as one snapshot. It needs `alert:read` and returns `NotFound` when the root
    /// isn't an alert or doesn't hold the result.
    pub async fn alert_result(
        &self,
        actor: &crate::Actor,
        id: Uuid,
        result: i64,
    ) -> Result<AlertResult, ServiceError> {
        self.gate
            .read(actor, "alert_result", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let row = sqlx::query!(
                        r#"SELECT rt.description AS alert_title,
                                  o.id AS observable_id,
                                  o.type AS observable_type,
                                  o.value AS observable_value,
                                  o.display_type,
                                  o.display_value,
                                  CASE WHEN o.type = 'file' THEN
                                    (SELECT path FROM analysis.files f
                                     WHERE f.root_id = $1 AND f.observable_id = o.id
                                     ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1)
                                  END AS path,
                                  r.id,
                                  r.module,
                                  r.analysis_type,
                                  r.schema_version,
                                  r.summary,
                                  r.error,
                                  r.tags,
                                  r.details,
                                  r.created_at,
                                  r.cached_at,
                                  r.pivot_links
                           FROM analysis.results r
                           JOIN analysis.observables o
                             ON o.root_id = r.root_id AND o.id = r.observable_id
                           JOIN analysis.roots rt
                             ON rt.id = r.root_id
                           WHERE r.root_id = $1 AND r.id = $2 AND rt.alerted_at IS NOT NULL"#,
                        id,
                        result,
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(row) = row else {
                        return Err(ServiceError::NotFound(format!(
                            "no result {result} in alert {id}"
                        )));
                    };
                    let (added, more_added) = result_additions(tx, id, result).await?;
                    Ok(AlertResult {
                        alert_id: id,
                        alert_title: row.alert_title,
                        observable_id: row.observable_id,
                        observable_label: observable_display_label(
                            &row.observable_type,
                            row.display_type.as_deref(),
                        ),
                        observable_value: observable_display_value(
                            &row.observable_value,
                            row.path.as_deref(),
                            row.display_value.as_deref(),
                        ),
                        result: ModuleResult {
                            id: row.id,
                            module: row.module,
                            analysis_type: row.analysis_type,
                            schema_version: row.schema_version,
                            summary: row.summary,
                            error: row.error,
                            tags: row.tags,
                            details: row.details,
                            created_at: row.created_at,
                            cached_at: row.cached_at,
                            pivot_links: links(row.pivot_links),
                        },
                        added,
                        more_added,
                    })
                })
            })
            .await
    }

    /// One result of an alert together with the tree skeleton needed for an inspector tree, as one
    /// snapshot. It needs `alert:read` and returns `NotFound` when the root isn't an alert, doesn't
    /// hold the result, or the result's observable falls past `MAX_TREE_OBSERVABLES`.
    pub async fn alert_result_tree(
        &self,
        actor: &crate::Actor,
        id: Uuid,
        result: i64,
    ) -> Result<AlertResultTree, ServiceError> {
        self.gate
            .read(actor, "alert_result_tree", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let header = sqlx::query!(
                        "SELECT rt.description AS alert_title, rt.created_at AS root_created_at
                         FROM analysis.results r
                         JOIN analysis.roots rt ON rt.id = r.root_id
                         WHERE r.root_id = $1 AND r.id = $2 AND rt.alerted_at IS NOT NULL",
                        id,
                        result,
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(header) = header else {
                        return Err(ServiceError::NotFound(format!(
                            "no result {result} in alert {id}"
                        )));
                    };
                    let mut top = Vec::new();
                    let (observables, truncated) = observables_in(
                        tx,
                        id,
                        None,
                        MAX_TREE_OBSERVABLES,
                        ObservableLoad {
                            failed: true,
                            relationships: false,
                            details: ResultDetails::Only(result),
                        },
                        Some((header.root_created_at, &mut top)),
                    )
                    .await?;
                    if !observables
                        .iter()
                        .any(|o| o.results.iter().any(|r| r.id == result))
                    {
                        return Err(ServiceError::NotFound(format!(
                            "no result {result} in alert {id}"
                        )));
                    }
                    let additions = sqlx::query_as!(
                        Addition,
                        "SELECT result_id AS result, observable_id AS observable
                         FROM analysis.result_additions WHERE root_id = $1 AND NOT ignored
                         ORDER BY id",
                        id,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(AlertResultTree {
                        alert_id: id,
                        alert_title: header.alert_title,
                        observables,
                        top,
                        additions,
                        truncated,
                    })
                })
            })
            .await
    }

    /// Watches an alert for results landing. It needs `alert:read`, and the alert has to exist. When this
    /// returns, the listener is listening, so a result that lands after it wakes the watch: a caller reads
    /// the tree after this, not before, to miss nothing.
    pub async fn watch_alert(
        &self,
        actor: &crate::Actor,
        id: Uuid,
    ) -> Result<AlertWatch, ServiceError> {
        self.gate
            .read(actor, "watch_alert", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let alert = sqlx::query_scalar!(
                        "SELECT alerted_at IS NOT NULL FROM analysis.roots WHERE id = $1",
                        id,
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .flatten();
                    if alert == Some(true) {
                        Ok(())
                    } else {
                        Err(crate::alerts::no_alert(id))
                    }
                })
            })
            .await?;
        let feed = &self.feed;
        let receiver = feed
            .state
            .lock()
            .roots
            .entry(id)
            .or_insert_with(|| watch::channel(0).0)
            .subscribe();
        // made before the feed is sure to listen, so a failure below drops it and its entry
        let watch = AlertWatch {
            root: id,
            receiver: Some(receiver),
            feed: feed.state.clone(),
        };
        feed.task
            .get_or_try_init(|| async {
                let subscription = self
                    .gate
                    .db()
                    .notifications()
                    .subscribe(RESULTS_CHANNEL)
                    .await?;
                Ok::<_, ServiceError>(tokio::spawn(listen(subscription, feed.state.clone())))
            })
            .await?;
        Ok(watch)
    }

    /// How many alerts have an open watch, for a test to see that a closed page leaves nothing behind.
    pub fn watching(&self) -> usize {
        self.feed.state.lock().roots.len()
    }
}
