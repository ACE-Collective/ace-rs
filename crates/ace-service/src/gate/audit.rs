//! What a write says it changed, and the one function that stores it (PLAN.md 5.3, ace3 #830).
//!
//! `Gate::write`'s body has to return `Audited`, so a write can't compile without saying what it
//! changed or that it changed nothing. The gate stores the change in the write's own transaction, so
//! the two commit or roll back together, and a failure to store it fails the write.
//!
//! A row is who (`actor`), what (`action`, the service function's name), when (`created_at`, the
//! transaction's time), from where (`src_ip`, when an adapter gave one: `crate::source`), the target,
//! and the before, after and details below. A read that ace3 audits, such as a file's download, is a row
//! with only details (`Change::read`). As in ace3:
//! - A write that changed nothing has no row, because in ace3's words a no-op "must not look like an
//!   event". `Audited::unchanged` is the claim, and only review and a test catch a body that wrote and
//!   claims it didn't. A repeated disposition isn't one here: it replaces the actor and the time, where
//!   ace3's UPDATE skips it, so it has a row.
//! - An actor refused a permission has a warning in the log and no row, as ace3's 403s do. A row would
//!   need its own transaction, since the refusal rolls this one back, and an actor with no permissions
//!   could then fill a table nothing can delete from.
//! - A row is kept when its target is gone. ace3 keeps an alert's title in its line because "the only
//!   lasting record" of an ignored alert is that line.
//!
//! A row goes on being read for years, so what goes in has to be safe to keep and to show:
//! - No credentials. `Actor` holds a key's id and name, never the key. `before`, `after` and `details`
//!   take only `Recorded` types, each a closed struct, so a request's body or a `serde_json::Value`
//!   can't be passed through. A type holding a credential must not implement `Recorded`.
//! - Text that came from an alert, such as its title, is whatever its sender wrote, and may be a secret
//!   someone pasted. It's data: it's bound as a parameter here, and an adapter must escape it when it
//!   shows it, which askama does (5.7). The text is capped, so an alert can't grow this table by more
//!   than `TITLE_LIMIT`.

use serde::Serialize;
use serde_json::Value;
use sqlx::types::Json;
use uuid::Uuid;

use crate::ServiceError;
use crate::actor::Actor;
use crate::gate::Holder;

/// A value that may be stored in an audit row for as long as the row lasts. See the module's docs:
/// implement it only on a struct of named fields that holds no credential.
pub(crate) trait Recorded: Serialize {}

/// How much of an alert's title a row keeps. ace3's own column, `alerts.description`, is this size.
pub(crate) const TITLE_LIMIT: i32 = 1024;

/// What a change was made to.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    kind: &'static str,
    id: String,
}

impl Target {
    pub(crate) fn root(id: Uuid) -> Self {
        Target {
            kind: "root",
            id: id.to_string(),
        }
    }

    /// A session, by its public id. The id can't authenticate without the secret that only the browser
    /// has, so it's safe to keep here.
    pub(crate) fn session(id: Uuid) -> Self {
        Target {
            kind: "session",
            id: id.to_string(),
        }
    }

    /// An observable of a root, as `<root>/<observable id>`, since an observable's id is only its row's.
    pub(crate) fn observable(root: Uuid, observable: i64) -> Self {
        Target {
            kind: "observable",
            id: format!("{root}/{observable}"),
        }
    }

    /// An email in the archive, by its archive row's id.
    pub(crate) fn archived_email(id: i64) -> Self {
        Target {
            kind: "archived_email",
            id: id.to_string(),
        }
    }

    /// Several emails in the archive read in one download, by their archive rows' ids in order.
    pub(crate) fn archived_emails(ids: &[i64]) -> Self {
        Target {
            kind: "archived_emails",
            id: ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
        }
    }

    /// A detection, by its id (PLAN.md 7.14).
    pub(crate) fn detection(id: i64) -> Self {
        Target {
            kind: "detection",
            id: id.to_string(),
        }
    }

    /// Several detections changed in one write, by their ids in order.
    pub(crate) fn detections(ids: &[i64]) -> Self {
        Target {
            kind: "detections",
            id: ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
        }
    }

    /// A task in the queue, by its id.
    pub(crate) fn task(id: i64) -> Self {
        Target {
            kind: "task",
            id: id.to_string(),
        }
    }

    /// A scheduled maintenance task, by its name (issue #77).
    pub(crate) fn scheduled_task(name: &str) -> Self {
        Target {
            kind: "scheduled_task",
            id: name.to_owned(),
        }
    }

    /// Analysis cache entries invalidated in one write, scoped by entry, module+observable,
    /// observable, or module (issue #79).
    pub(crate) fn analysis_cache(scope: &str) -> Self {
        Target {
            kind: "analysis_cache",
            id: scope.to_owned(),
        }
    }

    /// A command run from the GUI, by its id.
    pub(crate) fn command(id: i64) -> Self {
        Target {
            kind: "command",
            id: id.to_string(),
        }
    }

    /// An action (PLAN.md 7.9): a remediation, a remediation check or a file collection, by its id.
    pub(crate) fn action(id: i64) -> Self {
        Target {
            kind: "action",
            id: id.to_string(),
        }
    }

    /// Several actions queued in one write, by their ids in order.
    pub(crate) fn actions(ids: &[i64]) -> Self {
        Target {
            kind: "actions",
            id: ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
        }
    }

    /// The collections whose files a prune let go of.
    pub(crate) fn expired_collection_files() -> Self {
        Target {
            kind: "file_collections",
            id: "expired".to_owned(),
        }
    }

    /// A YARA rule, by its uuid meta, as the QA matches name it.
    pub(crate) fn qa_rule(uuid: &str) -> Self {
        Target {
            kind: "yara_rule",
            id: uuid.to_owned(),
        }
    }

    /// The QA matches past their expiry, which a prune removes whatever rule they're of.
    pub(crate) fn expired_qa_matches() -> Self {
        Target {
            kind: "yara_qa_matches",
            id: "expired".to_owned(),
        }
    }

    /// A kept YARA QA match, by its id.
    pub(crate) fn qa_match(id: i64) -> Self {
        Target {
            kind: "yara_qa_match",
            id: id.to_string(),
        }
    }

    /// A comment on an observable across alerts, by its id.
    pub(crate) fn observable_comment(id: i64) -> Self {
        Target {
            kind: "observable_comment",
            id: id.to_string(),
        }
    }

    /// A comment on an alert, by its id (PLAN.md 5.15).
    pub(crate) fn alert_comment(id: i64) -> Self {
        Target {
            kind: "alert_comment",
            id: id.to_string(),
        }
    }

    /// The comments one write added to alerts, one an alert, by their ids in order.
    pub(crate) fn alert_comments(ids: &[i64]) -> Self {
        Target {
            kind: "alert_comments",
            id: ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
        }
    }

    /// A signature tuning item, by its id (PLAN.md 5.17).
    pub(crate) fn tuning_item(id: i64) -> Self {
        Target {
            kind: "tuning_item",
            id: id.to_string(),
        }
    }

    /// The signature tuning items one request write added to, by their ids in signature order.
    pub(crate) fn tuning_items(ids: &[i64]) -> Self {
        Target {
            kind: "tuning_items",
            id: ids.iter().map(i64::to_string).collect::<Vec<_>>().join(","),
        }
    }

    /// A data health re-check an analyst asked for.
    pub(crate) fn data_health_verification(id: Uuid) -> Self {
        Target {
            kind: "data_health_verification",
            id: id.to_string(),
        }
    }

    /// A signature tuning request, by its id (PLAN.md 5.17).
    pub(crate) fn tuning_request(id: i64) -> Self {
        Target {
            kind: "tuning_request",
            id: id.to_string(),
        }
    }

    /// An SVS test host, by its id (PLAN.md 7.10).
    pub(crate) fn test_host(id: i64) -> Self {
        Target {
            kind: "svs_test_host",
            id: id.to_string(),
        }
    }

    /// An SVS test run, by its uuid (PLAN.md 7.10 batch 5).
    pub(crate) fn svs_run(uuid: Uuid) -> Self {
        Target {
            kind: "svs_run",
            id: uuid.to_string(),
        }
    }

    /// A decision about a signature for an SVS test on a platform, by `<test>/<platform>/<signature>`
    /// (PLAN.md 7.10 batch 5).
    pub(crate) fn svs_expectation(key: &str) -> Self {
        Target {
            kind: "svs_expectation",
            id: key.to_owned(),
        }
    }

    /// An SVS ignore, by `<test>/<signature>` or `global/<signature>`.
    pub(crate) fn svs_ignore(key: &str) -> Self {
        Target {
            kind: "svs_ignore",
            id: key.to_owned(),
        }
    }

    /// An SVS test's settings, by the test's guid.
    pub(crate) fn svs_test_settings(test: Uuid) -> Self {
        Target {
            kind: "svs_test_settings",
            id: test.to_string(),
        }
    }

    /// An SVS test's exclusion, by the test's guid (PLAN.md 7.10 batch 10).
    pub(crate) fn svs_test_exclusion(test: Uuid) -> Self {
        Target {
            kind: "svs_test_exclusion",
            id: test.to_string(),
        }
    }

    /// A comment on an SVS test run, by its id.
    pub(crate) fn svs_run_comment(id: i64) -> Self {
        Target {
            kind: "svs_run_comment",
            id: id.to_string(),
        }
    }

    /// A maintenance window on an SVS test host, by its uuid.
    pub(crate) fn svs_maintenance_window(uuid: Uuid) -> Self {
        Target {
            kind: "svs_maintenance_window",
            id: uuid.to_string(),
        }
    }

    /// The refused targets of one SVS registration or maintenance call, by the caller's identity.
    pub(crate) fn svs_refusal(caller: &str) -> Self {
        Target {
            kind: "svs_refusal",
            id: caller.to_owned(),
        }
    }

    /// The refused SVS registrations past their day, which the run timers remove.
    pub(crate) fn expired_svs_refusals() -> Self {
        Target {
            kind: "svs_refusals",
            id: "expired".to_owned(),
        }
    }

    /// An SVS sample, a file and a rule it matched, as `<sha256>/<rule uuid>` (PLAN.md 7.10).
    pub(crate) fn svs_sample(sha256: &str, rule_uuid: &str) -> Self {
        Target {
            kind: "svs_sample",
            id: format!("{sha256}/{rule_uuid}"),
        }
    }

    /// A file of SVS's samples, for every rule, by its sha256.
    pub(crate) fn svs_sample_file(sha256: &str) -> Self {
        Target {
            kind: "svs_sample_file",
            id: sha256.to_owned(),
        }
    }

    /// An SVS YARA validation, by its uuid (PLAN.md 7.10 batch 3).
    pub(crate) fn svs_validation(uuid: Uuid) -> Self {
        Target {
            kind: "svs_validation",
            id: uuid.to_string(),
        }
    }

    /// The finished SVS validations past their retention, which a prune removes.
    pub(crate) fn expired_svs_validations() -> Self {
        Target {
            kind: "svs_validations",
            id: "expired".to_owned(),
        }
    }

    /// A repository of SVS's Atomic Red Team catalog, by its name (PLAN.md 7.10 batch 4).
    pub(crate) fn svs_catalog_repository(name: &str) -> Self {
        Target {
            kind: "svs_catalog_repository",
            id: name.to_owned(),
        }
    }

    /// SVS's coverage, which a refresh recomputes (PLAN.md 7.10 batch 8).
    pub(crate) fn svs_coverage() -> Self {
        Target {
            kind: "svs_coverage",
            id: "coverage".to_owned(),
        }
    }

    /// One day's snapshot of SVS's coverage, by its UTC date.
    pub(crate) fn svs_coverage_snapshot(day: chrono::NaiveDate) -> Self {
        Target {
            kind: "svs_coverage_snapshot",
            id: day.to_string(),
        }
    }

    /// A row of SVS's declared-vs-measured worklist, by `<signature>/<technique>`.
    pub(crate) fn svs_worklist_row(key: &str) -> Self {
        Target {
            kind: "svs_worklist_row",
            id: key.to_owned(),
        }
    }

    /// The samples a download's filters selected.
    pub(crate) fn svs_samples() -> Self {
        Target {
            kind: "svs_samples",
            id: "download".to_owned(),
        }
    }

    /// An entry on an analyst-edited list, by its id.
    pub(crate) fn list_entry(id: i64) -> Self {
        Target {
            kind: "list_entry",
            id: id.to_string(),
        }
    }

    /// A backend of the AI investigation API, by its name (PLAN.md 7.15).
    pub(crate) fn ai_backend(name: &str) -> Self {
        Target {
            kind: "ai_backend",
            id: name.to_owned(),
        }
    }

    /// The AI investigation API's search of the alerts.
    pub(crate) fn ai_search() -> Self {
        Target {
            kind: "ai_search",
            id: "alerts".to_owned(),
        }
    }

    /// The AI investigation API's export of the alerts.
    pub(crate) fn ai_export() -> Self {
        Target {
            kind: "ai_export",
            id: "alerts".to_owned(),
        }
    }

    /// Data health's telemetry the AI investigation API read: a source id, or `sources` or `fields`.
    pub(crate) fn data_health_telemetry(id: &str) -> Self {
        Target {
            kind: "data_health_telemetry",
            id: id.to_owned(),
        }
    }

    /// An event, by its numeric id.
    pub(crate) fn event(id: i64) -> Self {
        Target {
            kind: "event",
            id: id.to_string(),
        }
    }

    /// A threat type, by its id.
    pub(crate) fn threat_type(id: i32) -> Self {
        Target {
            kind: "threat_type",
            id: id.to_string(),
        }
    }

    /// One of a malware's threat types, as `<malware>/<threat type>`.
    pub(crate) fn threat(malware: i32, threat_type: i32) -> Self {
        Target {
            kind: "threat",
            id: format!("{malware}/{threat_type}"),
        }
    }

    /// One of a user's GUI preferences, as `<user>/<key>`.
    pub(crate) fn user_preference(user: Uuid, key: &str) -> Self {
        Target {
            kind: "user_preference",
            id: format!("{user}/{key}"),
        }
    }

    /// A hunt, as `<type>/<name>`, the key ace3 keeps its state under.
    pub(crate) fn hunt(kind: &str, name: &str) -> Self {
        Target {
            kind: "hunt",
            id: format!("{kind}/{name}"),
        }
    }

    /// The hunts of one type, by the type's name.
    pub(crate) fn hunt_type(kind: &str) -> Self {
        Target {
            kind: "hunt_type",
            id: kind.to_owned(),
        }
    }

    /// A saved filter, by its id.
    pub(crate) fn saved_filter(id: Uuid) -> Self {
        Target {
            kind: "saved_filter",
            id: id.to_string(),
        }
    }

    /// A user's quick filters on a screen, as `<user>/<screen>`.
    pub(crate) fn quick_filters(user: Uuid, screen: &str) -> Self {
        Target {
            kind: "quick_filters",
            id: format!("{user}/{screen}"),
        }
    }

    pub(crate) fn holder(holder: &Holder) -> Self {
        let (kind, id) = match holder {
            Holder::User(id) => ("user", id.0.to_string()),
            Holder::Group(id) => ("group", id.0.to_string()),
            Holder::ApiKey(id) => ("api_key", id.0.to_string()),
            Holder::Component(id) => ("component", id.as_str().to_owned()),
        };
        Target { kind, id }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.kind, self.id)
    }
}

/// One change, as a row stores it.
#[derive(Debug)]
pub(crate) struct Change {
    target: Target,
    before: Option<Value>,
    after: Option<Value>,
    details: Option<Value>,
}

impl Change {
    pub(crate) fn added(target: Target, after: &impl Recorded) -> Result<Self, ServiceError> {
        Ok(Change {
            target,
            before: None,
            after: Some(serde_json::to_value(after)?),
            details: None,
        })
    }

    pub(crate) fn removed(target: Target, before: &impl Recorded) -> Result<Self, ServiceError> {
        Ok(Change {
            target,
            before: Some(serde_json::to_value(before)?),
            after: None,
            details: None,
        })
    }

    pub(crate) fn updated(
        target: Target,
        before: &impl Recorded,
        after: &impl Recorded,
    ) -> Result<Self, ServiceError> {
        Ok(Change {
            target,
            before: Some(serde_json::to_value(before)?),
            after: Some(serde_json::to_value(after)?),
            details: None,
        })
    }

    /// A read that's audited, such as a download: what was read, and nothing changed.
    pub(crate) fn read(target: Target, what: &impl Recorded) -> Result<Self, ServiceError> {
        Ok(Change {
            target,
            before: None,
            after: None,
            details: Some(serde_json::to_value(what)?),
        })
    }

    /// Something a write recorded about the target that changed none of the fields its rows show, such as
    /// a launcher's call on an SVS run that didn't apply: what was recorded.
    pub(crate) fn noted(target: Target, what: &impl Recorded) -> Result<Self, ServiceError> {
        Change::read(target, what)
    }

    pub(crate) fn details(mut self, details: &impl Recorded) -> Result<Self, ServiceError> {
        self.details = Some(serde_json::to_value(details)?);
        Ok(self)
    }
}

/// What a write's body returns: its value, and what it changed.
#[derive(Debug)]
pub(crate) struct Audited<T> {
    pub(super) value: T,
    pub(super) change: Option<Change>,
}

impl<T> Audited<T> {
    pub(crate) fn changed(value: T, change: Change) -> Self {
        Audited {
            value,
            change: Some(change),
        }
    }

    /// The write found nothing to do, and so changed nothing.
    pub(crate) fn unchanged(value: T) -> Self {
        Audited {
            value,
            change: None,
        }
    }
}

/// The one writer of `service.audit`. Only the gate can call it.
pub(super) async fn record(
    conn: &mut sqlx::PgConnection,
    actor: &Actor,
    action: &str,
    change: Change,
) -> Result<Target, ServiceError> {
    let src_ip = crate::source::source_ip().map(|ip| ip.to_string());
    sqlx::query!(
        "INSERT INTO service.audit
             (actor, action, target_kind, target_id, before, after, details, src_ip)
         VALUES ($1::jsonb, $2, $3, $4, $5, $6, COALESCE($7, '{}'::jsonb), $8::text::inet)",
        Json(actor) as _,
        action,
        change.target.kind,
        change.target.id,
        change.before,
        change.after,
        change.details,
        src_ip,
    )
    .execute(conn)
    .await?;
    Ok(change.target)
}
