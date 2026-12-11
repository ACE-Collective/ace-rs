//! An analyst adds a new observable to an existing alert, or to several alerts at once (issue #61).
//!
//! ace3 lets an analyst add an observable from the alert page's Add Observable form
//! (`app/analysis/views/edit/observable.py`, `POST /add_observable`, under `alert:write`) and across
//! several alerts through `POST /api/v2/alerts/bulk-add-observable` (`aceapi_v2/alerts/service.py`).
//! Both validate the type and value through the observable class, record who added it when it was not
//! already in the alert, apply any requested directives, refuse alerts whose disposition only ACE sets
//! (`ensure_not_frozen`), and call `request_analyst_analysis` to put the alert back in correlation mode
//! and queue it.
//!
//! Here `Service::add_observable` does the same in one transaction with its audit row under
//! `alert:write`: it parses the type against the binary's known `ObservableKind` list, validates and
//! normalizes the value with `ace_sdk::observable_rules::value`, checks every optional directive
//! against `Service::directives`, upserts the observable at depth 0, sets `analysis.observables.added_by`
//! only when newly inserted (so an existing engine or submission observable is never mislabeled as
//! analyst-added), records every requested directive's source as the analyst's (PLAN.md decision 44),
//! runs `Orchestrator::new_pass_with_added` in correlation mode so `pre` modifier rules and eligibility
//! run and cancelled tasks are queued again, refreshes `email_delivery` remediation coverage under the
//! global lock order when needed, schedules search re-indexing, and notifies open alert views.
//!
//! `Service::bulk_add_observable` checks `alert:write` and validates the alert list and observable once
//! up front (so an invalid type, value, or directive fails the request without touching any alert),
//! then runs `add_observable` per alert so each modified alert has its own transaction and audit row
//! and a missing or frozen alert fails only itself.

use ace_core::modes::CORRELATION;
use ace_core::queue;
use ace_results::{NewObservable, ObservableKind};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::Json;
use uuid::Uuid;

use crate::actor::Actor;
use crate::gate::{Audited, Change, Recorded, Target};
use crate::permission::ALERT_WRITE;
use crate::{Service, ServiceError};

/// The most alerts one bulk add-observable request accepts, matching `MAX_OWNER_ALERTS`.
pub const MAX_BULK_OBSERVABLE_ALERTS: usize = 500;

/// Input for adding an observable to one or more existing alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddObservable {
    /// Observable type name, such as `ipv4` or `fqdn`.
    pub kind: String,
    /// Raw observable value, validated and normalized by its type's rule.
    pub value: String,
    /// Optional timestamp for the observable, in UTC.
    pub time: Option<DateTime<Utc>>,
    /// Zero or more directives from the binary's analyst directive list.
    pub directives: Vec<String>,
}

/// What adding an observable to one alert did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservableAdded {
    /// The observable's id in the alert.
    pub id: i64,
    /// The observable's type name.
    pub kind: String,
    /// The value as stored, after normalization.
    pub value: String,
    /// The observable's stored time.
    pub time: Option<DateTime<Utc>>,
    /// True when the observable was inserted; false when it already existed in the alert.
    pub created: bool,
    /// The directives the observable did not have before, in the order asked for.
    pub added_directives: Vec<String>,
    /// The observable's directives after the write.
    pub directives: Vec<String>,
    /// How many tasks the alert queued, anew or again.
    pub queued: usize,
}

/// One alert that succeeded in a bulk add-observable request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkObservableEntry {
    pub alert: Uuid,
    pub observable: ObservableAdded,
}

/// One alert left alone in a bulk add-observable request, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkObservableFailure {
    pub alert: Uuid,
    pub reason: String,
}

/// What a bulk add-observable request did across its alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkObservablesAdded {
    pub added: Vec<BulkObservableEntry>,
    pub failed: Vec<BulkObservableFailure>,
}

/// The state recorded in the audit row's before and after snapshots.
#[derive(Debug, Serialize)]
struct ObservableState<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    value: &'a str,
    time: Option<DateTime<Utc>>,
    directives: &'a [String],
    analysis_mode: &'a str,
}

impl Recorded for ObservableState<'_> {}

/// Extra request detail recorded on the audit row.
#[derive(Debug, Serialize)]
struct ObservableRequest<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    value: &'a str,
    created: bool,
    requested_directives: &'a [String],
    added_directives: &'a [String],
    queued: usize,
}

impl Recorded for ObservableRequest<'_> {}

impl Service {
    /// Validates and normalizes `input` against the binary's observable types, value rules, and
    /// analyst directives without touching the database.
    fn checked_observable(
        &self,
        input: &AddObservable,
    ) -> Result<(ObservableKind, String, Vec<String>), ServiceError> {
        let kind: ObservableKind = input.kind.parse().map_err(|_| {
            let shown: String = input.kind.chars().take(64).collect();
            ServiceError::InvalidRequest(format!("unknown observable type {shown:?}"))
        })?;
        if kind.is_subtype_of(ObservableKind::File) {
            return Err(ServiceError::InvalidRequest(
                "a file observable is an uploaded file".to_owned(),
            ));
        }
        if input.value.contains('\0') {
            return Err(ServiceError::InvalidRequest(
                "an observable value can't hold a NUL character".to_owned(),
            ));
        }
        let value = ace_sdk::observable_rules::value(kind, &input.value)
            .map_err(|why| ServiceError::InvalidRequest(format!("invalid {kind} value: {why}")))?
            .into_owned();
        let directives = self.checked_optional_directives(&input.directives)?;
        Ok((kind, value, directives))
    }

    /// Adds an observable to an existing alert and analyzes the alert again in correlation mode,
    /// under `alert:write`, in one transaction with its audit row.
    ///
    /// Refuses an unknown type, a value rejected by its type's rule, or an unlisted directive with
    /// `InvalidRequest`; a missing root or one that is not an alert with `NotFound`; and an alert
    /// whose disposition only ACE sets (`Dispositions::is_frozen`) with `Conflict`.
    pub async fn add_observable(
        &self,
        actor: &Actor,
        root: Uuid,
        input: &AddObservable,
    ) -> Result<ObservableAdded, ServiceError> {
        let done = self
            .gate
            .write(actor, "add_observable", &ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    let (kind, value, requested) = self.checked_observable(input)?;
                    // Level 1 before locking `analysis.roots` (remediation_coverage lock order).
                    if kind == ObservableKind::EmailDelivery {
                        ace_core::remediation_coverage::lock_delivery_values_shared_in(
                            tx,
                            &[value.as_str()],
                        )
                        .await?;
                    }
                    let found = sqlx::query!(
                        r#"SELECT disposition, analysis_mode, alerted_at IS NOT NULL AS "alert!"
                           FROM analysis.roots WHERE id = $1 FOR UPDATE"#,
                        root,
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .filter(|found| found.alert)
                    .ok_or_else(|| ServiceError::NotFound(format!("no alert {root}")))?;
                    if self.dispositions.is_frozen(found.disposition.as_deref()) {
                        return Err(ServiceError::Conflict(format!(
                            "the alert's disposition {} is set only by ACE, so it isn't analyzed again",
                            found.disposition.as_deref().unwrap_or_default()
                        )));
                    }
                    let existing = sqlx::query!(
                        "SELECT id, time, directives FROM analysis.observables
                         WHERE root_id = $1 AND type = $2 AND value_hash = analysis.value_hash($3)",
                        root,
                        kind.as_str(),
                        &value,
                    )
                    .fetch_optional(tx.conn())
                    .await?;

                    let mut new = NewObservable::new(kind, value.clone());
                    new.time = input.time;
                    new.directives = requested.clone();
                    let mut added = ace_core::tree::Added::default();
                    let upserted = added.observable(
                        ace_core::tree::upsert_observable_unrefreshed(tx, root, &new, 0).await?,
                    );
                    if upserted.inserted {
                        sqlx::query!(
                            "UPDATE analysis.observables SET added_by = $3::jsonb
                             WHERE root_id = $1 AND id = $2",
                            root,
                            upserted.id.0,
                            Json(actor) as _,
                        )
                        .execute(tx.conn())
                        .await?;
                    }
                    // Count inserted rows before `hooks::pre` reads `observables_added`.
                    added.count(tx, root).await?;

                    let identity = actor.to_string();
                    ace_core::tree::record_directive_sources(
                        tx,
                        root,
                        upserted.id,
                        &requested,
                        ace_core::tree::DirectivesFrom::analyst(&identity),
                    )
                    .await?;

                    if kind == ObservableKind::EmailDelivery {
                        ace_core::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
                    }

                    let prior_directives = existing
                        .as_ref()
                        .map(|row| row.directives.as_slice())
                        .unwrap_or(&[]);
                    let added_directives: Vec<String> = requested
                        .iter()
                        .filter(|name| !prior_directives.contains(name))
                        .cloned()
                        .collect();

                    let touched = if upserted.inserted || !added_directives.is_empty() {
                        vec![upserted.id]
                    } else {
                        Vec::new()
                    };
                    let queued = self
                        .orchestrator
                        .new_pass_with_added(tx, root, CORRELATION, &touched)
                        .await?;
                    let completed = queue::check_completion(tx, root)
                        .await
                        .map_err(ace_core::orchestrator::OrchestratorError::from)?;
                    if upserted.inserted && completed.is_none() {
                        queue::index_again(tx.conn(), &[root]).await?;
                    }
                    let notice = format!("{root}/observable");
                    sqlx::query!("SELECT pg_notify('ace_rs_results', $1)", notice)
                        .execute(tx.conn())
                        .await?;

                    let stored = sqlx::query!(
                        "SELECT time, directives FROM analysis.observables
                         WHERE root_id = $1 AND id = $2",
                        root,
                        upserted.id.0,
                    )
                    .fetch_one(tx.conn())
                    .await?;

                    let after = ObservableState {
                        kind: kind.as_str(),
                        value: &value,
                        time: stored.time,
                        directives: &stored.directives,
                        analysis_mode: CORRELATION,
                    };
                    let target = Target::observable(root, upserted.id.0);
                    let change = match &existing {
                        None => Change::added(target, &after)?,
                        Some(prev) => Change::updated(
                            target,
                            &ObservableState {
                                kind: kind.as_str(),
                                value: &value,
                                time: prev.time,
                                directives: &prev.directives,
                                analysis_mode: &found.analysis_mode,
                            },
                            &after,
                        )?,
                    }
                    .details(&ObservableRequest {
                        kind: kind.as_str(),
                        value: &value,
                        created: upserted.inserted,
                        requested_directives: &requested,
                        added_directives: &added_directives,
                        queued: queued.len(),
                    })?;

                    Ok(Audited::changed(
                        ObservableAdded {
                            id: upserted.id.0,
                            kind: kind.as_str().to_owned(),
                            value,
                            time: stored.time,
                            created: upserted.inserted,
                            added_directives,
                            directives: stored.directives,
                            queued: queued.len(),
                        },
                        change,
                    ))
                })
            })
            .await?;

        tracing::info!(
            root = %root,
            observable = done.id,
            observable_type = %done.kind,
            created = done.created,
            queued = done.queued,
            actor = %actor,
            "an analyst added an observable to an alert",
        );
        Ok(done)
    }

    /// Adds one observable to up to `MAX_BULK_OBSERVABLE_ALERTS` alerts, under `alert:write`.
    ///
    /// Checks `alert:write`, the alert list bounds, and the observable's type, value, and
    /// directives once up front so an invalid request touches no alert. Each alert then runs in
    /// its own transaction with its own `add_observable` audit row; missing, non-alert, or frozen
    /// alerts are reported in `failed` while the remaining alerts succeed.
    pub async fn bulk_add_observable(
        &self,
        actor: &Actor,
        alerts: &[Uuid],
        input: &AddObservable,
    ) -> Result<BulkObservablesAdded, ServiceError> {
        self.gate
            .read(actor, "bulk_add_observable", &ALERT_WRITE, &|_tx| {
                Box::pin(async { Ok(()) })
            })
            .await?;
        if alerts.is_empty() {
            return Err(ServiceError::InvalidRequest(
                "name at least one alert".to_owned(),
            ));
        }
        if alerts.len() > MAX_BULK_OBSERVABLE_ALERTS {
            return Err(ServiceError::InvalidRequest(format!(
                "at most {MAX_BULK_OBSERVABLE_ALERTS} alerts can be changed at once"
            )));
        }
        let _ = self.checked_observable(input)?;

        let mut unique: Vec<Uuid> = Vec::with_capacity(alerts.len());
        for alert in alerts {
            if !unique.contains(alert) {
                unique.push(*alert);
            }
        }

        let total = unique.len();
        let mut added = Vec::new();
        let mut failed = Vec::new();
        for alert in unique {
            match self.add_observable(actor, alert, input).await {
                Ok(observable) => added.push(BulkObservableEntry { alert, observable }),
                Err(ServiceError::NotFound(reason) | ServiceError::Conflict(reason)) => {
                    failed.push(BulkObservableFailure { alert, reason });
                }
                Err(other @ ServiceError::PermissionDenied { .. }) => return Err(other),
                Err(other) => {
                    tracing::error!(
                        root = %alert,
                        actor = %actor,
                        observable_type = %input.kind,
                        added = added.len(),
                        failed = failed.len(),
                        total,
                        error = &other as &dyn std::error::Error,
                        "bulk add observable aborted on an alert",
                    );
                    return Err(other);
                }
            }
        }

        Ok(BulkObservablesAdded { added, failed })
    }
}
