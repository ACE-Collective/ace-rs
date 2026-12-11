//! Persisted per-alert remediation coverage and per-source filter states (issue #64).
//!
//! One implementation of the coverage rule (`assemble_coverage`, ace3's
//! `saq/remediation/coverage.py`) produces both:
//! - `queue.remediation_coverage`: each alert's full [`Coverage`] (targets, sources, flags, and
//!   journal delivery reasons), read by the alert list's Remediation column, the event page
//!   badges, and the alert page's remediation timeline and email summary; and
//! - `queue.remediation_coverage_states`: each alert's non-`'none'` filter state per source
//!   (`'Any'` and each remediator or probe handler name), read by `analysis.filtered_alerts`
//!   (migration 0112).
//!
//! Both tables are updated in the same transaction as the `queue.actions`, `queue.action_roots`,
//! or `analysis.observables` write that changes an `email_delivery` target's state. Existing
//! databases populated before migration 0112 can be populated or repaired with [`backfill`]
//! (`ace remediation backfill-coverage`).

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use ace_results::types::email::DeliveryReason;
use ace_sdk::actions::{ActionKind, RemediationEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::actions as core_actions;
use crate::db::{Db, DbError, Isolation, Tx};

/// The observable type whose targets coverage counts: one email delivered to one mailbox.
pub const COVERAGE_TYPE: &str = "email_delivery";
/// The most per-target lines a badge's tooltip holds, as ace3's `TOOLTIP_TARGET_LIMIT`.
pub const TOOLTIP_TARGET_LIMIT: usize = 25;
/// The source label of ACE's own remediations, as the remediation timeline labels them.
pub const ACE_SOURCE: &str = "ACE";
/// The Remediation filter source standing for every remediator and probe together.
pub const ANY_SOURCE: &str = "Any";
/// Maximum roots refreshed in one batched SQL round.
const REFRESH_BATCH: usize = 500;
/// Default batch size for [`backfill`].
pub const DEFAULT_BACKFILL_BATCH: usize = 500;
/// Upper bound on a [`backfill`] batch size so every transaction stays short.
pub const MAX_BACKFILL_BATCH: usize = 5000;
/// Advisory lock namespace seed for per-root coverage refresh serialization.
const COVERAGE_LOCK_SEED: i64 = 8191;
/// Advisory lock namespace seed serializing `email_delivery` observable inserts (shared) against
/// remediation writes (exclusive) by delivery value under `READ COMMITTED`.
///
/// Global lock order across remediation coverage paths:
/// 1. Delivery-value advisory locks (`DELIVERY_LOCK_SEED`), sorted ascending by value
/// 2. `analysis.roots` row locks, sorted ascending by `id`
/// 3. `queue.actions` row locks (and `actions::lock_target`)
/// 4. Per-root coverage advisory locks (`COVERAGE_LOCK_SEED`), sorted ascending by `root_id`
const DELIVERY_LOCK_SEED: i64 = 8193;

/// ace3's `CoverageState`: an alert's targets summed up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// No targets, or nothing attempted on any.
    None,
    /// Nothing confirmed yet; ACE is still removing one, or a probe still watching.
    Pending,
    /// Every attempt ended without confirming anything.
    Unremediated,
    /// Nothing remediated, but ACE looked and the message isn't in the mailbox.
    NotFound,
    Partial,
    Remediated,
    /// ACE's own attempt failed on at least one target.
    Failed,
}

/// One `email_delivery` target's state, ace3's `TargetCoverage`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCoverage {
    /// The `email_delivery` value: `<message-id>|recipient`.
    pub target: String,
    /// What confirmed it was remediated: `ACE`, or the vendor events' sources.
    pub sources: BTreeSet<String>,
    pub failed: bool,
    pub pending: bool,
    /// ACE's own removal of it is still in flight.
    pub remediating: bool,
    pub not_found: bool,
    pub attempted: bool,
    /// Why the journal shows this address didn't receive its own copy, from the delivery tag the
    /// email module put on the observable (ace3's `undelivered`).
    pub undelivered: Option<DeliveryReason>,
    /// The journal explains ACE's finished, unsuccessful removal: there was nothing to remove at
    /// this address. Such a target is left out of the alert's counts (ace3's `not_delivered`).
    pub not_delivered: bool,
}

impl TargetCoverage {
    pub fn remediated(&self) -> bool {
        !self.sources.is_empty()
    }

    /// The recipient, from the value, or the value.
    pub fn recipient(&self) -> &str {
        match self.target.rsplit_once('|') {
            Some((_, recipient)) if !recipient.is_empty() => recipient,
            _ => &self.target,
        }
    }

    /// ace3's `status_display`.
    pub fn status_display(&self) -> String {
        if self.remediated() {
            self.sources.iter().cloned().collect::<Vec<_>>().join(", ")
        } else if let (true, Some(reason)) = (self.not_delivered, self.undelivered) {
            reason.describe_undelivered(&[])
        } else if self.failed {
            "failed".to_owned()
        } else if self.not_found {
            "not in mailbox".to_owned()
        } else if self.remediating {
            "remediating".to_owned()
        } else if self.pending {
            "watching".to_owned()
        } else if self.attempted {
            "not remediated".to_owned()
        } else {
            "not attempted".to_owned()
        }
    }
}

/// An alert's coverage, ace3's `RemediationCoverage`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub targets: Vec<TargetCoverage>,
}

impl Coverage {
    /// The targets the counts and the state cover: all but those the journal shows had nothing to
    /// remove (ace3's `counted`).
    pub fn counted(&self) -> impl Iterator<Item = &TargetCoverage> {
        self.targets.iter().filter(|t| !t.not_delivered)
    }

    pub fn total(&self) -> usize {
        self.counted().count()
    }

    pub fn remediated_count(&self) -> usize {
        self.counted().filter(|t| t.remediated()).count()
    }

    pub fn not_found_count(&self) -> usize {
        self.counted()
            .filter(|t| t.not_found && !t.remediated())
            .count()
    }

    /// Targets nothing is left to do for: remediated, or not in the mailbox.
    pub fn covered_count(&self) -> usize {
        self.counted()
            .filter(|t| t.remediated() || t.not_found)
            .count()
    }

    pub fn sources(&self) -> Vec<String> {
        self.targets
            .iter()
            .flat_map(|t| t.sources.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn state(&self) -> CoverageState {
        if self.total() == 0 || !self.counted().any(|t| t.attempted) {
            return CoverageState::None;
        }
        if self.counted().any(|t| t.failed && !t.remediated()) {
            return CoverageState::Failed;
        }
        let covered = self.covered_count();
        if covered > 0 && self.remediated_count() == 0 {
            return CoverageState::NotFound;
        }
        if covered == self.total() {
            return CoverageState::Remediated;
        }
        if covered > 0 {
            return CoverageState::Partial;
        }
        if self.counted().any(|t| t.pending) {
            return CoverageState::Pending;
        }
        CoverageState::Unremediated
    }

    /// Whether a list shows a badge for it.
    pub fn visible(&self) -> bool {
        self.state() != CoverageState::None
    }

    /// ACE is still removing one of the targets, which splits `Pending` into remediating and watching.
    fn removal_in_flight(&self) -> bool {
        self.counted().any(|t| t.remediating)
    }

    /// The alert's value of the alert list's Remediation filter (PLAN.md 5.16): ace3's
    /// `RemediationCoverage.filter_value`. Persisted per source in
    /// `queue.remediation_coverage_states` (migration 0112).
    pub fn filter_value(&self) -> &'static str {
        match self.state() {
            CoverageState::None => "none",
            CoverageState::Failed => "failed",
            CoverageState::NotFound => "not_in_mailbox",
            CoverageState::Remediated => "remediated",
            CoverageState::Partial => "partial",
            CoverageState::Pending if self.removal_in_flight() => "remediating",
            CoverageState::Pending => "watching",
            CoverageState::Unremediated => "not_remediated",
        }
    }

    /// ace3's `status_label`: the state and the counts, such as `remediated 3/3`.
    pub fn status_label(&self) -> String {
        let state = self.state();
        if state == CoverageState::NotFound {
            return format!("not in mailbox {}/{}", self.not_found_count(), self.total());
        }
        let prefix = match state {
            CoverageState::Remediated | CoverageState::Partial => "remediated",
            CoverageState::Failed => "remediation failed",
            CoverageState::Pending if self.removal_in_flight() => "remediating",
            CoverageState::Pending => "watching",
            CoverageState::Unremediated => "not remediated",
            CoverageState::NotFound | CoverageState::None => "",
        };
        format!("{prefix} {}/{}", self.covered_count(), self.total())
    }

    /// ace3's `label`: the status, and who remediated, such as `remediated 3/3 · ACE, Vendor`.
    pub fn label(&self) -> String {
        let sources = self.sources();
        if sources.is_empty() {
            self.status_label()
        } else {
            format!("{} · {}", self.status_label(), sources.join(", "))
        }
    }

    /// ace3's `tooltip`: a line per target, at most `TOOLTIP_TARGET_LIMIT`.
    pub fn tooltip(&self) -> String {
        let mut lines: Vec<String> = self
            .targets
            .iter()
            .take(TOOLTIP_TARGET_LIMIT)
            .map(|t| format!("{}: {}", t.recipient(), t.status_display()))
            .collect();
        if self.targets.len() > TOOLTIP_TARGET_LIMIT {
            lines.push(format!(
                "... and {} more",
                self.targets.len() - TOOLTIP_TARGET_LIMIT
            ));
        }
        lines.join("\n")
    }
}

/// One of ACE's remediations of a coverage target, as coverage reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageRemediation {
    pub action: Option<String>,
    pub status: String,
    pub result: Option<String>,
}

/// A remediation check of one of an alert's coverage targets, as coverage reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageCheck {
    pub value: String,
    pub handler: String,
    pub status: String,
    pub result: Option<String>,
    pub result_message: Option<String>,
    pub events: Option<Value>,
}

/// ace3's `assemble_coverage` for one alert: its `email_delivery` values, ACE's remediations of each target
/// oldest first, the alert's checks, and the journal's reason for each target its delivery tag names.
///
/// A target only a check names, a value the alert has no observable for, never takes ACE's rows: ace3's
/// filter's rule (PLAN.md 5.16). ace3's column gives it the rows of whichever alert on the same page has
/// the value, so its state would hang on what else the page lists.
pub fn assemble_coverage(
    values: BTreeSet<String>,
    ace_rows: &BTreeMap<String, Vec<CoverageRemediation>>,
    checks: &[CoverageCheck],
    undelivered: BTreeMap<String, DeliveryReason>,
) -> Coverage {
    let mapped = values.clone();
    let mut targets: BTreeMap<String, TargetCoverage> = values
        .into_iter()
        .map(|value| {
            (
                value.clone(),
                TargetCoverage {
                    target: value,
                    ..TargetCoverage::default()
                },
            )
        })
        .collect();
    // a check of a target the alert has no row for still describes one of its emails
    for check in checks {
        let target = targets
            .entry(check.value.clone())
            .or_insert_with(|| TargetCoverage {
                target: check.value.clone(),
                ..TargetCoverage::default()
            });
        apply_check(target, check);
    }
    for (value, target) in &mut targets {
        let latest = ace_rows
            .get(value)
            .filter(|_| mapped.contains(value))
            .and_then(|rows| rows.last());
        if let Some(latest) = latest {
            apply_ace_row(target, latest);
        }
        target.undelivered = undelivered.get(value).copied();
        if let Some(latest) = latest
            && !target.remediated()
            && !target.pending
            && latest.action.as_deref() == Some("remove")
            && journal_explains(target.undelivered, latest.result.as_deref())
        {
            target.not_delivered = true;
            target.failed = false;
        }
    }
    for check in checks {
        if check.result.as_deref() != Some("SUPERSEDED") {
            continue;
        }
        if let Some(target) = targets.get_mut(&check.value)
            && !target.remediated()
        {
            target.sources.insert(
                core_actions::superseding_source(check.result_message.as_deref())
                    .unwrap_or_else(|| "superseded".to_owned()),
            );
        }
    }
    Coverage {
        targets: targets.into_values().collect(),
    }
}

/// Whether the journal's account of an address explains ACE's finished removal there finding nothing
/// to remove (ace3's `journal_explains`): a distribution list holds no mail, so any unsuccessful result
/// is expected; a forwarded address explains `NOT_FOUND` and `FAILED` (not a mailbox) but not `ERROR`,
/// which says nothing about the address; and an address the journal doesn't name explains only
/// `NOT_FOUND`, since another journal report may name it.
pub fn journal_explains(reason: Option<DeliveryReason>, result: Option<&str>) -> bool {
    let Some(reason) = reason else {
        return false;
    };
    match result {
        Some("NOT_FOUND") => true,
        Some("FAILED") => reason != DeliveryReason::NotJournaled,
        Some("ERROR") => reason == DeliveryReason::Expanded,
        _ => false,
    }
}

fn apply_ace_row(target: &mut TargetCoverage, latest: &CoverageRemediation) {
    target.attempted = true;
    if latest.status != core_actions::COMPLETED {
        target.pending = true;
        target.remediating = latest.action.as_deref() == Some("remove");
        return;
    }
    if latest.action.as_deref() != Some("remove") {
        // a completed restore leaves the message in the mailbox, whatever came before it
        return;
    }
    match latest.result.as_deref() {
        Some("SUCCESS") => {
            target.sources.insert(ACE_SOURCE.to_owned());
        }
        Some("NOT_FOUND") => target.not_found = true,
        Some("FAILED" | "ERROR") => target.failed = true,
        _ => {}
    }
}

fn apply_check(target: &mut TargetCoverage, check: &CoverageCheck) {
    target.attempted = true;
    if check.status != core_actions::COMPLETED {
        target.pending = true;
        return;
    }
    if check.result.as_deref() == Some("CONFIRMED") {
        let sources: BTreeSet<String> = confirmed_events(check.events.as_ref())
            .into_iter()
            .map(|event| event.source)
            .filter(|source| !source.is_empty())
            .collect();
        if sources.is_empty() {
            target.sources.insert(check.handler.clone());
        } else {
            target.sources.extend(sources);
        }
    }
}

/// The events a confirmed check stored, each read on its own so one that doesn't parse leaves out
/// only itself, as ace3's `events_from_check`.
pub fn confirmed_events(events: Option<&Value>) -> Vec<RemediationEvent> {
    match events {
        Some(Value::Array(events)) => events
            .iter()
            .filter_map(|event| serde_json::from_value::<RemediationEvent>(event.clone()).ok())
            .collect(),
        _ => Vec::new(),
    }
}

/// Reads each alert's persisted remediation coverage from `queue.remediation_coverage`.
/// Every requested alert has an entry in the returned map; alerts with no stored row get an empty
/// [`Coverage`].
pub async fn read_coverage_in(
    tx: &mut Tx<'_>,
    alerts: &[Uuid],
) -> Result<BTreeMap<Uuid, Coverage>, DbError> {
    let mut out: BTreeMap<Uuid, Coverage> = alerts
        .iter()
        .map(|alert| (*alert, Coverage::default()))
        .collect();
    if alerts.is_empty() {
        return Ok(out);
    }
    let rows = sqlx::query!(
        "SELECT root_id, coverage FROM queue.remediation_coverage WHERE root_id = ANY($1)",
        alerts,
    )
    .fetch_all(tx.conn())
    .await?;
    for row in rows {
        let coverage: Coverage = serde_json::from_value(row.coverage).map_err(|e| {
            DbError::Decode(format!("remediation coverage for {}: {e}", row.root_id))
        })?;
        out.insert(row.root_id, coverage);
    }
    Ok(out)
}

/// Counts written by [`refresh_roots_in`] or [`backfill`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshSummary {
    pub roots_refreshed: u64,
    pub coverage_rows: u64,
    pub state_rows: u64,
}

/// Recomputes and persists `queue.remediation_coverage` and `queue.remediation_coverage_states`
/// for `roots` inside `tx`.
///
/// Follows the core's lock order: locks existing `analysis.roots` rows `FOR KEY SHARE` in
/// ascending `id` order first (preventing foreign-key failures on concurrent root deletion and
/// matching the ascending root-lock order of multi-root callers), then takes a
/// per-root transaction-scoped advisory lock in the same order so concurrent `READ COMMITTED`
/// writers on different targets of the same alert never overwrite each other.
pub async fn refresh_roots_in(tx: &mut Tx<'_>, roots: &[Uuid]) -> Result<RefreshSummary, DbError> {
    refresh_roots_mode_in(tx, roots, false).await
}

async fn refresh_roots_mode_in(
    tx: &mut Tx<'_>,
    roots: &[Uuid],
    clean_unalerted: bool,
) -> Result<RefreshSummary, DbError> {
    let mut unique: Vec<Uuid> = roots.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut total = RefreshSummary::default();
    for chunk in unique.chunks(REFRESH_BATCH) {
        let part = refresh_batch_in(tx, chunk, clean_unalerted).await?;
        total.roots_refreshed += part.roots_refreshed;
        total.coverage_rows += part.coverage_rows;
        total.state_rows += part.state_rows;
    }
    Ok(total)
}

/// Acquires transaction-scoped exclusive advisory locks for `values` in ascending value order
/// (level 1 of the coverage lock order, before any `analysis.roots` or `queue.actions` lock) so
/// concurrent `email_delivery` observable inserts cannot race unseen under `READ COMMITTED`.
pub async fn lock_delivery_values_exclusive_in(
    tx: &mut Tx<'_>,
    values: &[&str],
) -> Result<(), DbError> {
    let unique = sorted_unique_values(values);
    if unique.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended(u.val, $2))
         FROM unnest($1::text[]) WITH ORDINALITY AS u(val, ord)
         ORDER BY u.ord",
        &unique as &[&str],
        DELIVERY_LOCK_SEED,
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(())
}

/// Transaction-scoped proof that `tx` holds level-1 shared advisory locks (`DELIVERY_LOCK_SEED`)
/// for a set of `email_delivery` values, acquired in ascending order before any `analysis.roots`
/// row lock.
///
/// Only [`lock_delivery_values_shared_in`] and [`try_lock_delivery_values_shared_in`] construct
/// this guard. Pass it to [`crate::tree::upsert_observable_locked`] or
/// [`crate::submit::create_with_delivery_locks`] when inserting observables under an already-held
/// root lock or across multiple roots in one transaction.
///
/// ```compile_fail
/// # fn bad() {
/// let _ = ace_core::remediation_coverage::DeliveryLocks {
///     tx_id: 0,
///     values: Default::default(),
///     _tx: std::marker::PhantomData,
/// };
/// # }
/// ```
#[must_use = "pass DeliveryLocks to the observable insert helper to prove level-1 locks are held"]
#[derive(Debug)]
pub struct DeliveryLocks<'c> {
    tx_id: u64,
    values: BTreeSet<String>,
    _tx: PhantomData<&'c ()>,
}

impl<'c> DeliveryLocks<'c> {
    pub(crate) fn new(tx: &Tx<'c>, values: BTreeSet<String>) -> Self {
        DeliveryLocks {
            tx_id: tx.id(),
            values,
            _tx: PhantomData,
        }
    }

    /// Verifies that this guard was acquired in `tx` (or its enclosing transaction for a
    /// savepoint).
    pub(crate) fn ensure_tx(&self, tx: &Tx<'c>) -> Result<(), DbError> {
        if self.tx_id != tx.id() {
            return Err(DbError::Decode(
                "delivery locks belong to a different transaction".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies that this guard belongs to `tx` and holds level-1 shared locks for every
    /// `email_delivery` value in `values`.
    pub(crate) fn ensure_locked(&self, tx: &Tx<'c>, values: &[&str]) -> Result<(), DbError> {
        self.ensure_tx(tx)?;
        for &value in values {
            if !self.values.contains(value) {
                return Err(DbError::Decode(format!(
                    "email_delivery value {value:?} is not held by DeliveryLocks"
                )));
            }
        }
        Ok(())
    }
}

/// Acquires transaction-scoped shared advisory locks for `values` in ascending value order
/// (level 1 of the coverage lock order, before any `analysis.roots` lock) so concurrent
/// remediation writes on those delivery values wait for the observable insert to commit.
///
/// Returns a [`DeliveryLocks`] guard bound to `tx`. When `values` is empty, executes no query and
/// returns an empty guard bound to `tx` (which still rejects any `email_delivery` insert).
pub async fn lock_delivery_values_shared_in<'c>(
    tx: &mut Tx<'c>,
    values: &[&str],
) -> Result<DeliveryLocks<'c>, DbError> {
    let unique = sorted_unique_values(values);
    if unique.is_empty() {
        return Ok(DeliveryLocks::new(tx, BTreeSet::new()));
    }
    sqlx::query!(
        "SELECT pg_advisory_xact_lock_shared(hashtextextended(u.val, $2))
         FROM unnest($1::text[]) WITH ORDINALITY AS u(val, ord)
         ORDER BY u.ord",
        &unique as &[&str],
        DELIVERY_LOCK_SEED,
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(DeliveryLocks::new(
        tx,
        unique.into_iter().map(str::to_owned).collect(),
    ))
}

/// Non-blocking shared advisory lock for `values`, used by cache hits that already hold
/// `analysis.roots FOR NO KEY UPDATE` (`orchestrator::try_hit`) so they never invert the lock order.
/// Returns `Ok(None)` when an exclusive remediation write holds any value's lock, or
/// `Ok(Some(DeliveryLocks))` when every value was locked (or `values` is empty).
pub async fn try_lock_delivery_values_shared_in<'c>(
    tx: &mut Tx<'c>,
    values: &[&str],
) -> Result<Option<DeliveryLocks<'c>>, DbError> {
    let unique = sorted_unique_values(values);
    if unique.is_empty() {
        return Ok(Some(DeliveryLocks::new(tx, BTreeSet::new())));
    }
    let acquired = sqlx::query_scalar!(
        r#"SELECT COALESCE(bool_and(pg_try_advisory_xact_lock_shared(hashtextextended(s.val, $2))), true) AS "acquired!"
           FROM (
               SELECT u.val
               FROM unnest($1::text[]) WITH ORDINALITY AS u(val, ord)
               ORDER BY u.ord
           ) AS s"#,
        &unique as &[&str],
        DELIVERY_LOCK_SEED,
    )
    .fetch_one(tx.conn())
    .await?;
    Ok(acquired.then(|| DeliveryLocks::new(tx, unique.into_iter().map(str::to_owned).collect())))
}

fn sorted_unique_values<'a>(values: &[&'a str]) -> Vec<&'a str> {
    let mut unique: Vec<&'a str> = values.to_vec();
    unique.sort_unstable();
    unique.dedup();
    unique
}

/// Returns the distinct `root_id`s holding any `email_delivery` observable in `values`, in
/// ascending `root_id` order.
pub async fn roots_for_delivery_values_in(
    tx: &mut Tx<'_>,
    values: &[&str],
) -> Result<Vec<Uuid>, DbError> {
    let unique = sorted_unique_values(values);
    if unique.is_empty() {
        return Ok(Vec::new());
    }
    let roots = sqlx::query_scalar!(
        "SELECT DISTINCT o.root_id
         FROM unnest($2::text[]) AS v(val)
         JOIN analysis.observables o
           ON o.type = $1
          AND o.value_hash = analysis.value_hash(v.val)
          AND o.value = v.val
         ORDER BY o.root_id",
        COVERAGE_TYPE,
        &unique as &[&str],
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(roots)
}

/// Recomputes persisted coverage for every root holding any `email_delivery` observable in
/// `values`, inside `tx`, locking the deduplicated union of roots once in ascending `id` order.
pub async fn refresh_for_delivery_values_in(
    tx: &mut Tx<'_>,
    values: &[&str],
) -> Result<RefreshSummary, DbError> {
    let roots = roots_for_delivery_values_in(tx, values).await?;
    refresh_roots_in(tx, &roots).await
}

/// Recomputes persisted coverage for every root holding an `email_delivery` observable with
/// `value`, inside `tx`.
pub async fn refresh_for_delivery_value_in(
    tx: &mut Tx<'_>,
    value: &str,
) -> Result<RefreshSummary, DbError> {
    refresh_for_delivery_values_in(tx, &[value]).await
}

/// Recomputes persisted coverage for the roots affected by `action_id`, inside `tx`.
/// No-op for file collections and for non-`email_delivery` targets.
pub async fn refresh_for_action_in(
    tx: &mut Tx<'_>,
    action_id: i64,
    kind: ActionKind,
    observable_type: &str,
    observable_value: &str,
) -> Result<RefreshSummary, DbError> {
    if observable_type != COVERAGE_TYPE {
        return Ok(RefreshSummary::default());
    }
    match kind {
        ActionKind::Remediation => refresh_for_delivery_value_in(tx, observable_value).await,
        ActionKind::RemediationCheck => {
            let roots = core_actions::roots_in(tx, action_id).await?;
            refresh_roots_in(tx, &roots).await
        }
        ActionKind::FileCollection => Ok(RefreshSummary::default()),
    }
}

/// Whether any tag in `tags` is an email journal delivery tag (`delivery_forwarded`,
/// `delivery_expanded`, or `delivery_not_journaled`, case-insensitively).
pub fn has_delivery_tag(tags: &[String]) -> bool {
    tags.iter().any(|tag| DeliveryReason::of_tag(tag).is_some())
}

struct RemediationRow {
    handler: String,
    remediation: CoverageRemediation,
}

async fn refresh_batch_in(
    tx: &mut Tx<'_>,
    roots: &[Uuid],
    clean_unalerted: bool,
) -> Result<RefreshSummary, DbError> {
    if roots.is_empty() {
        return Ok(RefreshSummary::default());
    }
    // Pin existing roots in id order before taking coverage advisory locks so we match
    // `orchestrator::lock_root` -> `refresh_roots_in` lock ordering and skip deleted roots.
    // Persist coverage only for alerted roots (`alerted_at IS NOT NULL`).
    let pinned = sqlx::query!(
        r#"SELECT id, (alerted_at IS NOT NULL) AS "alerted!"
           FROM analysis.roots WHERE id = ANY($1) ORDER BY id FOR KEY SHARE"#,
        roots,
    )
    .fetch_all(tx.conn())
    .await?;
    if pinned.is_empty() {
        return Ok(RefreshSummary::default());
    }
    let existing: Vec<Uuid> = pinned.iter().map(|r| r.id).collect();
    // Serialize concurrent coverage recomputations per root in id order so READ COMMITTED
    // transactions updating different targets of the same alert never drop each other's writes.
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended(u.id::text, $2))
         FROM unnest($1::uuid[]) WITH ORDINALITY AS u(id, ord)
         ORDER BY u.ord",
        &existing,
        COVERAGE_LOCK_SEED,
    )
    .fetch_all(tx.conn())
    .await?;

    // If any root was unalerted before acquiring COVERAGE_LOCK_SEED, re-check `alerted_at` in a
    // fresh READ COMMITTED snapshot under the lock so a concurrent `NULL -> NOT NULL` transition
    // cannot be missed now that root locks use `FOR NO KEY UPDATE` (#59).
    let alerted: Vec<Uuid> = if pinned.iter().all(|r| r.alerted) {
        existing.clone()
    } else {
        sqlx::query_scalar!(
            "SELECT id FROM analysis.roots
             WHERE id = ANY($1) AND alerted_at IS NOT NULL
             ORDER BY id",
            &existing,
        )
        .fetch_all(tx.conn())
        .await?
    };
    let alerted_set: BTreeSet<Uuid> = alerted.iter().copied().collect();
    let unalerted: Vec<Uuid> = existing
        .iter()
        .copied()
        .filter(|id| !alerted_set.contains(id))
        .collect();
    if alerted.is_empty() && !clean_unalerted {
        return Ok(RefreshSummary::default());
    }

    let mut targets_by_root: BTreeMap<Uuid, BTreeSet<String>> =
        alerted.iter().map(|id| (*id, BTreeSet::new())).collect();
    let mut undelivered_by_root: BTreeMap<Uuid, BTreeMap<String, DeliveryReason>> = BTreeMap::new();
    if !alerted.is_empty() {
        let observables = sqlx::query!(
            "SELECT root_id, value, tags FROM analysis.observables
             WHERE root_id = ANY($1) AND type = $2",
            &alerted,
            COVERAGE_TYPE,
        )
        .fetch_all(tx.conn())
        .await?;
        for row in observables {
            if let Some(reason) = row.tags.iter().find_map(|tag| DeliveryReason::of_tag(tag)) {
                undelivered_by_root
                    .entry(row.root_id)
                    .or_default()
                    .insert(row.value.clone(), reason);
            }
            targets_by_root
                .entry(row.root_id)
                .or_default()
                .insert(row.value);
        }
    }

    let values: Vec<String> = targets_by_root
        .values()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut ace_rows_with_handler: BTreeMap<String, Vec<RemediationRow>> = BTreeMap::new();
    if !values.is_empty() {
        for row in sqlx::query!(
            "SELECT observable_value, handler, action, status, result FROM queue.actions
             WHERE kind = 'remediation' AND observable_type = $1 AND observable_value = ANY($2)
             ORDER BY id",
            COVERAGE_TYPE,
            &values,
        )
        .fetch_all(tx.conn())
        .await?
        {
            ace_rows_with_handler
                .entry(row.observable_value)
                .or_default()
                .push(RemediationRow {
                    handler: row.handler,
                    remediation: CoverageRemediation {
                        action: row.action,
                        status: row.status,
                        result: row.result,
                    },
                });
        }
    }

    let mut checks_by_root: BTreeMap<Uuid, Vec<CoverageCheck>> = BTreeMap::new();
    if !alerted.is_empty() {
        for row in sqlx::query!(
            "SELECT r.root_id, a.observable_value, a.handler, a.status, a.result, a.result_message, a.events
             FROM queue.actions a JOIN queue.action_roots r ON r.action_id = a.id
             WHERE a.kind = 'remediation_check' AND a.observable_type = $1 AND r.root_id = ANY($2)
             ORDER BY a.id",
            COVERAGE_TYPE,
            &alerted,
        )
        .fetch_all(tx.conn())
        .await?
        {
            checks_by_root
                .entry(row.root_id)
                .or_default()
                .push(CoverageCheck {
                    value: row.observable_value,
                    handler: row.handler,
                    status: row.status,
                    result: row.result,
                    result_message: row.result_message,
                    events: row.events,
                });
        }
    }

    // Build all-sources ace map once for the 'Any' pass.
    let ace_rows_any: BTreeMap<String, Vec<CoverageRemediation>> = ace_rows_with_handler
        .iter()
        .map(|(value, rows)| {
            (
                value.clone(),
                rows.iter().map(|r| r.remediation.clone()).collect(),
            )
        })
        .collect();

    let mut cov_roots: Vec<Uuid> = Vec::new();
    let mut cov_values: Vec<Value> = Vec::new();
    let mut empty_cov_roots: Vec<Uuid> = if clean_unalerted {
        unalerted
    } else {
        Vec::new()
    };

    let mut state_roots: Vec<Uuid> = Vec::new();
    let mut state_sources: Vec<String> = Vec::new();
    let mut state_values: Vec<String> = Vec::new();

    let empty_checks: Vec<CoverageCheck> = Vec::new();
    let empty_undelivered: BTreeMap<String, DeliveryReason> = BTreeMap::new();

    for &root_id in &alerted {
        let root_values = targets_by_root.get(&root_id).cloned().unwrap_or_default();
        let checks = checks_by_root.get(&root_id).unwrap_or(&empty_checks);
        let undelivered = undelivered_by_root
            .get(&root_id)
            .unwrap_or(&empty_undelivered);

        let overall = assemble_coverage(
            root_values.clone(),
            &ace_rows_any,
            checks,
            undelivered.clone(),
        );
        if overall.targets.is_empty() {
            empty_cov_roots.push(root_id);
        } else {
            cov_roots.push(root_id);
            cov_values.push(serde_json::to_value(&overall).map_err(|e| {
                DbError::Decode(format!("encoding remediation coverage for {root_id}: {e}"))
            })?);
        }
        let any_state = overall.filter_value();
        if any_state != "none" {
            state_roots.push(root_id);
            state_sources.push(ANY_SOURCE.to_owned());
            state_values.push(any_state.to_owned());
        }

        // Collect every handler with remediation activity on this root's targets or a
        // non-SUPERSEDED check on this root. Other handlers have no rows and are implicitly 'none'.
        let mut handlers: BTreeSet<&str> = BTreeSet::new();
        for value in &root_values {
            if let Some(rows) = ace_rows_with_handler.get(value) {
                for row in rows {
                    handlers.insert(row.handler.as_str());
                }
            }
        }
        for check in checks {
            if check.result.as_deref() != Some("SUPERSEDED") {
                handlers.insert(check.handler.as_str());
            }
        }

        for handler in handlers {
            let source_ace: BTreeMap<String, Vec<CoverageRemediation>> = root_values
                .iter()
                .filter_map(|value| {
                    let rows: Vec<CoverageRemediation> = ace_rows_with_handler
                        .get(value)?
                        .iter()
                        .filter(|row| row.handler == handler)
                        .map(|row| row.remediation.clone())
                        .collect();
                    (!rows.is_empty()).then(|| (value.clone(), rows))
                })
                .collect();
            let source_checks: Vec<CoverageCheck> = checks
                .iter()
                .filter(|c| c.handler == handler && c.result.as_deref() != Some("SUPERSEDED"))
                .cloned()
                .collect();
            let source_coverage = assemble_coverage(
                root_values.clone(),
                &source_ace,
                &source_checks,
                undelivered.clone(),
            );
            let source_state = source_coverage.filter_value();
            if source_state != "none" {
                state_roots.push(root_id);
                state_sources.push(handler.to_owned());
                state_values.push(source_state.to_owned());
            }
        }
    }

    let state_scope: &[Uuid] = if clean_unalerted { &existing } else { &alerted };
    if !empty_cov_roots.is_empty() {
        sqlx::query!(
            "DELETE FROM queue.remediation_coverage WHERE root_id = ANY($1)",
            &empty_cov_roots,
        )
        .execute(tx.conn())
        .await?;
    }
    if !cov_roots.is_empty() {
        sqlx::query!(
            "INSERT INTO queue.remediation_coverage (root_id, coverage)
             SELECT * FROM unnest($1::uuid[], $2::jsonb[])
             ON CONFLICT (root_id) DO UPDATE
                 SET coverage = EXCLUDED.coverage
                 WHERE queue.remediation_coverage.coverage IS DISTINCT FROM EXCLUDED.coverage",
            &cov_roots,
            &cov_values,
        )
        .execute(tx.conn())
        .await?;
    }

    if !state_scope.is_empty() {
        sqlx::query!(
            "DELETE FROM queue.remediation_coverage_states s
             WHERE s.root_id = ANY($1::uuid[])
               AND NOT EXISTS (
                   SELECT 1 FROM unnest($2::uuid[], $3::text[]) AS keep(root_id, source)
                   WHERE keep.root_id = s.root_id AND keep.source = s.source
               )",
            state_scope,
            &state_roots,
            &state_sources,
        )
        .execute(tx.conn())
        .await?;
    }
    if !state_roots.is_empty() {
        sqlx::query!(
            "INSERT INTO queue.remediation_coverage_states (root_id, source, state)
             SELECT * FROM unnest($1::uuid[], $2::text[], $3::text[])
             ON CONFLICT (root_id, source) DO UPDATE
                 SET state = EXCLUDED.state
                 WHERE queue.remediation_coverage_states.state IS DISTINCT FROM EXCLUDED.state",
            &state_roots,
            &state_sources,
            &state_values,
        )
        .execute(tx.conn())
        .await?;
    }

    Ok(RefreshSummary {
        roots_refreshed: state_scope.len() as u64,
        coverage_rows: cov_roots.len() as u64,
        state_rows: state_roots.len() as u64,
    })
}

/// Idempotent batched backfill of `queue.remediation_coverage` and
/// `queue.remediation_coverage_states` for all roots with `email_delivery` observables,
/// `email_delivery` remediation checks, or existing persisted coverage rows.
pub async fn backfill(db: &Db, batch_size: usize) -> Result<RefreshSummary, DbError> {
    if !(1..=MAX_BACKFILL_BATCH).contains(&batch_size) {
        return Err(DbError::Decode(format!(
            "backfill batch_size must be between 1 and {MAX_BACKFILL_BATCH}, got {batch_size}"
        )));
    }
    let limit = i64::try_from(batch_size).unwrap_or(i64::MAX);
    let mut after: Option<Uuid> = None;
    let mut total = RefreshSummary::default();
    loop {
        // Keyset-paged batch scan (bounded to `batch_size` roots per transaction) so backfill
        // never loads or locks the whole table at once.
        let batch: Vec<Uuid> = sqlx::query_scalar!(
            "SELECT r.id
             FROM analysis.roots r
             WHERE ($1::uuid IS NULL OR r.id > $1)
               AND (
                   (r.alerted_at IS NOT NULL AND (
                       EXISTS (SELECT 1 FROM analysis.observables o
                               WHERE o.root_id = r.id AND o.type = $2)
                       OR EXISTS (SELECT 1 FROM queue.action_roots ar
                                  JOIN queue.actions a ON a.id = ar.action_id
                                  WHERE ar.root_id = r.id
                                    AND a.kind = 'remediation_check'
                                    AND a.observable_type = $2)
                   ))
                   OR EXISTS (SELECT 1 FROM queue.remediation_coverage c WHERE c.root_id = r.id)
                   OR EXISTS (SELECT 1 FROM queue.remediation_coverage_states s WHERE s.root_id = r.id)
               )
             ORDER BY r.id
             LIMIT $3",
            after,
            COVERAGE_TYPE,
            limit,
        )
        // keyset batch fetch (at most `batch_size` rows per round)
        .fetch_all(db.pool())
        .await?;
        let Some(&last) = batch.last() else {
            break;
        };
        let batch_ref = &batch;
        let part = db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move { refresh_roots_mode_in(tx, batch_ref, true).await })
            })
            .await?;
        total.roots_refreshed += part.roots_refreshed;
        total.coverage_rows += part.coverage_rows;
        total.state_rows += part.state_rows;
        after = Some(last);
    }
    tracing::info!(
        roots_refreshed = total.roots_refreshed,
        coverage_rows = total.coverage_rows,
        state_rows = total.state_rows,
        "backfilled remediation coverage"
    );
    Ok(total)
}
