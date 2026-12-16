//! `ace remediation`: operator maintenance commands for remediation state.
//!
//! `ace remediation backfill-coverage` recomputes and persists `queue.remediation_coverage` and
//! `queue.remediation_coverage_states` in batches for alerts that existed before migration 0112
//! or after manual database repair.

use std::process::ExitCode;

use ace_core::db::Db;
use ace_core::remediation_coverage::{
    self, DEFAULT_BACKFILL_BATCH, MAX_BACKFILL_BATCH, RefreshSummary,
};
use anyhow::{Context, Result};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum RemediationCommand {
    /// Recompute persisted remediation coverage and per-source filter states for existing alerts
    /// in idempotent batches.
    BackfillCoverage {
        /// Number of roots refreshed per transaction (1 to 5000).
        #[arg(long, default_value_t = DEFAULT_BACKFILL_BATCH)]
        batch_size: usize,
    },
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("starting the runtime")
}

/// Formats the summary line printed by `ace remediation backfill-coverage`.
pub fn format_backfill_report(summary: RefreshSummary) -> String {
    format!(
        "backfilled remediation coverage: {} root(s) refreshed, {} coverage row(s), {} state row(s)",
        summary.roots_refreshed, summary.coverage_rows, summary.state_rows
    )
}

/// Runs `backfill-coverage` against `db` and returns its report line and exit code.
pub async fn backfill_coverage(db: &Db, batch_size: usize) -> Result<String> {
    if !(1..=MAX_BACKFILL_BATCH).contains(&batch_size) {
        anyhow::bail!("--batch-size must be between 1 and {MAX_BACKFILL_BATCH}, got {batch_size}");
    }
    let summary = remediation_coverage::backfill(db, batch_size)
        .await
        .context("backfilling remediation coverage")?;
    Ok(format_backfill_report(summary))
}

pub fn run(command: RemediationCommand) -> Result<ExitCode> {
    match command {
        RemediationCommand::BackfillCoverage { batch_size } => {
            if !(1..=MAX_BACKFILL_BATCH).contains(&batch_size) {
                anyhow::bail!(
                    "--batch-size must be between 1 and {MAX_BACKFILL_BATCH}, got {batch_size}"
                );
            }
            let db_config = crate::cli::db_config("ace", 2)?;
            let report = runtime()?.block_on(async {
                let db = Db::connect(&db_config)
                    .await
                    .context("connecting to Postgres")?;
                crate::database::operator_startup(&db).await?;
                backfill_coverage(&db, batch_size).await
            })?;
            println!("{report}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_core::testing::TestDb;
    use ace_core::tree::{self, NewRoot};
    use ace_results::{NewObservable, ObservableKind};

    #[tokio::test]
    async fn backfill_coverage_command_populates_existing_rows_and_rejects_bad_batch_size() {
        let test_db = TestDb::new().await;
        let db = test_db.db();

        let err = backfill_coverage(db, 0)
            .await
            .expect_err("zero batch size must fail");
        assert!(err.to_string().contains("--batch-size"), "{err:#}");
        let err = backfill_coverage(db, MAX_BACKFILL_BATCH + 1)
            .await
            .expect_err("oversized batch size must fail");
        assert!(err.to_string().contains("--batch-size"), "{err:#}");

        let root = NewRoot::new("correlation");
        let mut tx = db.begin().await.expect("begins");
        tree::create_root(&mut tx, &root).await.expect("creates");
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(root.id)
            .execute(tx.conn())
            .await
            .expect("alerts root");
        tree::upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::EmailDelivery, "<m@x>|alice@example.com"),
        )
        .await
        .expect("adds delivery");
        tx.commit().await.expect("commits");

        // Simulate pre-migration rows present without persisted coverage.
        sqlx::query("DELETE FROM queue.remediation_coverage WHERE root_id = $1")
            .bind(root.id)
            .execute(db.pool())
            .await
            .expect("clears coverage");
        sqlx::query(
            "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
             VALUES ('remediation', 'email_remediator', 'email_delivery', '<m@x>|alice@example.com', 'remove', 'COMPLETED', 'SUCCESS')",
        )
        .execute(db.pool())
        .await
        .expect("inserts raw remediation");

        let report = backfill_coverage(db, 10).await.expect("backfills");
        assert_eq!(
            report,
            "backfilled remediation coverage: 1 root(s) refreshed, 1 coverage row(s), 2 state row(s)"
        );

        // Idempotent on re-run.
        let again = backfill_coverage(db, 10).await.expect("re-runs");
        assert_eq!(again, report);
    }
}
