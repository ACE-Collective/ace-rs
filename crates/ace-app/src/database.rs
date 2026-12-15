//! Release jobs use the same embedded migrations as service startup.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Duration;

use ace_core::db::schema::{State, Status};
use ace_core::{Db, DbError};
use ace_service::database_roles::{self, Check};
use clap::Subcommand;
use serde::Serialize;

#[derive(Subcommand)]
pub enum Command {
    /// Apply all pending migrations and resume unfinished maintenance.
    Migrate {
        #[arg(long)]
        json: bool,
    },
    /// Compare this build with the database without changing it.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Require a ready schema and check each mapped PostgreSQL role.
    Verify {
        #[arg(long)]
        json: bool,
        /// Repeat for each service. See docs/database-migrations.md.
        #[arg(long, value_name = "SERVICE=ROLE")]
        role: Vec<String>,
        /// Require a nonempty mapping and complete policy coverage for every service.
        #[arg(long)]
        require_complete: bool,
    },
}

fn auto() -> anyhow::Result<bool> {
    match std::env::var("ACE_RS_MIGRATION_MODE").as_deref() {
        Ok("auto") | Err(std::env::VarError::NotPresent) => Ok(true),
        Ok("verify") => Ok(false),
        _ => anyhow::bail!("ACE_RS_MIGRATION_MODE must be auto or verify"),
    }
}

/// Web and AI always inspect, even when core migrates automatically.
pub async fn startup(db: &Db, may_migrate: bool) -> anyhow::Result<()> {
    if auto()? && may_migrate {
        db.migrate().await?;
    } else {
        let status = db.schema_status().await?;
        if status.state != State::Ready {
            anyhow::bail!(
                "schema is not ready ({:?}). Run ace db status --json",
                status.state
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct Report {
    version: u8,
    failed_stage: Option<&'static str>,
    sqlstate: Option<String>,
    schema: Option<Status>,
    roles: BTreeMap<String, Check>,
}

type Failure = &'static str;

fn mapping(args: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut roles = BTreeMap::new();
    for arg in args {
        let (service, role) = arg.split_once('=').ok_or("mapping")?;
        if role.trim().is_empty()
            || role.len() > 63
            || roles.insert(service.to_owned(), role.to_owned()).is_some()
        {
            return Err("mapping");
        }
    }
    Ok(roles)
}

impl Report {
    fn failed(&mut self, stage: Failure, error: &DbError) -> Failure {
        self.sqlstate = error.sqlstate();
        stage
    }

    async fn execute(
        &mut self,
        command: Command,
        config: ace_core::DbConfig,
    ) -> Result<(), Failure> {
        let db = Db::connect(&config)
            .await
            .map_err(|error| self.failed("connect", &error))?;
        if matches!(command, Command::Migrate { .. }) {
            db.migrate().await.map_err(|error| {
                let stage = match error {
                    DbError::MigrationStage { stage, .. } => stage,
                    _ => "connect",
                };
                self.failed(stage, &error)
            })?;
        }
        let schema = db
            .schema_status()
            .await
            .map_err(|error| self.failed("history", &error))?;
        let stage = match schema.state {
            State::Invalid => Some("history"),
            _ if matches!(command, Command::Status { .. }) => None,
            State::Maintenance => Some("maintenance"),
            State::Empty | State::Upgrade => Some("history"),
            State::Ready => None,
        };
        self.schema = Some(schema);
        if let Some(stage) = stage {
            return Err(stage);
        }
        if let Command::Verify {
            role,
            require_complete,
            ..
        } = command
        {
            let roles = mapping(&role)?;
            self.roles =
                tokio::time::timeout(Duration::from_secs(75), database_roles::verify(&db, &roles))
                    .await
                    .map_err(|_| "privileges")?
                    .map_err(|error| self.failed("privileges", &error))?
                    .ok_or("mapping")?;
            if self.roles.values().any(|check| !check.passed()) {
                return Err("privileges");
            }
            if require_complete
                && (self.roles.is_empty() || self.roles.values().any(|c| c.coverage != "complete"))
            {
                return Err("coverage");
            }
        }
        Ok(())
    }
}

pub fn run(command: Command) -> ExitCode {
    // Resolve secrets before entering Tokio. Neither driver messages nor the
    // credential source belong in release logs.
    let config = auto().and_then(|_| crate::cli::db_config("ace-db", 1));
    crate::pools::with_runtime(async {
        let mut report = Report {
            version: 1,
            failed_stage: None,
            sqlstate: None,
            schema: None,
            roles: BTreeMap::new(),
        };
        report.failed_stage = match config {
            Ok(config) => report.execute(command, config).await.err(),
            Err(_) => Some("configuration"),
        };
        println!("{}", serde_json::json!(report));
        if let Some(stage) = report.failed_stage {
            eprintln!("ace db failed at {stage}");
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    })
}
