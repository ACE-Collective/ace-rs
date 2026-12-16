//! Release jobs use the same embedded migrations as service startup.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Duration;

use ace_core::db::compatibility::{CLIENTS, Compatibility};
use ace_core::db::schema::{State, Status};
use ace_core::{Db, DbError};
use ace_service::database_roles::{self, Check};
use clap::Subcommand;
use serde::Serialize;

#[derive(Subcommand)]
pub enum Command {
    /// Print this build's schema contract without opening a database.
    Compatibility {
        #[arg(long)]
        json: bool,
    },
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
        /// Check these clients and all mapped services. With neither option, check all clients.
        #[arg(long)]
        client: Vec<String>,
        /// Repeat for each service. See docs/database-migrations.md.
        #[arg(long, value_name = "SERVICE=ROLE")]
        role: Vec<String>,
        /// Require a nonempty mapping and complete policy coverage for every service.
        #[arg(long)]
        require_complete: bool,
    },
}

pub fn auto() -> anyhow::Result<bool> {
    match std::env::var("ACE_RS_MIGRATION_MODE").as_deref() {
        Ok("auto") | Err(std::env::VarError::NotPresent) => Ok(true),
        Ok("verify") => Ok(false),
        _ => anyhow::bail!("ACE_RS_MIGRATION_MODE must be auto or verify"),
    }
}

pub async fn operator_startup(db: &Db) -> anyhow::Result<()> {
    if auto()? {
        db.migrate().await?;
    } else {
        verify_startup(db, &["operator"]).await?;
    }
    Ok(())
}

pub async fn verify_startup(db: &Db, clients: &[&str]) -> anyhow::Result<()> {
    db.schema_status().await?.require_clients(clients)?;
    Ok(())
}

#[derive(Serialize)]
struct Report {
    version: u8,
    failed_stage: Option<&'static str>,
    client: Option<String>,
    client_position: Option<usize>,
    reason: Option<&'static str>,
    sqlstate: Option<String>,
    category: Option<&'static str>,
    migration: Option<i64>,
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
        self.category = Some(error.category());
        self.migration = error.failed_migration();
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
                if let DbError::MigrationStage { stage, source } = error {
                    if let DbError::NotReady(status) = *source {
                        self.schema = Some(*status);
                        return stage;
                    }
                    self.failed(stage, &source)
                } else {
                    self.failed("connect", &error)
                }
            })?;
        }
        let schema = db
            .schema_status()
            .await
            .map_err(|error| self.failed("history", &error))?;
        let schema = self.schema.insert(schema);
        if schema.state == State::Invalid {
            return Err("history");
        }
        if let Command::Verify {
            client,
            role,
            require_complete,
            ..
        } = command
        {
            let roles = mapping(&role)?;
            if roles.keys().any(|name| !CLIENTS.contains(&name.as_str())) {
                return Err("mapping");
            }
            let mut clients: Vec<_> = client
                .iter()
                .chain(roles.keys())
                .map(String::as_str)
                .collect();
            if clients.is_empty() {
                clients.extend_from_slice(CLIENTS);
            }
            for (position, name) in clients.into_iter().enumerate() {
                if !CLIENTS.contains(&name) {
                    // Mapped services were validated above. Keep unknown --client text out of logs.
                    self.client_position = Some(position + 1);
                    self.reason = Some("unknown_client");
                    return Err("compatibility");
                }
                if schema.supports(&[name]) {
                    continue;
                }
                self.client = Some(name.to_owned());
                self.reason = Some(match schema.state {
                    State::Maintenance => "unfinished_maintenance",
                    _ => "incompatible_schema",
                });
                return Err(match schema.state {
                    State::Empty | State::Upgrade => "history",
                    State::Maintenance => "maintenance",
                    _ => "compatibility",
                });
            }
            self.roles =
                tokio::time::timeout(Duration::from_secs(75), database_roles::verify(&db, &roles))
                    .await
                    .map_err(|_| {
                        self.category = Some("timeout");
                        "privileges"
                    })?
                    .map_err(|error| self.failed("privileges", &error))?
                    .ok_or("mapping")?;
            if self.roles.values().any(|check| !check.passed()) {
                return Err("privileges");
            }
            if require_complete {
                if let Some(name) = client
                    .into_iter()
                    .find(|name| !self.roles.contains_key(name))
                {
                    self.client = Some(name);
                    self.reason = Some("missing_role");
                    return Err("coverage");
                }
                if let Some((name, _)) = self.roles.iter().find(|(_, c)| c.coverage != "complete") {
                    self.client = Some(name.clone());
                    self.reason = Some("incomplete_policy");
                    return Err("coverage");
                }
                if self.roles.is_empty() {
                    self.reason = Some("empty_mapping");
                    return Err("coverage");
                }
            }
        } else if matches!(command, Command::Migrate { .. }) && schema.state != State::Ready {
            return Err("readiness");
        }
        Ok(())
    }
}

fn with_runtime(work: impl Future<Output = ExitCode>) -> ExitCode {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("ace db failed at runtime");
        return ExitCode::from(2);
    };
    let code = runtime.block_on(work);
    // The connection timeout can leave a DNS lookup on a blocking thread.
    runtime.shutdown_timeout(Duration::from_secs(5));
    code
}

pub fn run(command: Command) -> ExitCode {
    if matches!(command, Command::Compatibility { .. }) {
        println!("{}", serde_json::json!(Compatibility::build()));
        return ExitCode::SUCCESS;
    }
    // Resolve secrets before entering Tokio. Neither driver messages nor the
    // credential source belong in release logs.
    let config = auto().and_then(|_| crate::cli::db_config("ace-db", 1));
    with_runtime(async {
        let mut report = Report {
            version: 1,
            failed_stage: None,
            client: None,
            client_position: None,
            reason: None,
            sqlstate: None,
            category: None,
            migration: None,
            schema: None,
            roles: BTreeMap::new(),
        };
        report.failed_stage = match config {
            Ok(config) => report.execute(command, config).await.err(),
            Err(_) => {
                report.category = Some("configuration");
                Some("configuration")
            }
        };
        println!("{}", serde_json::json!(report));
        if let Some(stage) = report.failed_stage {
            eprint!("ace db failed at {stage}");
            if let Some(reason) = report.reason {
                eprint!(" reason={reason}");
            }
            if let Some(client) = report.client {
                eprint!(" client={client}");
            }
            if let Some(position) = report.client_position {
                eprint!(" client_position={position}");
            }
            if let Some(category) = report.category {
                eprint!(" category={category}");
            }
            if let Some(code) = report.sqlstate {
                eprint!(" sqlstate={code}");
            }
            if let Some(version) = report.migration {
                eprint!(" migration={version}");
            }
            if let Some(status) = report.schema
                && status.state != State::Ready
            {
                eprint!(" {status}");
            }
            eprintln!();
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    })
}

#[test]
fn database_exit_does_not_wait_for_a_blocking_lookup() {
    let (release, blocked) = std::sync::mpsc::channel();
    let result = with_runtime(async move {
        let (started, ready) = tokio::sync::oneshot::channel();
        // A cancelled DNS lookup can still occupy a blocking thread.
        let _lookup = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            // Hang guard: three times the runtime's five-second shutdown allowance.
            let _result = blocked.recv_timeout(Duration::from_secs(15));
        });
        tokio::time::timeout(Duration::from_secs(30), ready)
            .await
            .unwrap()
            .unwrap();
        ExitCode::FAILURE
    });
    assert!(
        release.send(()).is_ok(),
        "lookup finished before the job returned"
    );
    assert_eq!(result, ExitCode::FAILURE);
}
