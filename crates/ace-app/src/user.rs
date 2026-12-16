//! `ace user`: accounts an operator makes from a shell. `ace user create-first` makes the first user
//! (PLAN.md 5.4), because ace-rs ships no default account. It reads Postgres directly, so whoever can run it
//! already has the database, and it runs where `ace serve` does, with `ACE_RS_DATABASE_URL`. A password
//! never goes on the command line, where `ps` and a shell's history keep it.
//!
//! `ace user create-key` makes an API key that stands for a service rather than a user, with the grants
//! it names, for a script such as `tests/e2e/run`'s submissions or `ace compare` (PLAN.md 5.5). It acts as
//! the component `bootstrap`, as `create-first` does, and prints the token once. The rest of ace3's
//! `ace user` comes with the users router (5.6).

use std::io::{BufRead, Write};
use std::process::ExitCode;

use ace_core::db::{Db, DbConfig};
use ace_core::eligibility::Catalog;
use ace_core::orchestrator::Orchestrator;
use ace_sdk::overlay::SecretSource;
use ace_service::{Actor, Component, Password, PermissionPattern, Service, ServiceError, Username};
use anyhow::{Context, Result};
use clap::Subcommand;

use crate::App;

/// Optional secret reference (`aws-secret:<name-or-arn>`, `file:<path>`, or `env:<VAR>`) holding
/// JSON `{"username":"...","password":"..."}` to create the initial superuser on `core` startup
/// when `service.users` is empty. Once any user exists, `core` skips it without modifying users.
pub const BOOTSTRAP_ADMIN_SECRET_VAR: &str = "ACE_RS_BOOTSTRAP_ADMIN_SECRET";

#[derive(Subcommand)]
pub enum UserCommand {
    /// Make the first user, holding every permission. It prints a generated password, once, unless
    /// --password-stdin gives one. It refuses if any user exists, unless --force.
    CreateFirst {
        username: String,
        /// Read the password from one line of standard input. It isn't hidden on a terminal, so pipe
        /// it, as from a secrets file.
        #[arg(long)]
        password_stdin: bool,
        /// Make this user even though users exist, such as when every admin's password is lost.
        #[arg(long)]
        force: bool,
    },
    /// Make an API key with no owner, holding what each --grant names, and print its token, once.
    CreateKey {
        /// What the key is for, such as `e2e-submitter`.
        name: String,
        /// A permission the key holds, as `major:minor`, such as `alert:create`. Repeat for more.
        #[arg(long = "grant", required = true, value_name = "MAJOR:MINOR")]
        grants: Vec<String>,
    },
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("starting the runtime")
}

async fn service(app: &App) -> Result<Service> {
    let db = Db::connect(&DbConfig::from_env("ace")?)
        .await
        .context("connecting to Postgres")?;
    crate::database::operator_startup(&db).await?;
    // This makes no analysis, so no module matters to it.
    let orchestrator = Orchestrator::new(Catalog::new([]), app.modes());
    Ok(Service::new(db, orchestrator))
}

pub fn run(app: &App, command: UserCommand) -> Result<ExitCode> {
    match command {
        UserCommand::CreateFirst {
            username,
            password_stdin,
            force,
        } => create_first(app, &username, password_stdin, force),
        UserCommand::CreateKey { name, grants } => create_key(app, &name, &grants),
    }
}

fn create_key(app: &App, name: &str, grants: &[String]) -> Result<ExitCode> {
    let patterns = grants
        .iter()
        .map(|grant| {
            let (major, minor) = grant
                .split_once(':')
                .with_context(|| format!("{grant:?} isn't major:minor"))?;
            Ok(PermissionPattern::new(major, minor)?)
        })
        .collect::<Result<Vec<_>>>()?;
    let bootstrap = Actor::Internal {
        id: Component::new("bootstrap")?,
    };
    let key = runtime()?.block_on(async {
        let service = service(app).await?;
        let key = service
            .create_api_key(&bootstrap, name, None, &patterns)
            .await?;
        anyhow::Ok(key)
    })?;
    let mut out = std::io::stdout().lock();
    let held: Vec<String> = patterns.iter().map(ToString::to_string).collect();
    writeln!(
        out,
        "created API key {} named {name}, holding {}",
        key.id.0,
        held.join(", ")
    )?;
    writeln!(out, "token (shown once): {}", key.token.expose())?;
    Ok(ExitCode::SUCCESS)
}

fn create_first(app: &App, username: &str, password_stdin: bool, force: bool) -> Result<ExitCode> {
    let username = Username::new(username)?;
    let password = if password_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .context("reading the password")?;
        Password::new(line.trim_end_matches(['\r', '\n']))
    } else {
        Password::generate()?
    };
    let printed = (!password_stdin).then(|| password.expose().to_owned());
    runtime()?.block_on(async {
        service(app)
            .await?
            .create_first_user(&username, password, force)
            .await?;
        anyhow::Ok(())
    })?;
    // Only now, so a refusal doesn't print a password that isn't anyone's.
    let mut out = std::io::stdout().lock();
    writeln!(out, "created user {}", username.as_str())?;
    if let Some(password) = printed {
        writeln!(out, "password (shown once): {password}")?;
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapAdmin {
    username: String,
    password: String,
}

/// Creates the initial superuser from [`BOOTSTRAP_ADMIN_SECRET_VAR`] if the variable is set and
/// `service.users` is currently empty. Returns `Ok(())` without modifying anything when the variable
/// is unset, the resolved secret is empty, or at least one user already exists.
pub(crate) async fn bootstrap_first_user_from_env(service: &Service) -> Result<()> {
    let Some(raw_source) = std::env::var(BOOTSTRAP_ADMIN_SECRET_VAR)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
    else {
        return Ok(());
    };
    let source = SecretSource::try_from(raw_source.clone())
        .map_err(|e| anyhow::anyhow!("{BOOTSTRAP_ADMIN_SECRET_VAR}: {e}"))?;
    let secret = tokio::task::spawn_blocking(move || {
        ace_pool::secrets::resolve_source(&source, &ace_pool::secrets::process_env)
    })
    .await
    .context("joining bootstrap admin secret lookup")?
    .map_err(|e| anyhow::anyhow!("resolving {BOOTSTRAP_ADMIN_SECRET_VAR}: {e}"))?;
    let _ = bootstrap_first_user_from_json(service, secret.expose()).await?;
    Ok(())
}

async fn bootstrap_first_user_from_json(service: &Service, raw: &str) -> Result<bool> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        tracing::info!(
            "{BOOTSTRAP_ADMIN_SECRET_VAR} resolved to an empty value; skipping admin bootstrap"
        );
        return Ok(false);
    }
    let creds: BootstrapAdmin = serde_json::from_str(trimmed).map_err(|e| {
        anyhow::anyhow!(
            "{BOOTSTRAP_ADMIN_SECRET_VAR} must be JSON {{\"username\":\"...\",\"password\":\"...\"}} (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    let username = Username::new(creds.username.trim())
        .context("invalid username in bootstrap admin secret")?;
    let password = Password::new(creds.password.trim_end_matches(['\r', '\n']));
    match service.create_first_user(&username, password, false).await {
        Ok(id) => {
            tracing::info!(
                user_id = %id.0,
                username = username.as_str(),
                "bootstrapped initial admin user"
            );
            Ok(true)
        }
        Err(ServiceError::UsersExist) => {
            tracing::info!(
                username = username.as_str(),
                "skipping initial admin bootstrap: users already exist"
            );
            Ok(false)
        }
        Err(e) => Err(anyhow::anyhow!("bootstrapping initial admin user: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_core::modes::Modes;
    use ace_core::testing::TestDb;

    fn test_service(db: &TestDb) -> Service {
        let orchestrator = Orchestrator::new(Catalog::of(Vec::new()), Modes::ace3());
        Service::new(db.db().clone(), orchestrator)
    }

    #[tokio::test]
    async fn bootstrap_creates_first_user_once_and_skips_when_users_exist() {
        let db = TestDb::new().await;
        let svc = test_service(&db);

        // Empty secret is a clean no-op.
        assert!(
            !bootstrap_first_user_from_json(&svc, "  \n ")
                .await
                .expect("empty noop")
        );

        // First call creates the break-glass admin with full permissions.
        let created = bootstrap_first_user_from_json(
            &svc,
            r#"{"username":"breakglass","password":"correct-horse-battery-staple"}"#,
        )
        .await
        .expect("bootstrap first user");
        assert!(created);

        // Login succeeds with the bootstrapped password.
        let login = svc
            .login(
                "breakglass",
                Password::new("correct-horse-battery-staple"),
                None,
            )
            .await
            .expect("login succeeds");
        assert!(matches!(login.actor, Actor::User { ref name, .. } if name == "breakglass"));

        // Second call (even with a different user/password) is a safe no-op.
        let second = bootstrap_first_user_from_json(
            &svc,
            r#"{"username":"other","password":"another-very-long-password"}"#,
        )
        .await
        .expect("second call skips");
        assert!(!second);

        // Second user was NOT created.
        assert!(
            svc.login("other", Password::new("another-very-long-password"), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn bootstrap_rejects_malformed_secret_without_leaking_password() {
        let db = TestDb::new().await;
        let svc = test_service(&db);
        let secret_marker = "super-secret-password-never-log-me";

        let err = bootstrap_first_user_from_json(
            &svc,
            &format!(r#"{{"username":"admin","password":"{secret_marker}","extra":1}}"#),
        )
        .await
        .expect_err("unknown field rejected");
        assert!(!err.to_string().contains(secret_marker));

        let err =
            bootstrap_first_user_from_json(&svc, r#"{"username":"admin","password":"short"}"#)
                .await
                .expect_err("short password rejected");
        assert!(!err.to_string().contains("short"));
    }
}
