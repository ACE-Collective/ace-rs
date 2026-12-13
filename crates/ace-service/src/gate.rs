//! The only holder of the database in this crate, so a function here can't write without naming a
//! permission and an action: `Gate::write` opens the transaction, checks before anything else runs
//! in it, and records what the body says it changed before the commit (`audit`).
//!
//! Who holds what (PLAN.md 5.2), which is ace3's model plus a decision for components:
//! - A user holds their own rows and their groups' rows.
//! - An API key with an owner holds what its own rows and its owner's rows both allow, so a key is
//!   never more than its owner, and it loses what its owner loses. ace3's `inherit_user_scope` is a
//!   key with an allow on `*:*`, so it has no column of its own. A key with no rows holds nothing.
//! - An API key without an owner holds what its own rows allow, as ace3's config keys do. ace3's
//!   legacy bare-string key, which skips the check, has no equivalent here.
//! - A deny on a key's own row counts. ace3 mints only allows, and ignores a deny it finds there.
//! - A component holds its own rows and goes through this same check. ace3 has no check here: its
//!   timers call `set_dispositions` directly, and `seed.py` gives the automation user `*:*`. In ace-rs
//!   a component with no rows is refused, so the step that adds an internal caller adds its grants
//!   in a migration.
//! - `user:self` is only ever a user's, whatever a key's or a component's rows say.
//!
//! Whether a user is enabled, and whether an API key is still valid, is decided by authentication
//! (5.4) before an `Actor` exists, as in ace3.
//!
//! A read goes through `Gate::read`, which checks the same way and writes no row. A read wanted only
//! when the actor holds the permission goes through `Gate::read_if_allowed`, which returns `Ok(None)`
//! without logging when the actor doesn't. ace3 audits some reads, such as a download: those go
//! through `Gate::write` with `Change::read`, so they have a row like any write and the audit tests
//! cover them.
//!
//! Every refusal goes through `require`, which logs it at WARN with the actor, the permission and the
//! action: `read` and `write` call it, and so does a function that needs a second permission in their
//! transaction, or work in the core's own transactions through `Gate::require`. An adapter refusing
//! before it reads uses `Service::require`. `Gate::allowed` is for deciding what to offer, and logs
//! nothing. Workspace metrics omit the actor from a refusal and skip optional writes quietly.
//!
//! Six writes are a person's own and ask for no permission, because a user with no grants still has
//! to be able to do them: `login`, `logout`, `change_own_password`, `update_own_profile`,
//! `set_preference` and `reset_preference`, through `Gate::write_own`. Each still has its audit row, and
//! `tests/auth_and_users.rs` fails if a seventh function calls it. A user's reads of their own account go through `Gate::read_own`, which checks nothing.

use ace_core::db::{Db, Isolation, Tx, TxFuture};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::actor::{Actor, ApiKeyId, Component, UserId};
use crate::permission::{Effect, PermissionName, PermissionPattern, allows, is_people_only};
use crate::{GroupId, ServiceError};

mod audit;
mod lookup;

pub(crate) use audit::{Audited, Change, Recorded, TITLE_LIMIT, Target};

/// Who a row belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    User(UserId),
    Group(GroupId),
    ApiKey(ApiKeyId),
    Component(Component),
}

impl Holder {
    /// `service.permissions`' four holder columns, of which one is set.
    pub(crate) fn columns(&self) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>, Option<&str>) {
        match self {
            Holder::User(id) => (Some(id.0), None, None, None),
            Holder::Group(id) => (None, Some(id.0), None, None),
            Holder::ApiKey(id) => (None, None, Some(id.0), None),
            Holder::Component(id) => (None, None, None, Some(id.as_str())),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Gate {
    db: Db,
}

impl Gate {
    pub(crate) fn new(db: Db) -> Self {
        Gate { db }
    }

    /// The database, for work that runs in the core's own transactions once a permission is
    /// checked, such as the scheduler's.
    pub(crate) fn db(&self) -> &Db {
        &self.db
    }

    /// Runs `body` in a transaction once `actor` holds `permission`, and records what it changed in
    /// that transaction. A refusal is `ServiceError::PermissionDenied`, before `body` has looked at
    /// anything, and leaves no audit row. `action` is the name of the service function calling this,
    /// which `tests/audit.rs` checks, so a new write has to bring its audit test.
    pub(crate) async fn write<'a, T, F>(
        &'a self,
        actor: &'a Actor,
        action: &'static str,
        permission: &'a PermissionName,
        body: &'a F,
    ) -> Result<T, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, Audited<T>, ServiceError> + Sync,
    {
        self.run(actor, action, Some(permission), body).await
    }

    /// `write` for what an actor does to its own account, which no grant is needed for. The module's docs
    /// list its callers.
    pub(crate) async fn write_own<'a, T, F>(
        &'a self,
        actor: &'a Actor,
        action: &'static str,
        body: &'a F,
    ) -> Result<T, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, Audited<T>, ServiceError> + Sync,
    {
        self.run(actor, action, None, body).await
    }

    async fn run<'a, T, F>(
        &'a self,
        actor: &'a Actor,
        action: &'static str,
        permission: Option<&'a PermissionName>,
        body: &'a F,
    ) -> Result<T, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, Audited<T>, ServiceError> + Sync,
    {
        let (value, target) = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    if let Some(permission) = permission {
                        require(tx.conn(), actor, permission, action).await?;
                    }
                    let Audited { value, change } = body(tx).await?;
                    let target = match change {
                        Some(change) => {
                            Some(audit::record(tx.conn(), actor, action, change).await?)
                        }
                        None => None,
                    };
                    Ok::<_, ServiceError>((value, target))
                })
            })
            .await?;
        // After the commit, so nothing is logged for a rollback or for a retried attempt. These are
        // identities only: a row's text stays out of the log.
        match target {
            Some(target) => tracing::info!(%actor, action, %target, "AUDIT: a write was recorded"),
            None => tracing::info!(%actor, action, "a write changed nothing"),
        }
        Ok(value)
    }

    /// Runs `body` in a read-only snapshot once `actor` holds `permission`, so a read of several
    /// queries sees one moment. A refusal is `ServiceError::PermissionDenied` before `body` runs, and
    /// `action` names the function in its log line.
    pub(crate) async fn read<'a, T, F>(
        &'a self,
        actor: &'a Actor,
        action: &'static str,
        permission: &'a PermissionName,
        body: &'a F,
    ) -> Result<T, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, T, ServiceError> + Sync,
    {
        self.db
            .transaction(Isolation::RepeatableRead, |tx| {
                Box::pin(async move {
                    sqlx::raw_sql("SET TRANSACTION READ ONLY")
                        .execute(tx.conn())
                        .await?;
                    require(tx.conn(), actor, permission, action).await?;
                    body(tx).await
                })
            })
            .await
    }

    /// Runs `body` in a read-only snapshot if `actor` holds `permission`; returns `Ok(None)` without
    /// logging when `actor` doesn't. For an optional panel or column a caller shows only to actors
    /// holding the permission, so the permission is checked once in the same snapshot as the read.
    pub(crate) async fn read_if_allowed<'a, T, F>(
        &'a self,
        actor: &'a Actor,
        permission: &'a PermissionName,
        body: &'a F,
    ) -> Result<Option<T>, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, T, ServiceError> + Sync,
    {
        self.db
            .transaction(Isolation::RepeatableRead, |tx| {
                Box::pin(async move {
                    sqlx::raw_sql("SET TRANSACTION READ ONLY")
                        .execute(tx.conn())
                        .await?;
                    if !holds(tx.conn(), actor, permission).await? {
                        return Ok(None);
                    }
                    body(tx).await.map(Some)
                })
            })
            .await
    }

    /// `read` for an actor's own account, which no grant is needed for: a read-only snapshot with no check.
    /// Its callers refuse an actor that isn't a user before they call it.
    pub(crate) async fn read_own<'a, T, F>(&'a self, body: &'a F) -> Result<T, ServiceError>
    where
        T: Send + 'a,
        F: for<'t> Fn(&'t mut Tx<'a>) -> TxFuture<'t, T, ServiceError> + Sync,
    {
        self.db
            .transaction(Isolation::RepeatableRead, |tx| {
                Box::pin(async move {
                    sqlx::raw_sql("SET TRANSACTION READ ONLY")
                        .execute(tx.conn())
                        .await?;
                    body(tx).await
                })
            })
            .await
    }

    /// Whether `actor` holds `permission`, for a caller deciding what to offer. A caller refusing
    /// uses `require`, so the refusal is logged.
    pub(crate) async fn allowed(
        &self,
        actor: &Actor,
        permission: &PermissionName,
    ) -> Result<bool, ServiceError> {
        let mut conn = self.db.pool().acquire().await?;
        holds(&mut conn, actor, permission).await
    }

    /// `require` on a connection of its own, for a check outside `read` and `write`: a second
    /// permission, or work that runs in the core's own transactions.
    pub(crate) async fn require(
        &self,
        actor: &Actor,
        permission: &PermissionName,
        action: &'static str,
    ) -> Result<(), ServiceError> {
        // bounded by the pool's acquire timeout (`DbConfig::acquire_timeout`)
        let mut conn = self.db.pool().acquire().await?;
        require(&mut conn, actor, permission, action).await
    }

    /// Checks `permission` once and returns an [`Authorized`] proof whose `write` method runs
    /// audited transactions for `actor` without repeating the permission query on every item of a
    /// bulk operation.
    pub(crate) async fn authorize<'a>(
        &'a self,
        actor: &'a Actor,
        permission: &PermissionName,
        action: &'static str,
    ) -> Result<Authorized<'a>, ServiceError> {
        self.require(actor, permission, action).await?;
        Ok(Authorized { gate: self, actor })
    }
}

/// Proof that `actor` passed [`Gate::authorize`], letting a bulk write run per-item audited
/// transactions without re-querying `service.permissions` on each item.
pub(crate) struct Authorized<'a> {
    gate: &'a Gate,
    actor: &'a Actor,
}

impl Authorized<'_> {
    pub(crate) async fn write<'b, T, F>(
        &'b self,
        action: &'static str,
        body: &'b F,
    ) -> Result<T, ServiceError>
    where
        T: Send + 'b,
        F: for<'t> Fn(&'t mut Tx<'b>) -> TxFuture<'t, Audited<T>, ServiceError> + Sync,
    {
        self.gate.run(self.actor, action, None, body).await
    }
}

/// The gate's check: refuses `actor` without `permission` with `ServiceError::PermissionDenied`, and
/// logs the refusal at WARN with the actor, the permission and `action`, the service function asking.
/// `Gate::read` and `Gate::write` check through it, and so does a function that needs a second
/// permission, inside their transaction, so every refusal is the same line.
pub(crate) async fn require(
    conn: &mut PgConnection,
    actor: &Actor,
    permission: &PermissionName,
    action: &'static str,
) -> Result<(), ServiceError> {
    if holds(conn, actor, permission).await? {
        return Ok(());
    }
    Err(denied(actor, permission, action))
}

/// The refusal `require` returns, logged: for a check that refuses on more than the grant, such as an
/// export's component naming another export's record.
pub(crate) fn denied(
    actor: impl std::fmt::Display,
    permission: &PermissionName,
    action: &'static str,
) -> ServiceError {
    tracing::warn!(%actor, %permission, action, "permission denied");
    ServiceError::PermissionDenied {
        actor: actor.to_string(),
        permission: permission.clone(),
    }
}

pub(crate) async fn holds(
    conn: &mut PgConnection,
    actor: &Actor,
    name: &PermissionName,
) -> Result<bool, ServiceError> {
    Ok(match actor {
        Actor::User { id, .. } => rows_allow(conn, &Holder::User(*id), name).await?,
        Actor::ApiKey { id, owner, .. } => {
            !is_people_only(name)
                && rows_allow(conn, &Holder::ApiKey(*id), name).await?
                && match owner {
                    Some(owner) => rows_allow(conn, &Holder::User(*owner), name).await?,
                    None => true,
                }
        }
        Actor::Internal { id } => {
            !is_people_only(name)
                && rows_allow_with_class(conn, &Holder::Component(id.clone()), id.class(), name)
                    .await?
        }
    })
}

/// Reads rows through `PermissionPattern::new`, so a row that somehow breaks the rule is an error
/// and not a row to skip: skipping it could skip a deny.
async fn rows_allow(
    conn: &mut PgConnection,
    holder: &Holder,
    name: &PermissionName,
) -> Result<bool, ServiceError> {
    rows_allow_with_class(conn, holder, None, name).await
}

/// `rows_allow` over a component's own rows and its class's (`Component::class`) together, so a deny
/// on either wins over an allow on the other.
async fn rows_allow_with_class(
    conn: &mut PgConnection,
    holder: &Holder,
    class: Option<&str>,
    name: &PermissionName,
) -> Result<bool, ServiceError> {
    let (user, group, api_key, component) = holder.columns();
    let rows = sqlx::query!(
        r#"SELECT major::text AS "major!", minor::text AS "minor!", effect AS "effect: Effect"
           FROM service.permissions
           WHERE user_id = $1
              OR group_id = $2
              OR group_id IN (SELECT group_id FROM service.group_members WHERE user_id = $1)
              OR api_key_id = $3
              OR component = $4
              OR component = $5"#,
        user,
        group,
        api_key,
        component,
        class,
    )
    .fetch_all(conn)
    .await?;
    let grants = rows
        .into_iter()
        .map(|row| Ok((PermissionPattern::new(&row.major, &row.minor)?, row.effect)))
        .collect::<Result<Vec<_>, ServiceError>>()?;
    Ok(allows(&grants, name))
}
