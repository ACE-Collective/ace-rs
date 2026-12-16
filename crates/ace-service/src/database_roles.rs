//! Service policies for release verification. Only the service-to-role mapping
//! comes from the operator. A service may share a role with another service.

use std::collections::BTreeMap;

use ace_core::{Db, DbError};
use serde::Serialize;

use crate::ai::role;

#[derive(Serialize)]
pub struct Check {
    pub coverage: &'static str,
    checks: &'static [&'static str],
    missing: Vec<String>,
    forbidden: Vec<String>,
}

impl Check {
    pub fn passed(&self) -> bool {
        self.missing.is_empty() && self.forbidden.is_empty()
    }
}

const REPORT_COLUMNS: &[&str] = &[
    "analyst",
    "review_id",
    "recorded_at",
    "expires_at",
    "alert",
    "alert_type",
    "queue_class",
    "workspace",
    "workspace_version",
    "is_default",
    "screen",
    "renderer",
    "renderer_version",
    "kind",
    "outcome",
    "bulk_count",
    "has_comment",
    "timing",
];

#[derive(Serialize)]
struct Grant<'a> {
    service: &'a str,
    privilege: &'a str,
    schema_name: &'a str,
    relation: &'a str,
    column_name: &'a str,
    forbidden: bool,
}

fn history_policy<'a>(service: &'a str, rules: &mut Vec<Grant<'a>>) {
    rules.push(Grant {
        service,
        schema_name: "public",
        privilege: "USAGE",
        relation: "",
        column_name: "",
        forbidden: false,
    });
    for column_name in ["version", "checksum", "success"] {
        rules.push(Grant {
            service,
            schema_name: "public",
            privilege: "SELECT",
            relation: "_sqlx_migrations",
            column_name,
            forbidden: false,
        });
    }
}

fn metrics_policy<'a>(service: &'a str, rules: &mut Vec<Grant<'a>>) {
    let mut require = |privilege, relation, columns: &[&'a str]| {
        for &column_name in columns {
            rules.push(Grant {
                service,
                schema_name: "workspace_metrics",
                privilege,
                relation,
                column_name,
                forbidden: false,
            });
        }
    };
    // An empty column name means the whole table. Reporters must also lack
    // grants on individual columns, including grants inherited from a group.
    require("USAGE", "", &[""]);
    match service {
        "web" => {
            require("SELECT", "events", REPORT_COLUMNS);
            require("SELECT", "events", &["dedupe"]);
            require("INSERT", "events", &[""]);
            require("SELECT", "linkage", &[""]);
            require("INSERT", "linkage", &["token", "expires_at"]);
            require("UPDATE", "linkage", &["alias", "expires_at"]);
        }
        "scheduler" => {
            require("SELECT", "events", &["id", "expires_at"]);
            require("SELECT", "linkage", &["token", "expires_at"]);
            for relation in ["events", "linkage"] {
                require("DELETE", relation, &[""]);
                require("UPDATE", relation, &["expires_at"]);
            }
        }
        "reporting" => {
            require("SELECT", "events", REPORT_COLUMNS);
            for relation in ["events", "linkage"] {
                for privilege in [
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "TRUNCATE",
                    "REFERENCES",
                    "TRIGGER",
                    "MAINTAIN",
                ] {
                    if relation != "events" || privilege != "SELECT" {
                        rules.push(Grant {
                            service,
                            schema_name: "workspace_metrics",
                            privilege,
                            relation,
                            column_name: "",
                            forbidden: true,
                        });
                    }
                }
            }
        }
        _ => {}
    }
}

/// None means an unknown service or role. Check history and metrics
/// privileges for all mapped logins in one query.
pub async fn verify(
    db: &Db,
    roles: &BTreeMap<String, String>,
) -> Result<Option<BTreeMap<String, Check>>, DbError> {
    let mut checks = BTreeMap::new();
    let mut rules = Vec::new();
    for service in roles.keys() {
        let (coverage, policies): (_, &'static [&str]) = match service.as_str() {
            "ai" => ("complete", &["ai"]),
            "web" | "scheduler" => ("partial", &["workspace_metrics", "migration_history"]),
            "reporting" => ("complete", &["workspace_metrics"]),
            "core" | "collectors" | "hunts" => ("partial", &["migration_history"]),
            _ => return Ok(None),
        };
        if policies.contains(&"migration_history") {
            history_policy(service, &mut rules);
        }
        if policies.contains(&"workspace_metrics") {
            metrics_policy(service, &mut rules);
        }
        checks.insert(
            service.clone(),
            Check {
                coverage,
                checks: policies,
                missing: vec![],
                forbidden: vec![],
            },
        );
    }
    // Join on catalog OIDs. The inspector need not have USAGE on any data schema.
    // A reporter can SET ROLE even when a grant is not inherited. Required
    // grants must be available without switching roles.
    let rows = sqlx::query!(
        r#"WITH rules AS (
            SELECT * FROM jsonb_to_recordset($2) AS g(service text, privilege text, schema_name text,
                relation text, column_name text, forbidden bool)
         )
         SELECT m.key AS "service!", r.oid IS NOT NULL AS "known!",
                g.privilege || ' on ' || g.schema_name ||
                  CASE WHEN g.relation = '' THEN '' ELSE '.' || g.relation END ||
                  CASE WHEN g.column_name = '' THEN '' ELSE '.' || g.column_name END AS grant_name,
                g.forbidden,
                CASE WHEN r.oid IS NULL THEN NULL
                     WHEN g.service IS NULL THEN true
                     WHEN g.relation = '' THEN has_schema_privilege(r.oid,n.oid,g.privilege)
                     WHEN g.column_name <> '' THEN has_column_privilege(r.oid,c.oid,g.column_name,g.privilege)
                     WHEN g.forbidden THEN (
                        SELECT bool_or(CASE WHEN g.privilege IN ('SELECT','INSERT','UPDATE','REFERENCES')
                            THEN has_any_column_privilege(candidate.oid,c.oid,g.privilege)
                            ELSE has_table_privilege(candidate.oid,c.oid,g.privilege) END)
                        FROM pg_catalog.pg_roles candidate
                        WHERE candidate.oid=r.oid OR pg_has_role(r.oid,candidate.oid,'SET')
                     )
                     ELSE has_table_privilege(r.oid,c.oid,g.privilege) END AS held
         FROM jsonb_each_text($1) m
         LEFT JOIN pg_catalog.pg_roles r ON r.rolname::text=m.value
         LEFT JOIN rules g ON g.service=m.key
         LEFT JOIN pg_catalog.pg_namespace n ON n.nspname=g.schema_name
         LEFT JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname=g.relation
         ORDER BY 1,3"#,
        sqlx::types::Json(roles) as _, sqlx::types::Json(rules) as _,
    ).fetch_all(db.pool()).await?;
    for row in rows {
        if !row.known {
            return Ok(None);
        }
        let held = row
            .held
            .ok_or_else(|| DbError::Decode("database policy object missing".into()))?;
        if let (Some(grant), Some(forbidden), Some(check)) =
            (row.grant_name, row.forbidden, checks.get_mut(&row.service))
            && held == forbidden
        {
            if forbidden {
                check.forbidden.push(grant);
            } else {
                check.missing.push(grant);
            }
        }
    }
    if let (Some(login), Some(check)) = (roles.get("ai"), checks.get_mut("ai")) {
        let privileges = role::role_privileges_of(db, login).await?;
        check.missing = privileges.missing();
        check.forbidden = privileges.beyond();
    }
    Ok(Some(checks))
}
