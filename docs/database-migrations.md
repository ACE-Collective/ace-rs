# Running migrations separately

Run the following commands in the release image with its normal database settings
(`ACE_RS_DATABASE_URL` or `ACE_RS_DATABASE_URL_SECRET`). Use the binary your site builds
with `App::ace_main` in place of `ace`. These commands need no bucket or overlay.

## Fresh installation

1. Create an empty database and a migration account that can create schemas, tables and
   extensions. If that account cannot create roles, have an administrator create the
   `ace_rs_ai` role with `NOLOGIN` before migration 0064 when using the AI API.
2. With the migration account, run `ace db status --json`. Check for `empty` and review
   the pending versions. Then run `ace db migrate --json`. Only continue on success.
3. Grant service access, including the [workspace metrics grants](workspace-metrics.md#rollout).
   A separate inspection account needs CONNECT, USAGE on public, access to the PostgreSQL
   catalogs and SELECT on `public._sqlx_migrations`. It needs no access to analyst rows.
   Every process that checks readiness at startup needs the same inspection rights.
4. Run `ace db verify --json` as the inspector with the role mappings below. Resolve every
   grant failure and review which services still need a manual check.
5. Set `ACE_RS_MIGRATION_MODE=verify` for services and operator commands. Start the
   matching release and check service health.

## Switching an existing installation

With no setting or with `auto`, core, combined mode, `ace user` and
`ace remediation backfill-coverage` still migrate on startup. Local Compose uses this
default. Web-only and AI servers never migrate. In `verify` mode all these entry points
require a ready schema. Only `ace db migrate` can upgrade it. The setting controls schema
changes only. Normal operation can still write data.

Core and combined startup check the bucket settings, cache and listeners before
automatic migration. A later startup failure can still leave committed SQL.
Set `ACE_RS_LOG=warn,ace_core::db::schema=info` to record the previous and
target versions after an automatic upgrade.

Try this in staging first. Inspect with the new image. Stop old writers and take a
recoverable snapshot before applying pending changes. Run the migration separately,
recheck grants and verify before starting the matching services. Give the owner
credential only to the migration job once every implicit caller uses `verify`.

In the AWS module, set `ACE_RS_MIGRATION_MODE` through `core_extra_env` and
`web_extra_env`. Wait until the deployed image supports the setting. Older images
ignore it. Run migrations over a direct PostgreSQL connection or a pooler that
keeps the same session throughout the job.

## Checking permissions

Supply one `--role service=role` per service in the deployment. Use the actual PostgreSQL
role name, including case, without SQL quotes. A role can serve several services.
Each service can appear once.

```sh
ace db verify --json --role ai=ace_ai_login --role web=ace_web \
  --role scheduler=ace_scheduler --role reporting=ace_report \
  --role core=ace_core --role collectors=ace_collect --role hunts=ace_hunts
```

ACE checks required grants through direct and inherited access. For forbidden
reporting grants, ACE also checks each role the reporter can assume with `SET ROLE`.
It reads the catalogs and migration history without changing grants or reading
analyst data. The build defines the policy. When a service gains a database
dependency, update its policy and tests in the same change.

| Service | Coverage | What ACE checks |
| --- | --- | --- |
| ai | complete | The AI API's startup policy checks required schema, table and column privileges and rejects access beyond its allow list, including `MAINTAIN`. |
| web | partial | Workspace metrics ingestion and analytics. |
| scheduler | partial | Workspace metrics cleanup, including row locks. |
| reporting | complete | Read access to the workspace analytics columns, no access to the linkage table and no writes to events. |
| core, collectors, hunts | unchecked | ACE checks that the role exists. These services have no grant policy yet. |

A missing grant, forbidden access, an invalid mapping or an inspection error always
fails verification. With no mappings the command checks only schema readiness.
Pass `--require-complete` to fail on an empty mapping or any partial or unchecked
service. This applies only to the services you list. Supply every service you deploy.

## Output and recovery

Each job emits one JSON document on stdout. Send stderr to the operator log.
Version 1 uses these fields. Ignore additional fields and reject unknown versions.

| Field | Meaning |
| --- | --- |
| `version` | The document format, currently 1. |
| `failed_stage` | Null on success. Otherwise the operation to investigate. |
| `category` | `configuration`, `io`, `timeout` or `database` for an execution error. Otherwise null. |
| `migration` | The version of the SQL migration that failed, when available. |
| `sqlstate` | The PostgreSQL error code when available, for example `55P03` for a lock timeout. |
| `schema` | Null if inspection did not finish. Otherwise the target migration number, state, applied history, pending migrations and maintenance. |
| `schema.applied[]` | Each recorded version, its hex checksum, success flag, expected checksum or null for unknown versions, and issue or null. Issues are `unknown`, `failed`, `checksum` or `gap`. Inspection reads up to the build's target plus one row. |
| `schema.pending[]` | Each version without a successful history row and its embedded hex checksum. |
| `schema.maintenance[]` | Missing or invalid queue sweep indexes, cache parent indexes and the task depth index. PostgreSQL marks the parent valid when every partition index is attached. ACE builds the task index after the backfill finishes. |
| `roles` | An object keyed by service. Each result has `checks`, `coverage`, `missing` and `forbidden`. An empty object indicates that no role results are available. |

Exit 0 means the requested operation succeeded. For `status` this includes `empty`,
`upgrade` and `maintenance`, which still need migration. Only `ready` passes
verification. Invalid history fails all three commands. Exit 1 means a check or
operation failed. Exit 2 means a usage error before the job ran, with no JSON.

- For `configuration` or `connect`, check the mode and credential source. A connection
  attempt has a 10-second limit. A blocking hostname lookup may take up to
  five more seconds at shutdown. Schema inspection and privilege verification each
  have a 75-second client limit. Ordinary statements have a 60-second limit.
- For `lock`, allow the other migration job to finish and retry. ACE waits up to five
  seconds for the database migration lock. It holds that lock through maintenance.
- For `history`, check the account's access and inspect the versions. An upgrade
  requires an exact prefix of this build's history. A database ahead of the image,
  missing a migration in the middle or containing a changed checksum needs a matching
  image or a restored database. Never edit applied SQL or tracking rows.
- For `sql`, fix the cause and rerun the same job. Transactional migrations roll
  back on failure. Migration 0090 commits each batch of comment edits and skips
  finished rows on retry. Concurrent index builds can leave an invalid index.
  For `queue_indexes`, check for a name collision on another table. Under the
  migration lock ACE rebuilds missing or invalid sweep indexes from 0103, 0104,
  0105 and 0107, even if the migration already appears in the history.
- For `cache_indexes`, `task_depth`, `maintenance` or `readiness`, inspect and
  rerun migration to finish pending maintenance. A maintenance statement may
  run for ten minutes. Concurrent index builds wait up to 30 seconds for locks.
  The migration job limits work under the lock to one hour. Restore a snapshot if
  the schema itself was damaged.
- For `mapping`, check service names, duplicate mappings and role existence.
  For `privileges`, review grant differences or check the inspector's access if the
  query failed. For `coverage`, review services without a complete policy.

Reverting an image cannot undo SQL. If the old build requires a different database
version, restore its snapshot before restarting it.
