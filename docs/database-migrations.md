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
require a compatible schema with completed maintenance. Only `ace db migrate` can
upgrade it. The setting controls schema changes only. Normal operation can still write data.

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

## Checking an image before rollout

Run `ace db compatibility --json` in each image, including the image you would roll
back to. This command reads no configuration, credentials or database. Save its
output with the immutable image digest, platform and executable path. For a bare
binary record its SHA-256. Recheck that identity when deploying. A tag can move,
and two builds can embed the same migrations but use different SQL at runtime.

The offline document and `schema.compatibility` in a live report are identical.

| Field | Meaning |
| --- | --- |
| `version` | Compatibility format 1. Reject unknown versions and malformed documents. |
| `target` | The last SQL migration this image can apply. Only the migration job uses this field to choose a destination. |
| `checksums` | An object keyed by migration number, starting at 1. Values are the hex SQLx checksums. A build may know more checksums than it can migrate to. |
| `clients` | Each client lists every schema on which it can start and keep reading and writing. The current build lists only its target for every client. |

Compare every checksum through the planned schema across images. A missing client,
missing version or different history rules out that combination. When an old image
predates this command, require its target and immutable migration chain from its
pinned source. Allow exactly that target. Stop if the target is unknown or the command
failed for another reason. Rust planners can call
`ace_core::db::compatibility::Compatibility::for_release` with the JSON bytes
and an optional pinned target. Build the planner from the release chain
containing all the migrations you want to check. Pass absent bytes only for a known legacy build.
This parser cannot change what the running binary accepts.

Use `ace db verify --json --client web` in the candidate image for a live check.
Repeat `--client` for each component in the process. Each `--role` adds its service
to that set and requests permission checks. With neither option ACE checks all
clients. Choose the same set for every restart and include jobs that might start
while the schema changes.

| Process | Clients |
| --- | --- |
| `serve --mode web`, `serve-ai` | `web`, `ai` respectively |
| `serve --mode core` | `core` and, unless disabled, `scheduler` |
| `serve` in combined mode | The core set plus `web` |
| `lambda scheduler` | `scheduler`, checked independently on cold start |
| Collectors, hunts including the hunter, and detection exports | `collectors`, `hunts`, `exports` respectively, including Lambda jobs |
| Direct database commands such as `user`, `root` and `remediation` | `operator` |
| External metrics readers | `reporting`, checked by the release job |

Set `ACE_RS_MIGRATION_MODE=verify` before mixing versions. Auto-migration still
requires the image's own target and can advance the database on restart. No flag
extends a client's list. A successful check covers one snapshot. Stop any process
that cannot use the next schema before changing it, even if it appears healthy.

## Worked upgrade and rollback

Consider the test fixtures for migrations 0118 and 0119. The second adds a nullable
`timing` field to workspace events. These are example builds. Historical images do
not acquire new restart guarantees.

1. The original web image targets 118. Before applying 119, replace it with an
   intermediate image targeting 118 that pins the final checksum of 119 and declares
   `web: [118, 119]`. Keep applied migrations immutable. Test the exact SQL and each
   client exception on a disposable database, including startup after migration,
   both directions of reads and writes, and a fresh restart of the rollback image.
   A multi-step change needs every checksum and explicit approval for each live
   intermediate version. Include checks for any new maintenance work.
2. Pause the old scheduler if it supports only 118. Use the 119 migration image to
   run `ace db migrate --json`. Check grants and verify web with both images. Run the
   119 scheduler only after verifying it separately.
3. Run both web writers. The intermediate writer omits timing. The new reader
   accepts null and the old reader ignores timing. On trouble, verify and restart
   the intermediate image on 119. Leave the database at 119. The original image
   cannot restart there. If no tested image can run, deploy a compatible recovery
   build before resuming traffic. Never run migrations backwards.
4. For a replacement column, keep writing both forms. Backfill old rows in bounded,
   resumable batches by primary key. Reconcile writes made by older processes before
   switching readers. Retire the old form in a later migration only after all old
   readers and writers have stopped and the rollback window has closed.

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
| web | partial | Migration history, workspace metrics ingestion and analytics. |
| scheduler | partial | Migration history and workspace metrics cleanup, including row locks. |
| reporting | complete | Read access to the workspace analytics columns, no access to the linkage table and no writes to events. |
| core, collectors, hunts | partial | Migration history. |

For migration history, ACE checks `USAGE` on `public` and `SELECT` on the
`version`, `checksum` and `success` columns of `public._sqlx_migrations`.
The AI policy requires access to the whole table.

A missing grant, forbidden access, an invalid mapping or an inspection error always
fails verification. With no mappings the command checks only schema compatibility
and maintenance.
Pass `--require-complete` to fail on an empty mapping or any partial
service. In this mode every explicit `--client` needs a corresponding `--role`.
Supply every service you deploy. Exports and operator commands have no role
policy, so check their grants separately.

## Output and recovery

Each live job emits one JSON document on stdout. Send stderr to the operator log.
Version 1 uses these fields. Ignore additional fields and reject unknown versions.

| Field | Meaning |
| --- | --- |
| `version` | The document format, currently 1. |
| `failed_stage` | Null on success. Otherwise the operation to investigate. |
| `client` | First known client that failed schema or policy coverage checks. |
| `client_position` | For an unknown client, the position of its `--client` option, counting from one. |
| `reason` | `unknown_client`, `incompatible_schema`, `unfinished_maintenance`, `missing_role`, `incomplete_policy` or `empty_mapping` for these failures. Otherwise null. |
| `category` | `configuration`, `io`, `timeout` or `database` for an execution error. Otherwise null. |
| `migration` | The version of the SQL migration that failed, when available. |
| `sqlstate` | The PostgreSQL error code when available, for example `55P03` for a lock timeout. |
| `schema` | Null if inspection did not finish. Otherwise the target migration number, state, applied history, pending migrations and maintenance. |
| `schema.compatibility` | The offline declaration for this exact binary, even when the live history is invalid. |
| `schema.applied[]` | Each recorded version, its hex checksum, success flag, expected checksum or null for unknown versions, and issue or null. Issues are `unknown`, `failed`, `checksum` or `gap`. Inspection reads at most one row beyond the last known checksum. |
| `schema.pending[]` | Each version without a successful history row and its embedded hex checksum. |
| `schema.maintenance[]` | Missing or invalid queue sweep indexes, cache parent indexes and the task depth index. PostgreSQL marks the parent valid when every partition index is attached. ACE builds the task index after the backfill finishes. |
| `roles` | An object keyed by service. Each result has `checks`, `coverage`, `missing` and `forbidden`. An empty object indicates that no role results are available. |

Exit 0 means the requested operation succeeded. For `status` this includes `empty`,
`upgrade` and `maintenance`, which still need migration. A valid pinned history beyond the target
reports `ahead`. Migration always rejects it. Verification and startup accept
`ahead` or `upgrade` only if maintenance has finished and every requested client
explicitly supports the applied schema. Invalid history fails all three live
commands. Exit 1 means a check or operation failed. Exit 2 means a usage error before the job ran, with no JSON.

- For `configuration` or `connect`, check the mode and credential source. A connection
  attempt has a 10-second limit. A blocking hostname lookup may take up to
  five more seconds at shutdown. Schema inspection and privilege verification each
  have a 75-second client limit. Ordinary statements have a 60-second limit.
- For `lock`, allow the other migration job to finish and retry. ACE waits up to five
  seconds for the database migration lock. It holds that lock through maintenance.
- For `history`, check the account's access and inspect the versions. An upgrade
  requires an exact prefix of this build's history. For an unknown migration,
  a gap or a changed checksum, stop and investigate the applied history. Never edit applied SQL or tracking rows.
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
- For `compatibility`, compare the requested clients and their supported schemas
  with the last applied version. For `ahead`, use an image that targets the live
  schema for migration and maintenance.
- For `mapping`, check service names, duplicate mappings and role existence.
  For `privileges`, review grant differences or check the inspector's access if the
  query failed. For `coverage`, review services without a complete policy.

Restoring a snapshot can discard later writes. Plan that separately with the
database owner if recovery requires it.
