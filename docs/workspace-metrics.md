# Workspace usage

ACE keeps optional measurements in Postgres. Turning collection off leaves the alert and
preference audit trail intact. The scheduler still expires the measurements already collected.
No GET, background refresh, API decision or automated action counts as an interaction.

## Rollout

1. Deploy the new core first. Startup adds the `workspace_metrics` schema and the scheduler's
   prune permission. An already running older web process can still read and write alerts.
   Web startup checks the exact migration number, so use a web build with the same migrations
   as the core when restarting it.
2. If the web and scheduler roles lack inherited access, apply these grants as the owner
   after migration 0118. Replace the role names with yours. The scheduler needs the grants
   even with collection off. Its `FOR UPDATE` locks require update access to one column.

   ```sql
   GRANT USAGE ON SCHEMA workspace_metrics TO ace_web, ace_scheduler;
   GRANT INSERT, SELECT (dedupe) ON workspace_metrics.events TO ace_web;
   GRANT SELECT, INSERT (token, expires_at), UPDATE (alias, expires_at)
       ON workspace_metrics.linkage TO ace_web;
   GRANT SELECT (id, expires_at), DELETE, UPDATE (expires_at)
       ON workspace_metrics.events TO ace_scheduler;
   GRANT SELECT (token, expires_at), DELETE, UPDATE (expires_at)
       ON workspace_metrics.linkage TO ace_scheduler;
   ```

   Before enabling collection in production, verify a batch in staging under the web role
   and a successful `workspace_metrics_prune` run under the scheduler role. Check that a
   report reader cannot select from `workspace_metrics.linkage`. Missing grants can drop
   batches or leave expired records in place.
3. Upgrade every overlay reader before adding the section. Old readers reject unknown keys.
   Try this first on a test system. Collection defaults to off. Retention defaults to 30 days
   and accepts 1 through 65535 whole days.

   ```yaml
   gui:
     workspace_metrics:
       enabled: true
       retention_days: 30
   ```

4. Restart the web processes. Save a changed workspace preference or confirm a disposition.
   As the database owner, check the counts without displaying individual records.

   ```sql
   SELECT kind, count(*) FROM workspace_metrics.events
   WHERE expires_at > now() GROUP BY kind;
   ```

5. To stop, remove the section and restart the web processes. Keep migration 0118 in a
   rollback build. A binary built for an older schema cannot pass the web startup check.
   Keep the prune task until the tables are empty, or clear both tables as described below.

## What version 1 records

The server records the database time as `timestamptz` (read it in UTC), workspace ID and version,
whether that ID is the site's default, screen, actual renderer ID and version, and event kind.
A workspace can use Classic for a screen. The shared shell uses Classic. For an existing alert,
the server groups its type as manual, mailbox, email, hunt, file or other. Queue class is
default or routed. No queue name, alert title, observable, URL, token or comment text goes
into the events.

| Source | Kind | Meaning |
| --- | --- | --- |
| Browser | `exposure`, `selection`, `review`, `evidence_expansion`, `investigation`, `cancellation` | A client reports an interaction. Treat these as unverified observations. |
| GUI preference save | `preference_change` | A different value committed. Repeating the save has no effect. |
| GUI disposition | `confirmation`, `correction` | One committed decision per alert. A correction replaces a different non-open decision. Outcomes distinguish false positives, reopens and other decisions. |
| GUI disposition | `technical_outcome` | A failed attempt on an alert, classified as denied, owned, conflict or failed. |

Only changing a closed decision to `OPEN` counts as a reopen. Confirming `OPEN` on a new or
already open alert counts as `other_decision`. False positives follow the site's
`disposition_classification` at the time of the decision. Changing it leaves past counts intact.

If access ends between review and confirmation, the GUI still submits the disposition
and keeps its audit record. It logs the number of dropped measurements and leaves the
decision out of the fallback workspace's counts.

A disposition records the number selected and whether the request included a nonblank comment.
All targets of a bulk submission share a review ID. The server accepts an optional random
`review_id` on the confirmation form and otherwise generates one. Browser timing and the
Classic client that sends interactions are separate work in [#183](https://github.com/ACE-Collective/ace-rs/issues/183).

### Interaction requests

`POST /workspace/metrics` accepts JSON from a signed-in browser under the same origin checks as
the GUI's forms. Collection requires `alert:read`. When several workspaces are enabled, append the page's
`?workspace=` ID. The server validates the ID and resolves the renderer. A batch has
one review and screen (`queue`, `preview` or `investigation`), and one alert UUID for lookup
(optional on the queue). Only existing alerts qualify. Generate fresh version 4 UUIDs for reviews
and events. Retry with unchanged event IDs. The limit is 8192 bytes and 32 events.

```json
{
  "version": 1,
  "screen": "queue",
  "review_id": "f6ae78f9-0862-4480-836b-819b3bac66df",
  "events": [{"id": "e3237067-c10c-40ca-9bc3-b48af057bc8d", "kind": "exposure"}]
}
```

An accepted batch returns 204, including repeats and events for missing alerts that the server
ignores. Unknown fields, server outcomes and invalid IDs are rejected. Storage failure or
saturation returns 503. The GUI allows four concurrent metric writes per process and two per
user. It waits up to 300 ms for one batch, including any trial membership check, with a
200 ms database statement timeout. The log
reports `dropped` for the affected batch. A timeout during commit can leave a row, so use the
event ID when retrying. A failed measurement leaves the analyst's result unchanged.

## Access and deletion

Treat the data as sensitive. Restrict the tables to the owner and the service roles above.
The migration grants no public access. The GUI exposes no row reader.
Do not grant report readers access to `workspace_metrics.linkage`. It maps purpose-specific hashes of user and alert UUIDs to random
aliases. Someone with the original IDs and database access can reconstruct the links. Aliases
last until the last related event expires. The server hashes browser IDs with the user UUID to
group a review and ignore repeated event IDs within that user's retained events. Each stored
event also gets a fresh random ID.

Each event expires after the configured number of 24-hour periods at insertion. Changing the
setting affects new events. The scheduler's `workspace_metrics_prune` task uses its own
`workspace_metrics:prune` grant. Every five minutes it deletes at most 5000 expired events and
5000 expired links. Check the task's run counts and backlog if it repeatedly reaches the limit.
Exclude expired rows from queries even when cleanup is behind. After disabling all writers,
the database owner can erase the live measurements immediately.

```sql
TRUNCATE workspace_metrics.events, workspace_metrics.linkage;
```

This leaves the audit log and backups untouched. Apply the site's backup retention policy to
restored copies too.
