# Workspace usage

ACE keeps optional measurements in Postgres. Turning collection off leaves the alert and
preference audit trail intact. The scheduler still expires the measurements already collected.
No GET, background refresh, API decision or automated action counts as an interaction.

## Rollout

1. Apply [the database migrations](database-migrations.md) first. With automatic migration
   enabled, core startup adds the `workspace_metrics` schema and the scheduler's prune
   permission. An already running older web process can still read and write alerts.
   Web checks migration history and maintenance on startup. Check the web image's
   [compatibility declaration](database-migrations.md#checking-an-image-before-rollout)
   before restarting it. Verify the scheduler separately.
2. If the web and scheduler roles lack inherited access, apply these grants as the owner
   after migration 0118. Migration 0119 adds a nullable timing column. Replace the role names
   with yours. The scheduler needs the grants even with collection off. Its `FOR UPDATE` locks
   require update access to one column.

   ```sql
   GRANT USAGE ON SCHEMA public, workspace_metrics TO ace_web, ace_scheduler;
   GRANT SELECT (version, checksum, success) ON public._sqlx_migrations TO ace_web, ace_scheduler;
   GRANT INSERT, SELECT (dedupe) ON workspace_metrics.events TO ace_web;
   -- Workspace Analytics also needs the following columns.
   GRANT SELECT (analyst, review_id, recorded_at, expires_at, alert, alert_type,
       queue_class, workspace, workspace_version, is_default, screen, renderer,
       renderer_version, kind, outcome, bulk_count, has_comment, timing)
       ON workspace_metrics.events TO ace_web;
   GRANT SELECT, INSERT (token, expires_at), UPDATE (alias, expires_at)
       ON workspace_metrics.linkage TO ace_web;
   GRANT SELECT (id, expires_at), DELETE, UPDATE (expires_at)
       ON workspace_metrics.events TO ace_scheduler;
   GRANT SELECT (token, expires_at), DELETE, UPDATE (expires_at)
       ON workspace_metrics.linkage TO ace_scheduler;
   ```

   Run `ace db verify --json --role web=ace_web --role scheduler=ace_scheduler`
   with your role names. Include `--role reporting=ace_report` for a separate report
   reader. Grant that role schema usage and SELECT on the Workspace Analytics
   columns above. Keep linkage private and grant no writes on events.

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

5. To stop, remove the section and restart the web processes. Keep both migrations in a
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
decision out of the fallback workspace's counts. The same applies to confirmations from
an older Workbench, Triage, Casefile, Recognition or Pulse page after a version change.

A disposition records the number selected and whether the request included a nonblank comment.
All targets of a bulk submission share a review ID. The server accepts an optional random
`review_id` on the confirmation form and otherwise generates one. With collection enabled,
Classic sends that ID with the decision. ACE attributes the outcome to the workspace on the
form even if another tab changed the saved default. Without JavaScript the decision still counts, but has no reading time.

### Interaction requests

`POST /workspace/metrics` accepts JSON from a signed-in browser under the same origin checks as
the GUI's forms. Collection requires `alert:read`. When several workspaces are enabled, append the page's
`?workspace=` ID. Classic omits `workspace_version` so older servers can still read its batches.
Workbench adds `"workspace_version": 3` to the Classic example below. Triage and Casefile add
`"workspace_version": 1`. Recognition adds
`"workspace_version": 2`, including on its Classic investigation. Pulse adds
`"workspace_version": 1`, including on its Classic preview and investigation. The protocol `version`
stays at 1. The server returns 400 for a trial if the page omits its version or
sends a version that differs from the registry.

The server validates the ID and resolves the renderer. A batch has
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

## How Classic measures a review

The browser starts the clock on the first visible, focused frame with the selected evidence.
The queue's refresh and the investigation's live updates start nothing. A decision directly
from the queue starts at the review dialog. It has no time to first evidence and stays out of
the timed sample. A bulk decision has one review ID for all targets.

An interaction can include a `timing` object. Its sequence number (`seq`) starts at one.
The phase is `start`, `checkpoint`, `switch`, `error`, `abandon` or `submit`. Only a server
confirmation or correction proves that a submission succeeded. Durations use the browser's
monotonic performance clock. Each interval covers the time since the previous event in
that review. Sum the intervals by renderer and version to attribute time across a switch.

| Field | What the browser counts in milliseconds |
| --- | --- |
| `first_ms` | Preview request or investigation navigation until first visible evidence, once per review. It can include a delay before the tab first gets focus. |
| `hidden_ms` | The tab was hidden or lacked focus. This takes precedence over waiting. |
| `wait_ms` | The analyst requested more evidence or switched screens and the next view had yet to arrive. Passive updates never pause the clock. |
| `active_ms` | Focused reading within 60 seconds of opening evidence or interacting by keyboard, pointer, wheel, touch or input. |
| `idle_ms` | Remaining time, including time after the preview closes. Returning to a tab alone does not restart active reading. |

Reading for longer than 60 seconds without input undercounts effort. Typing a comment counts.
The browser stops timing at submission, before server processing. A failed request remains
incomplete unless the analyst retries the same individual alert. Reviewing a new set of
targets after a partial bulk submission starts a fresh review. Cancelling
the dialog leaves an individual review open. Selecting another alert or following a link away
abandons it. Reloading or closing the tab can leave an incomplete review.

For a same-tab link to the same alert, a submission or a switch, the departing page
passes the review ID, sequence, alert ID, destination path, switch target and departure time
through session storage. The next instrumented page removes the entry and accepts it for
up to one minute. The entry can remain until tab close if the destination never loads.
Blocking storage can split one review across pages. No handoff adds anything to the URL.

## Collect a Classic baseline before enabling a trial

1. Keep Classic as the only enabled workspace. Complete the rollout above, then record the
   build, renderer version, retention period and a UTC start and stop within retention.
2. Walk a synthetic alert through preview, investigation, cancel and confirm with a comment.
   Verify a single review ID, one cancellation and one confirmed outcome. Check a partial
   bulk failure and a background tab. Run `node --test tests/e2e/review.test.cjs` to check
   exact intervals against a fake clock.
3. Before expiry, run the query as an authorized operator with the window you recorded.
   It includes the start and excludes the stop. Keep its output with the rollout record.

   ```sh
   psql -X -v ON_ERROR_STOP=1 -v start=2026-12-01T00:00:00Z \
     -v stop=2026-12-08T00:00:00Z -f tools/classic-review.sql
   ```

4. Record the sample size, median and range of active time for `classic false positive`
   by alert type and queue class. Keep the other cohorts as exclusions. Record the affected
   and failed target counts separately from reviews. A replay can add technical errors
   without another successful target. API and automated decisions never enter the table.
5. Record incomplete and abandoned reviews, missing sequence numbers, decisions missing a
   submit event and the server's logged `dropped` counts. These overlap. Do not add them
   together. The window can cut through a review. On exit, a browser can lose everything
   since the last delivered batch, including a final submission, or an entire session.
   A sequence gap cannot detect a missing tail or a session that never arrived.
6. Check for unexplained loss before enabling an alternative. Repeat with the same case mix
   and window length. Keep mixed reviews separate. The query reports the workspace that
   committed the decision. A shorter active time alone says nothing about correctness.

## Try Workbench

1. Record the [Classic baseline](#collect-a-classic-baseline-before-enabling-a-trial)
   first. Create a group for the trial in Administration and add the analysts who
   will take part. Keep their existing alert permissions.
2. Under `gui` in your overlay, add `workspaces` alongside `workspace_metrics`.
   If `workspaces` already exists, append `workbench` to `enabled` and add its
   entry under `trials`. Keep the other entries. Replace `Testers` with the group
   name and restart the web processes. Workbench is off by default. Enabling it
   leaves your default workspace unchanged.

   ```yaml
   workspaces:
     enabled: [workbench]
     trials:
       workbench: {stage: experimental, groups: [Testers]}
   ```

3. Open a filtered queue and choose Workspace > Workbench. Select a title to
   preview the alert or press `j` and `k` to move. Press `Enter` to open an
   investigation. Press `f` to review a false positive for the previewed alert alone.
   To review the checked rows, open Actions on ticked alerts. Check the targets
   and comment before confirming. If the alert changes or leaves the queue, copy
   your draft and select a row to start a fresh review.
4. In Workbench, each alert has a tab. Open a result, then select
   Queue to return to the filtered page and cursor. The browser tab keeps the
   URLs, alert IDs and scroll positions in session storage under your username.
   Switching tabs loads fresh evidence. Save edits before switching.
5. Open Related evidence to compare the alert with the last queue page. A
   shared value links to the other alert. It leaves the queue checkboxes and
   analyst-created events alone. Only the active alert page receives live updates.
6. Compare the same case mix and time window in Workspace Analytics. To end the
   trial, remove the Workbench entries from `enabled` and `trials`, then restart
   the web processes. A saved Workbench choice falls back to Classic.

## Try Triage

1. Record the [Classic baseline](#collect-a-classic-baseline-before-enabling-a-trial).
   Add `triage` to `gui.workspaces.enabled` and set its trial group in the site overlay.
   Keep other entries, replace `Testers` with an existing group and restart the web
   processes. The trial is off by default.

   ```yaml
   workspaces:
     enabled: [triage]
     trials:
       triage: {stage: experimental, groups: [Testers]}
   ```

2. Choose Workspace > Triage and open a saved view. Press `j` or `k` to read the
   next or previous alert. Press `f` to review the current alert as a false positive.
   Type an optional comment, check the ID and confirm or cancel. Only confirmation
   saves the decision. Use **Actions on ticked alerts** to act on checked rows instead.
3. Press `Enter` on the selected title to investigate. Choose a result to inspect it
   beside a snapshot of the tree. Return to the alert for live changes. Choose Queue
   to restore the filter, current row and scroll position. The browser keeps these
   in session storage for this tab and user. Save drafts before navigating.
4. With measurements on, run the [baseline query](#collect-a-classic-baseline-before-enabling-a-trial)
   for the trial window. For each alert type, queue class and version, divide the
   `triage reading pane` count by the sum of that count and `triage investigation`.
   Report both counts. If the sum is zero there is no estimate. These are completed
   single-alert reviews that began with a visible preview. A recorded investigation
   includes a result or observable opened from that preview, even when the analyst
   returns via Queue to confirm the same alert. The comparison excludes retries,
   corrections, errors, mixed workspaces, bulk actions and incomplete measurements.
   A lost browser session or a decision outside the window can split a review.
5. To end the trial, remove both entries and restart the web processes. The stable
   workspace takes over for analysts whose saved choice is no longer available.

## Try Casefile

1. Add `casefile` under `gui.workspaces` in the site overlay. Keep existing entries.
   Replace `Testers` with the trial group and restart the web servers. Casefile is off by default.

   ```yaml
   workspaces:
     enabled: [casefile]
     trials:
       casefile: {stage: experimental, groups: [Testers]}
   ```

2. Choose Workspace > Casefile. Each facet link replaces that filter and keeps
   the others. The sidebar suggests up to eight values per filter. Queue names,
   owners and tags come from the current page. Counts cover all matching pages.
   One batch counts up to twelve links per refresh. You can still follow a link
   marked Unavailable when the batch reaches its limit or a count fails.
3. Use the arrow beside an alert to expand it. Select Investigate to read the report.
   Select a module result to open it under the tree entry. Choose Decision to reach
   the review controls below the report on a narrow screen. Check the target and
   optional comment before confirming. Choose Queue to return to the expanded row.
4. With measurements enabled, run the [baseline query](#collect-a-classic-baseline-before-enabling-a-trial).
   The `casefile expansion` group counts single-alert decisions made in the queue
   after a preview. The `casefile investigation` group counts reviews that opened
   an investigation, even when the analyst returned via Queue to confirm.
   Neither group includes corrections, errors or incomplete measurements.
5. To end the trial, remove both Casefile entries and restart the web servers.

## Try Recognition

1. Record the [Classic baseline](#collect-a-classic-baseline-before-enabling-a-trial)
   and create a trial group. Add `recognition` under `gui.workspaces` in the overlay.
   Preserve existing entries, replace `Testers` with the group name and restart the web
   processes. Recognition is off by default.

   ```yaml
   workspaces:
     enabled: [recognition]
     trials:
       recognition: {stage: experimental, groups: [Testers]}
   ```

2. Choose Workspace > Recognition. Each group compares the same rule, definition
   version and anchor fields over the 30 days before the alert fired. A common
   observable or a similar alert alone cannot establish a match. Check the current
   detections and warnings above the comparison before using a prior decision.
   The Matches and Changes views can overlap. Missing history includes incomplete
   indexing, unavailable reads, insufficient evidence and a complete period with
   no prior activity. These views narrow only the current page.
3. Press `j` or `k` to move, `Enter` to investigate or `f` to open a false-positive
   review. Recognition handles one alert at a time. If evidence changes, cancel
   the pending confirmation and review the update. Only confirmation saves a decision.
4. To leave an explanation for later matches, choose a false positive and check
   **Pin this comment**. Confirm the listed fields, add a comment and choose 7 or
   30 days. The option requires complete evidence without warnings. The most
   recent eligible pin appears on exact matches within the comparison period.
   Review each alert independently. A changed definition, field or decision,
   mixed outcomes or a warning hides the pin. Editing or deleting the original
   comment also hides it. Choose **Revoke pin** on your explanation to withdraw
   it and keep the original comment in history.
5. With metrics enabled, a preview `exposure` can carry a `history` value of
   `complete`, `incomplete` or `unavailable`. The server records it as
   `history_complete`, `history_incomplete` or `history_unavailable` in `outcome`.
   This records what the browser displayed, without any comparison values or comments.
6. To end the trial, remove `recognition` from `enabled` and `trials`, restart
   the web processes and check that saved links open in the stable workspace.

## Try Pulse

1. Enable Pulse for a test group in the site overlay and restart the web servers.
   If you already run other trials, keep their entries and add Pulse to the list.

   ```yaml
   gui:
     workspaces:
       enabled: [pulse]
       trials:
         pulse: {stage: experimental, groups: [Testers]}
   ```

2. Choose Workspace > Pulse on a filtered queue. The chart covers this page
   only. It orders events in UTC and labels fallback times. Each preset ends
   at the latest event on this page. Drag across the plot or use Dates to
   narrow the list. Clear the interval to restore the page.
3. Check up to 32 alerts and choose Combine. The sequence includes arrivals
   and up to eight visible detections per alert. Follow a source link to
   investigate. Review one alert at a time and confirm any disposition.
4. Pin findings and open Handoff. The tab keeps only pin references for this
   login. Leaving the page discards handoff notes. Copy handoff checks read
   access again and writes plain text with source links to the clipboard.
   Share it only with authorized recipients. The review metrics exclude
   handoff notes and findings.

## Workspace Analytics

Open Administration > Workspace Analytics with both `admin:read` and `monitoring:read`.
The page shows no results when collection is off. A short retention period can leave
no complete week available. The report offers up to twelve complete UTC weeks,
Monday through Sunday, newest first. A request reads one week. ACE refuses a week above
50,000 events instead of publishing a partial sample. Two reports can run at once per
web process, one per reader. The event query has a three-second statement timeout.

A row groups a workspace ID and version, site default status at the time, alert type,
queue class and kind of work. A bulk action counts as one review even if some targets
fail. Different types or classes in one review show as mixed. Unknown means the events
do not say. Shared pages such as events do not count as workspace use. The report
keeps saved preferences from the shared navigation in separate rows.

### Reading the numbers

- A review groups one analyst's events with the same review ID inside the week. Its
  first confirmation or correction determines the workspace and day. Without a commit
  the last observed interaction determines them. A retry with the same ID adds no
  completion. The week boundary can split a session.
- Daily and weekly active analysts are distinct within each row. A return means activity
  on at least two days in that row. Choices count changed, saved defaults. Analysts can
  appear in several rows. Do not add their counts.
- Completed share divides a row's completions by published completions with the same
  alert type, queue class and kind of work. Compare versions within that case mix.
  Analysts choose their workspaces, so a difference can reflect selection bias.
- Investigation and error rates divide by all reviews in the row. Each review counts
  once if it has an investigation event or, for errors, a browser error or failed
  server attempt. Comments, corrections and reopens divide by completed reviews.
  A bulk review qualifies if any committed target qualifies. A correction or reopen
  warrants review. It does not establish that the first decision was wrong.
- Mixed reviews span workspace or renderer IDs or versions. The page shows the five
  most common workspace changes between consecutive sequence numbers. A review counts
  once per direction. A switch away and back still makes the review mixed.
- Timed reviews require one committed single target, one workspace and renderer
  version, a start with first evidence, consecutive intervals and a final submit.
  Corrections, errors, abandonment, repeated starts or submits, and mismatched targets
  exclude the review. The median and 90th percentile interpolate between sorted sums
  of active milliseconds for confirmed false positives. Median first evidence,
  median additional wait and reviews per active hour use all timed reviews.
  The hourly rate divides their count by their total active hours. Zero hours give
  no rate. Idle, hidden and waiting time never count as work.
- An abandoned review has an explicit abandonment and no commit. Other uncommitted
  reviews are incomplete. Missing sessions and missing submits count commits without
  any interval or without a submit, respectively. Sequence gaps count reviews whose
  intervals skip or repeat a sequence number. Exclusions count completions outside
  the timed sample. These measures overlap. The report cannot see an event that never
  arrived. Check the web logs for `dropped` and the browser console for delivery errors.

### Privacy

The report publishes only groups of at least five distinct analysts. A dash means a
protected or unavailable value. A breakdown needs five analysts in each nonempty part,
including the remainder. For instance, if just one analyst abandoned a review, that
row withholds the complete, abandoned and incomplete counts together. Shares omit
withheld completions. Daily counts and returns require at least five analysts for
each combination of active days that occurred. The report checks errors, mixed
reviews and sequence gaps together within each status and timing group.
Changing the filters selects from the same published rows and
cannot change any count, percentile or denominator.

The report excludes expired records even before cleanup. It also excludes records set
to expire before the start of the selected week plus the configured retention period,
so a week does not shrink as it ages. Changing retention can change what qualifies.
The threshold reduces disclosure by subtraction. It cannot prevent identification by
someone who already knows the team's assignments.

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
