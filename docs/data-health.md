# Data health

Are the sources our hunts read still delivering the fields the hunts use, and did a parser change
alter one of those fields. ace3 runs this as the `data_health` service; ace-rs runs it as
`ace data-health`, with its pages under **Signatures → Data Health** and **Signatures → Telemetry**.

## Who owns what

| Owner | What |
|---|---|
| ace-rs | How it works: expectations, sampling, judging and scoring, the finding lifecycle, parser diffs and hunt impact, sender health, routing, the telemetry store, pages and APIs (`ace-data-health`, `ace_service::data_health`, `ace_app::data_health`). No backend, query language or vendor. |
| The site's workspace | Where the data is: a `DataBackend` per query backend, a `SignatureReader` for its hunt languages, `ParserProvider`s and a `SenderBackend`, given to `ace_app::App::data_health`. |
| The signatures repository | What is expected: hunts, field docs, `analyst_data/data_health/health_rules.yaml` and `senders.yaml`, and optionally `routes.yaml` and `suppressions.yaml`. |

## Jobs

| Job | Default | What it does |
|---|---|---|
| `parsers:<platform>` | every 60 min | One parser watch per provider: a watched parser that changed is replayed (old against new) and each hunt using a changed field is graded by role. |
| `check` | every 180 min, or 30 min after the last one once the checkout changed | Every source is sampled and judged; findings open, escalate and resolve. |
| verifications | within seconds | An analyst's **Verify impact** or **Re-check now**. |

`ace data-health --once` runs every job once and exits.

## Configuration

The overlay's `data_health:` section:

```yaml
data_health:
  signatures: /signatures
  track_severity: warning     # the least severe finding tracked: critical, warning or info
  # reminder_hours: 24
  # check_interval_minutes: 180
  # check_on_change_minutes: 30
  # parsers_interval_minutes: 60
  # pins_per_run: 15
  # disabled_parsers: [<platform>]
  plugins: {}                 # the site factory's settings, such as credentials files
```

The process needs the database and bucket `ace hunter` needs (it uses the `hunts` schema client),
and holds `alert:write` and `alert:create` as the component `data_health` for the routes below.

## Routes and suppressions

`analyst_data/data_health/routes.yaml` picks where each open problem goes, by who can fix it. The
first match wins; with no file, or no match, a problem stays on the page.

```yaml
routes:
  - match: {kind: parser_change, role: [match, observable]}
    to: tuning_queue            # a monitor's tuning request for each hunt the change breaks
  - match: {rule: hunt_field_missing, severity: [critical, warning]}
    for: 2 runs
    to: tuning_queue
  - match: {rule: no_data, severity: critical}
    for: 2h
    to: {alert: {queue: data_health}}
    repeat: 24h
  - to: dashboard
```

`match` takes `kind` (`finding` or `parser_change`), `rule`, `severity`, `role` and `source`.

A finding is sent once; if it resolves and comes back, it is sent again. A parser change is offered
to its route for a week, so a delivery that failed is tried on the next watch.

`suppressions.yaml` silences a source's rule until a date. The date is required; once it passes, the
suppression becomes a finding until it is removed or renewed. The page's **Silence** button shows the
YAML to add.

```yaml
suppressions:
  - {source: "<source id>", rule: no_data, until: "2027-01-31", reason: maintenance, ticket: CHG123}
```

## Tuning requests

Only problems a hunt edit can fix are sent: a parser change that alters a field the hunt uses, or a
`hunt_field_missing`, `hunt_field_format_changed` or `hunt_field_population_drop` finding. They are
monitor requests (no alert), as ace3's `request_monitor_tuning`: the reference names the problem, so
sending it twice adds nothing.

## APIs

- Pages: Signatures → Data Health (`/signatures/data-health`) and Telemetry
  (`/signatures/telemetry`), `signature:read`; their scripts call JSON routes under each page's
  `api/` with the session cookie.
- API clients: `/api/data-health/v1/...` (`signature:read`; tuning requests need `alert:write`).
- AI investigation API: `/api/ai/v1/integrations/data_health/telemetry/{sources,source,field-history,fields}`
  (`ai:data_health`).

## What differs from ace3

- State is in Postgres (schema `data_health`), not JSON files and SQLite.
- The engine runs in the process; ace3 shells out to the signatures repository's `data_health.py`.
  The CLI there still works for local runs and writes the docs.
- Routes and suppressions as code are new.
- Teams cards are not sent.
