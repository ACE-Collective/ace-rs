-- Data health (ace-data-health): what the `data-health` process remembers and measures, and a
-- monitor's signature tuning request, which names what it saw instead of an alert.

-- ace3's monitor requests (`saq/signature_tuning.py`, `request_monitor_tuning`): no alert, a monitor
-- and a reference. They're always live, and one monitor's reference joins an item once.
ALTER TABLE tuning.requests ALTER COLUMN root_id DROP NOT NULL;
ALTER TABLE tuning.requests ADD COLUMN monitor text CHECK (length(monitor) BETWEEN 1 AND 64);
ALTER TABLE tuning.requests ADD COLUMN monitor_reference text
    CHECK (length(monitor_reference) BETWEEN 1 AND 255);
ALTER TABLE tuning.requests ADD CONSTRAINT requests_from_alert_or_monitor CHECK (
    (root_id IS NULL) = (monitor IS NOT NULL) AND (monitor IS NULL) = (monitor_reference IS NULL));
CREATE UNIQUE INDEX requests_once_per_monitor ON tuning.requests (item_id, monitor, monitor_reference)
    WHERE monitor IS NOT NULL;

CREATE SCHEMA data_health;

-- The `data-health` process's own grants: monitor tuning requests (`alert:write`, as an analyst's
-- request needs) and the alerts routes.yaml sends (`alert:create`).
INSERT INTO service.permissions (component, major, minor, effect, created_by)
VALUES ('data_health', 'alert', 'write', 'allow', '{"kind": "internal", "id": "migration"}'),
       ('data_health', 'alert', 'create', 'allow', '{"kind": "internal", "id": "migration"}');

-- Each job's schedule and how its last run went.
CREATE TABLE data_health.jobs (
    job text PRIMARY KEY,
    last_started timestamptz,
    last_finished timestamptz,
    duration_seconds bigint,
    outcome text CHECK (outcome IN ('ok', 'failed')),
    last_ok timestamptz,
    failing_since timestamptz,
    last_failure text,
    -- what the job read the signatures checkout as when it last started
    inputs text
);

-- Whole documents: the latest report, each parser watch's state and each sender feed's memory.
CREATE TABLE data_health.documents (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE data_health.findings (
    id text PRIMARY KEY,
    source_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'open')),
    finding jsonb NOT NULL
);

CREATE TABLE data_health.resolved_findings (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    resolved_at timestamptz NOT NULL,
    finding jsonb NOT NULL
);
CREATE INDEX resolved_findings_by_time ON data_health.resolved_findings (resolved_at);

-- One compact row per full check, for trends.
CREATE TABLE data_health.runs (
    checked_at timestamptz PRIMARY KEY,
    summary jsonb NOT NULL
);

CREATE TABLE data_health.parser_changes (
    id text NOT NULL,
    platform text NOT NULL,
    detected_at timestamptz NOT NULL,
    change jsonb NOT NULL,
    PRIMARY KEY (platform, id, detected_at)
);
CREATE INDEX parser_changes_by_time ON data_health.parser_changes (detected_at);

CREATE TABLE data_health.verifications (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('parser', 'source')),
    -- a source id, or `<platform>/<parser>`
    target text NOT NULL CHECK (length(target) BETWEEN 1 AND 300),
    status text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    requested_by text,
    requested_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    result jsonb,
    error text
);
-- asking again for a target that has one queued or running gets that one back
CREATE UNIQUE INDEX verifications_one_open ON data_health.verifications (kind, target)
    WHERE status IN ('queued', 'running');
CREATE INDEX verifications_queue ON data_health.verifications (requested_at) WHERE status = 'queued';

-- What has been sent for a problem, by a route or an analyst: a hunt's tuning request or an alert.
CREATE TABLE data_health.sent (
    key text PRIMARY KEY,
    sent_at timestamptz NOT NULL DEFAULT now(),
    detail jsonb NOT NULL
);

-- Telemetry: every measurement of every source's fields.
CREATE TABLE data_health.sources (
    source_id text PRIMARY KEY,
    backend text NOT NULL,
    kind text NOT NULL,
    scope jsonb NOT NULL DEFAULT '{}',
    query_scope text,
    doc_path text,
    context text,
    meta jsonb NOT NULL DEFAULT '{}',
    in_docs boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE data_health.profiles (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id text NOT NULL REFERENCES data_health.sources ON DELETE CASCADE,
    origin text NOT NULL CHECK (origin IN ('doc', 'check')),
    taken_at timestamptz NOT NULL,
    window_start timestamptz,
    window_end timestamptz,
    sample_count bigint NOT NULL,
    query text,
    UNIQUE (source_id, origin, taken_at)
);
CREATE INDEX profiles_by_source ON data_health.profiles (source_id, taken_at);
CREATE INDEX profiles_by_time ON data_health.profiles (origin, taken_at);

CREATE TABLE data_health.fields (
    profile_id bigint NOT NULL REFERENCES data_health.profiles ON DELETE CASCADE,
    name text NOT NULL,
    populated double precision NOT NULL,
    distinct_count bigint,
    shape text,
    detail jsonb,
    PRIMARY KEY (profile_id, name)
);
CREATE INDEX fields_by_name ON data_health.fields (lower(name));

CREATE TABLE data_health.field_notes (
    source_id text NOT NULL REFERENCES data_health.sources ON DELETE CASCADE,
    name text NOT NULL,
    purpose text NOT NULL,
    PRIMARY KEY (source_id, name)
);

CREATE TABLE data_health.field_uses (
    source_id text NOT NULL REFERENCES data_health.sources ON DELETE CASCADE,
    name text NOT NULL,
    hunt text NOT NULL,
    uuid text,
    role text NOT NULL DEFAULT '',
    origin text NOT NULL,
    PRIMARY KEY (source_id, name, hunt)
);
CREATE INDEX field_uses_by_name ON data_health.field_uses (lower(name));

-- The AI investigation API reads the telemetry and the last report (migration 0064's role).
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ace_rs_ai') THEN
        RETURN;
    END IF;
    GRANT USAGE ON SCHEMA data_health TO ace_rs_ai;
    GRANT SELECT ON
        data_health.documents, data_health.sources, data_health.profiles, data_health.fields,
        data_health.field_notes, data_health.field_uses
        TO ace_rs_ai;
END
$$;
