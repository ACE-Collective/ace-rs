CREATE SCHEMA workspace_metrics;

-- Keep the lookup tokens out of the table used for reports. A token is a
-- purpose-specific digest of a UUID. Only the database owner needs it.
CREATE TABLE workspace_metrics.linkage (
    token bytea PRIMARY KEY,
    alias uuid NOT NULL DEFAULT gen_random_uuid(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX workspace_link_expiry ON workspace_metrics.linkage (expires_at);

CREATE TABLE workspace_metrics.events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dedupe bytea NOT NULL UNIQUE,
    version smallint NOT NULL CHECK (version = 1),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    analyst uuid NOT NULL,
    review_id uuid NOT NULL,
    alert uuid,
    alert_type text,
    queue_class text,
    workspace text NOT NULL,
    workspace_version bigint NOT NULL,
    is_default boolean NOT NULL,
    screen text NOT NULL,
    renderer text NOT NULL,
    renderer_version bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN (
        'exposure', 'selection', 'preference_change', 'review', 'evidence_expansion',
        'investigation', 'confirmation', 'cancellation', 'correction', 'technical_outcome'
    )),
    outcome text,
    bulk_count integer,
    has_comment boolean
);
CREATE INDEX workspace_event_expiry ON workspace_metrics.events (expires_at);
REVOKE ALL ON SCHEMA workspace_metrics FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA workspace_metrics FROM PUBLIC;

INSERT INTO service.permissions (component, major, minor, effect, created_by)
VALUES ('scheduler:workspace_metrics_prune', 'workspace_metrics', 'prune', 'allow',
        '{"kind": "internal", "id": "migration"}');
