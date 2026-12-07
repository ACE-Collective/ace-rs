-- The signature tuning queue (PLAN.md 5.17): ace3's `signature_tuning_items` and
-- `signature_tuning_requests`. An analyst who dispositions an alert as a false positive can ask for the
-- signatures that fired on it to be tuned; each signature has at most one active item at a time, and each
-- request names the alert, the signature and the version that fired. Whether a request is live (its alert
-- still has an FP-class disposition) is never stored: it's derived when the queue is read.
--
-- What differs from ace3's:
-- - One active item per signature is a partial unique index on the active states, where ace3 keeps a
--   nullable `active` column in a unique key because MySQL has no partial index.
-- - Users are uuids, and the alert is the root's id.
-- - `signature_version` may be NULL, since ace-rs's detections may have none, where ace3's is required.

CREATE SCHEMA tuning;

CREATE TABLE tuning.items (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- ace3's SIGNATURE_UUID_MAX_LENGTH. `analysis.detections` has no limit, so a request write leaves out
    -- a longer one rather than fail here.
    signature_uuid text NOT NULL CHECK (length(signature_uuid) BETWEEN 1 AND 36),
    -- From the newest detection of the request that opened it.
    signature_family text CHECK (length(signature_family) <= 32),
    state text NOT NULL CHECK (state IN ('open', 'in_progress', 'tuned', 'declined')),
    opened_at timestamptz NOT NULL DEFAULT now(),
    -- When the last request joined it.
    last_requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The `changed_since` key: moved by `tuning.touch` on any change of the row, and by a withdrawal.
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    closed_at timestamptz,
    closed_by_user_id uuid REFERENCES service.users ON DELETE SET NULL,
    resolution_version text CHECK (length(resolution_version) <= 64),
    resolution_comment text CHECK (length(resolution_comment) <= 65535),
    CONSTRAINT items_closed_when_final CHECK (
        (state IN ('tuned', 'declined')) = (closed_at IS NOT NULL))
);

CREATE UNIQUE INDEX items_one_active_per_signature ON tuning.items (signature_uuid)
    WHERE state IN ('open', 'in_progress');
CREATE INDEX items_by_signature ON tuning.items (signature_uuid, id);
CREATE INDEX items_by_update ON tuning.items (updated_at, id);

-- Moves `updated_at` only when the row changed, so the no-op update that finds an open item for a
-- request leaves it.
CREATE FUNCTION tuning.touch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW IS DISTINCT FROM OLD THEN
        NEW.updated_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER items_touch BEFORE UPDATE ON tuning.items
    FOR EACH ROW EXECUTE FUNCTION tuning.touch();

CREATE TABLE tuning.requests (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    item_id bigint NOT NULL REFERENCES tuning.items ON DELETE CASCADE,
    -- A request goes with its alert, as in ace3.
    root_id uuid NOT NULL REFERENCES analysis.roots ON DELETE CASCADE,
    signature_uuid text NOT NULL CHECK (length(signature_uuid) BETWEEN 1 AND 36),
    -- The version that fired on the alert: its newest detection's.
    signature_version text,
    -- The requester, NULL once that user is deleted or for an API key with no owner.
    user_id uuid REFERENCES service.users ON DELETE SET NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    -- The disposition comment, normalized.
    comment text CHECK (length(comment) BETWEEN 1 AND 65535),
    CONSTRAINT requests_one_per_alert UNIQUE (item_id, root_id, signature_uuid)
);

CREATE INDEX requests_by_root ON tuning.requests (root_id);
