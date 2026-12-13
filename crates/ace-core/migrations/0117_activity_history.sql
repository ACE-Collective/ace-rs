-- The only locks on roots are for the foreign key and trigger. The core walks
-- roots_by_alerted in batches after migration.
SET LOCAL lock_timeout = '2s';

CREATE TABLE analysis.activity (
    root_id uuid PRIMARY KEY REFERENCES analysis.roots (id) ON DELETE CASCADE,
    alerted_at timestamptz NOT NULL,
    generation bigint GENERATED ALWAYS AS IDENTITY,
    -- Existing alerts and new occurrences start on definition 1. A refresh
    -- retains the version chosen when the alert entered the index.
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    rule text,
    anchors jsonb,
    attributes jsonb,
    reason text,
    pending boolean NOT NULL DEFAULT true,
    CHECK (pending OR reason IS NOT NULL OR
           (rule IS NOT NULL AND anchors IS NOT NULL AND attributes IS NOT NULL))
);

-- Even a single anchor can exceed the btree entry limit. Compare the full
-- anchors as well, so a hash collision never counts as a match.
CREATE INDEX activity_candidates ON analysis.activity
    (rule, version, analysis.value_hash(anchors::text), alerted_at DESC, root_id)
    WHERE NOT pending AND reason IS NULL;
CREATE INDEX activity_pending ON analysis.activity (alerted_at DESC, root_id)
    WHERE pending;

-- Changing the evidence hides its old fingerprint at the same commit.
-- A worker already processing it can only finish the generation it read.
CREATE FUNCTION analysis.refresh_activity() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.alerted_at IS NULL THEN
        IF TG_OP = 'UPDATE' AND OLD.alerted_at IS NOT NULL THEN
            DELETE FROM analysis.activity WHERE root_id = NEW.id;
        END IF;
    ELSE
        INSERT INTO analysis.activity (root_id, alerted_at)
        VALUES (NEW.id, NEW.alerted_at)
        ON CONFLICT (root_id) DO UPDATE
        SET alerted_at = EXCLUDED.alerted_at, generation = DEFAULT,
            rule = NULL, anchors = NULL, attributes = NULL, reason = NULL, pending = true;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER activity_changed AFTER INSERT OR UPDATE OF origin, alerted_at
ON analysis.roots FOR EACH ROW EXECUTE FUNCTION analysis.refresh_activity();

CREATE TABLE analysis.activity_backfill (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    until_time timestamptz NOT NULL DEFAULT 'infinity',
    until_id uuid NOT NULL DEFAULT 'ffffffff-ffff-ffff-ffff-ffffffffffff'
);
INSERT INTO analysis.activity_backfill DEFAULT VALUES;
