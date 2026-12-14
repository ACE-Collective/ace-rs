-- A pin refers to the first revision of the comment written in the decision
-- transaction. Deleting the comment removes its pin without a second write.
SET LOCAL lock_timeout = '2s';

CREATE TABLE analysis.activity_pins (
    comment_id bigint PRIMARY KEY REFERENCES analysis.alert_comments(id) ON DELETE CASCADE,
    author_id uuid NOT NULL,
    revision timestamptz NOT NULL,
    disposition text NOT NULL,
    rule text NOT NULL,
    version integer NOT NULL,
    anchors jsonb NOT NULL,
    attributes jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);

-- Full fields can be wider than a btree entry. Verify equality after the hash lookup.
CREATE INDEX activity_pins_by_match ON analysis.activity_pins
    (rule, version, analysis.value_hash(anchors::text), analysis.value_hash(attributes::text), revision DESC);
