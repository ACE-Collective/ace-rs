-- Collector cursor/position state persisted across stateless Lambda passes (PLAN.md 8.10, 0007).
-- Each collector owns rows keyed by its name and an optional sub-key ('' for its primary position).
CREATE TABLE collection.collector_state (
    collector text NOT NULL,
    key text NOT NULL DEFAULT '',
    state jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collector, key)
);
