-- Older web processes can keep inserting events without a browser interval.
ALTER TABLE workspace_metrics.events ADD COLUMN timing jsonb;
