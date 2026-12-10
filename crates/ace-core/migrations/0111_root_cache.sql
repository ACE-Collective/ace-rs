-- Root-scoped short-lived cache with single-flight in-flight claims (issue #70, ace_core::root_cache).
--
-- Tasks of one lookup module in one root share a vendor answer while it is in flight or while the
-- claiming task delays with no `analysis.results` row yet. Keyed by `(root_id, module, cache_key)`,
-- so each module (or named module instance) shares only among its own tasks in one root.
--
-- A row is either:
--   - an in-flight claim (`value IS NULL` and `claim_task_id IS NOT NULL`), held until the claiming
--     task stores an answer (`put`), releases the claim explicitly, leaves the running state, or
--     `expires_at` passes; or
--   - a stored answer (`value IS NOT NULL` and `claim_task_id IS NULL`), served until `expires_at`
--     passes.
--
-- Every timestamp uses the database's `now()`. Rows expire by `expires_at`, are replaced in place
-- once expired, are removed when their root is deleted (`ON DELETE CASCADE`), and expired rows are
-- pruned in bounded batches by the reaper (`ace_core::root_cache::reap_expired`).
CREATE TABLE queue.root_cache (
    root_id uuid NOT NULL REFERENCES analysis.roots (id) ON DELETE CASCADE,
    module text NOT NULL,
    cache_key text NOT NULL CHECK (char_length(cache_key) BETWEEN 1 AND 256),
    value jsonb,
    claim_task_id bigint REFERENCES queue.tasks (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (root_id, module, cache_key),
    CHECK ((value IS NULL) = (claim_task_id IS NOT NULL))
);

-- Supports releasing a task's unfulfilled in-flight claims when the task ends or is reaped
-- without scanning the whole table.
CREATE INDEX root_cache_claim_task_idx
    ON queue.root_cache (claim_task_id)
    WHERE claim_task_id IS NOT NULL;

-- Supports bounded batched deletion of expired rows by the reaper.
CREATE INDEX root_cache_expires_at_idx
    ON queue.root_cache (expires_at);
