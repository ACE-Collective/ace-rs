-- no-transaction
-- Concurrent partial index on (root_id, depth) over unfinished tasks so tree::shallowest_pending
-- is a single index probe and tree::pending_above is an index range check (issue #40).
-- Kept narrow (same 20-byte key width as tasks_by_root, over only unfinished rows) so its B-tree
-- height stays at or below tasks_by_root's and even a custom plan on a root newer than statistics
-- picks it over tasks_by_root.

CREATE INDEX CONCURRENTLY IF NOT EXISTS tasks_pending_depth
    ON queue.tasks (root_id, depth)
    WHERE state IN ('queued', 'delayed', 'running');
