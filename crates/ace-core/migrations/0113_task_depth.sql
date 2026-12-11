-- Keep an observable's depth on its task so tree::shallowest_pending and tree::pending_above read
-- a partial index on (root_id, depth) instead of scanning every unfinished task of the root
-- (issue #40). Added nullable here; Db::migrate (queue::ensure_task_depth) backfills existing
-- rows in 1,000-row autocommitted batches and builds tasks_pending_depth CONCURRENTLY on a
-- dedicated connection so live, populated tables stay writable and never hit the pooled 60s
-- statement_timeout.

SET LOCAL lock_timeout = '5s';

ALTER TABLE queue.tasks ADD COLUMN depth integer;

-- Populate depth on inserts that omit it (rolling deploys from older writers and direct SQL
-- inserts in tests). Writers that already join analysis.observables pass depth explicitly, so the
-- WHEN predicate skips this trigger on normal queueing.
CREATE FUNCTION queue.fill_task_depth() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    SELECT o.depth INTO NEW.depth
    FROM analysis.observables o
    WHERE o.root_id = NEW.root_id AND o.id = NEW.observable_id;
    RETURN NEW;
END
$$;

CREATE TRIGGER tasks_fill_depth
    BEFORE INSERT ON queue.tasks
    FOR EACH ROW
    WHEN (NEW.depth IS NULL)
    EXECUTE FUNCTION queue.fill_task_depth();

-- Keep queue.tasks.depth in sync if an observable is later added at a shallower depth
-- (LEAST(o.depth, EXCLUDED.depth) in tree::upsert_observable_unrefreshed / add_once_each) or its
-- depth is updated directly. Skipped whenever depth does not change.
CREATE FUNCTION analysis.sync_task_depth() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    UPDATE queue.tasks
    SET depth = NEW.depth
    WHERE root_id = NEW.root_id
      AND observable_id = NEW.id
      AND depth IS DISTINCT FROM NEW.depth;
    RETURN NULL;
END
$$;

CREATE TRIGGER observables_sync_task_depth
    AFTER UPDATE OF depth ON analysis.observables
    FOR EACH ROW
    WHEN (NEW.depth IS DISTINCT FROM OLD.depth)
    EXECUTE FUNCTION analysis.sync_task_depth();
