-- no-transaction
-- Backfill queue.tasks.depth from analysis.observables in 1,000-row batches, each committed in its
-- own transaction so no row stays locked past its batch (issue #40). Idempotent on rerun: rows
-- inserted after 0113 already carry depth and rows already backfilled are skipped.
DO $$
DECLARE
    last_id bigint := 0;
    batch_end bigint;
BEGIN
    LOOP
        SELECT max(id) INTO batch_end
        FROM (SELECT id FROM queue.tasks WHERE id > last_id ORDER BY id LIMIT 1000) b;
        EXIT WHEN batch_end IS NULL;
        SET LOCAL lock_timeout = '5s';
        UPDATE queue.tasks t
        SET depth = o.depth
        FROM analysis.observables o
        WHERE t.id > last_id AND t.id <= batch_end
          AND t.depth IS NULL
          AND o.root_id = t.root_id AND o.id = t.observable_id;
        last_id := batch_end;
        COMMIT;
    END LOOP;
END
$$;
