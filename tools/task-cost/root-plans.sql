\set ON_ERROR_STOP 1
-- The plans of the statements issue #30 rewrote, before and after, on a root the statistics haven't
-- seen and again after ANALYZE, each with a custom plan and a generic one (docs/measurements/task-cost.md,
-- *Lookups a task under the root's lock (#30)*). Run it on the e2e stack's database after a
-- many_hosts.pcap collection, with :src one of its roots:
--
--   docker compose -p ace-rs-e2e -f compose.yaml --profile e2e exec -T postgres \
--     sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -X -q -v src=<root uuid> -f -' < tools/task-cost/root-plans.sql
--
-- It makes two copies of the root in a transaction that rolls back, so the statistics have never seen
-- them:
--   P, as a call of pending_above found it in auto_explain's capture: its first 218 observables, the first 986 of
--     their tasks, the last 893 of those queued;
--   L, the whole root, every task done, every result, as hooks::load reads it at a landing and
--     eligibility reads its tasks (`rerun!`).
-- Each statement is explained with a custom plan and a generic one, then again after ANALYZE. The
-- rollback undoes that ANALYZE's column statistics but not the row and page counts it writes in place
-- in pg_class, which keep the copies' rows until the tables are analyzed again.
BEGIN;
SET LOCAL session_replication_role = replica;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time)
VALUES ('00000000-0000-0000-0000-00000000000a', 'analysis', 'now', now()),
       ('00000000-0000-0000-0000-00000000000b', 'analysis', 'now', now());
CREATE TEMP TABLE pobs ON COMMIT DROP AS
SELECT id FROM analysis.observables WHERE root_id = :'src' ORDER BY id LIMIT 218;
INSERT INTO analysis.observables (id, root_id, type, value, depth)
OVERRIDING SYSTEM VALUE
SELECT id + 10000000, '00000000-0000-0000-0000-00000000000a', type, value, depth
FROM analysis.observables WHERE root_id = :'src' AND id IN (SELECT id FROM pobs);
CREATE TEMP TABLE ptasks ON COMMIT DROP AS
SELECT id, row_number() OVER (ORDER BY id) n FROM queue.tasks
WHERE root_id = :'src' AND observable_id IN (SELECT id FROM pobs) ORDER BY id LIMIT 986;
INSERT INTO queue.tasks (id, root_id, observable_id, module, state)
OVERRIDING SYSTEM VALUE
SELECT t.id + 10000000, '00000000-0000-0000-0000-00000000000a', t.observable_id + 10000000, t.module,
       CASE WHEN p.n > 986 - 893 THEN 'queued' ELSE 'done' END::queue.task_state
FROM queue.tasks t JOIN ptasks p ON p.id = t.id;
INSERT INTO analysis.observables (id, root_id, type, value, depth)
OVERRIDING SYSTEM VALUE
SELECT id + 20000000, '00000000-0000-0000-0000-00000000000b', type, value, depth
FROM analysis.observables WHERE root_id = :'src';
INSERT INTO queue.tasks (id, root_id, observable_id, module, state)
OVERRIDING SYSTEM VALUE
SELECT id + 20000000, '00000000-0000-0000-0000-00000000000b', observable_id + 20000000, module, 'done'
FROM queue.tasks WHERE root_id = :'src';
INSERT INTO analysis.results (id, root_id, observable_id, module, analysis_type, schema_version, details)
OVERRIDING SYSTEM VALUE
SELECT id + 20000000, '00000000-0000-0000-0000-00000000000b', observable_id + 20000000, module,
       analysis_type, schema_version, details
FROM analysis.results WHERE root_id = :'src';
SET LOCAL session_replication_role = origin;

PREPARE head_pending(uuid, int, text[]) AS
SELECT EXISTS (
       SELECT 1 FROM queue.tasks t
       JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
       WHERE t.root_id = $1
         AND t.state IN ('queued', 'delayed', 'running')
         AND o.depth < $2
         AND t.module <> ALL($3)
   );
PREPARE new_pending(uuid, int, text[]) AS
SELECT EXISTS (
       SELECT FROM queue.tasks t
       WHERE t.root_id = $1
         AND t.state IN ('queued', 'delayed', 'running')
         AND t.module <> ALL($3)
         AND (SELECT o.depth FROM analysis.observables o
              WHERE o.root_id = t.root_id AND o.id = t.observable_id) < $2
   );
PREPARE head_no_result(uuid, text) AS
SELECT t.observable_id, t.module FROM queue.tasks t
           WHERE t.root_id = $1 AND t.state = 'done' AND t.module <> $2
             AND NOT EXISTS (SELECT 1 FROM analysis.results r
                             WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                               AND r.module = t.module)
           ORDER BY t.id;
PREPARE new_no_result(uuid, text) AS
SELECT t.observable_id, t.module FROM queue.tasks t
           WHERE t.root_id = $1 AND t.state = 'done' AND t.module <> $2
             AND (SELECT true FROM analysis.results r
                  WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                    AND r.module = t.module) IS NULL
           ORDER BY t.id;

PREPARE head_rerun(uuid, bigint[], boolean) AS
SELECT t.id, t.observable_id, t.module, t.state, t.declined IS NOT NULL,
       (t.state = 'done' AND t.incomplete AND ($3 OR o.changes > COALESCE(t.seen_changes, -1)))
FROM queue.tasks t
JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2));
PREPARE new_rerun(uuid, bigint[], boolean) AS
SELECT t.id, t.observable_id, t.module, t.state, t.declined IS NOT NULL,
       (t.state = 'done' AND t.incomplete
        AND ($3 OR (SELECT o.changes FROM analysis.observables o
                    WHERE o.root_id = t.root_id AND o.id = t.observable_id)
                   > COALESCE(t.seen_changes, -1)))
FROM queue.tasks t
WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2));
\set last '{email_logger,email_thread_analyzer,extracted_ole_analyzer,lure_url_analyzer,pcap_tls_decryption,xlmdeobfuscator}'
\echo ######## STALE: the copies are not in the statistics
SET LOCAL plan_cache_mode = force_custom_plan;
\echo ==== head pending_above, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== new pending_above, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== head no_result, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== new no_result, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== head rerun, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
\echo ==== new rerun, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
SET LOCAL plan_cache_mode = force_generic_plan;
\echo ==== head pending_above, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== new pending_above, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== head no_result, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== new no_result, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== head rerun, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
\echo ==== new rerun, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);

ANALYZE queue.tasks, analysis.observables, analysis.results;
\echo ######## FRESH: after ANALYZE, the copies in the statistics
SET LOCAL plan_cache_mode = force_custom_plan;
\echo ==== head pending_above, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== new pending_above, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== head no_result, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== new no_result, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== head rerun, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
\echo ==== new rerun, custom
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
SET LOCAL plan_cache_mode = force_generic_plan;
\echo ==== head pending_above, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== new pending_above, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_pending('00000000-0000-0000-0000-00000000000a', 1, :'last');
\echo ==== head no_result, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== new no_result, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_no_result('00000000-0000-0000-0000-00000000000b', 'file_type');
\echo ==== head rerun, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE head_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
\echo ==== new rerun, generic
EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) EXECUTE new_rerun('00000000-0000-0000-0000-00000000000b', NULL, false);
ROLLBACK;
