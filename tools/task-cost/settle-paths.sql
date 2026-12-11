-- What settling a landing's kept-type files costs on a large root (issues #30 and #40):
-- pre-#30 `pending_above` (`head`), #30's `pending_above` (`change`) and `shallowest_pending`
-- (`shallowest`), and #40's indexed `pending_above_40` and `shallowest_40`
-- (docs/measurements/task-cost.md, *Lookups a task under the root's lock (#30)* and
-- *Task depth on `queue.tasks` (#40)*).
-- Run it on a scratch database migrated to the latest migration, which it fills:
--
--   docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d <scratch> -X -q -f -' \
--     < tools/task-cost/settle-paths.sql
--
-- (add `-v pending_above=1` after `-q` for the root with a task pending above)
--
-- Five finished roots of 2,000 observables are analyzed; then a root of 20,000 observables, one at
-- depth 0 and the rest at depth 3, with 29,997 queued tasks and 10,000 done ones on the deep ones,
-- is added after the statistics (stale), and the statements are explained; then the tables are
-- analyzed (fresh) and they are explained again. Nothing is pending above depth 2, so
-- `pending_above` answers false, which reads the most. With `-v pending_above=1`, one more queued
-- task is on the depth-0 observable, so `pending_above` answers true, and can stop at that task,
-- where `shallowest_pending` still reads every unfinished task.
\set ON_ERROR_STOP 1
SET statement_timeout = '300s';
CREATE INDEX IF NOT EXISTS tasks_pending_depth
    ON queue.tasks (root_id, depth)
    WHERE state IN ('queued', 'delayed', 'running');
SET session_replication_role = replica;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time)
SELECT ('00000000-0000-0000-0000-0000000000' || lpad(g::text,2,'0'))::uuid, 'analysis', 'now', now()
FROM generate_series(1,5) g;
INSERT INTO analysis.observables (id, root_id, type, value, depth)
OVERRIDING SYSTEM VALUE
SELECT r*100000 + i, ('00000000-0000-0000-0000-0000000000' || lpad(r::text,2,'0'))::uuid, 'ipv4', r||'.'||i,
       CASE WHEN i = 1 THEN 0 ELSE 3 END
FROM generate_series(1,5) r, generate_series(1,2000) i;
INSERT INTO queue.tasks (id, root_id, observable_id, module, state, depth)
OVERRIDING SYSTEM VALUE
SELECT r*100000 + i*2 + m, ('00000000-0000-0000-0000-0000000000' || lpad(r::text,2,'0'))::uuid, r*100000 + i,
       'mod' || m, 'done', CASE WHEN i = 1 THEN 0 ELSE 3 END
FROM generate_series(1,5) r, generate_series(1,2000) i, generate_series(0,1) m;
VACUUM ANALYZE analysis.observables;
VACUUM ANALYZE queue.tasks;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time)
VALUES ('00000000-0000-0000-0000-000000000006', 'analysis', 'now', now());
INSERT INTO analysis.observables (id, root_id, type, value, depth)
OVERRIDING SYSTEM VALUE
SELECT 600000 + i, '00000000-0000-0000-0000-000000000006', 'ipv4', 'big.'||i, CASE WHEN i = 1 THEN 0 ELSE 3 END
FROM generate_series(1,20000) i;
INSERT INTO queue.tasks (id, root_id, observable_id, module, state, depth)
OVERRIDING SYSTEM VALUE
SELECT 600000 + n, '00000000-0000-0000-0000-000000000006', 600002 + (n % 19999), 'mod' || (n / 19999),
       CASE WHEN n < 29997 THEN 'queued' ELSE 'done' END::queue.task_state, 3
FROM generate_series(0, 39996) n;
\if :{?pending_above}
INSERT INTO queue.tasks (id, root_id, observable_id, module, state, depth)
OVERRIDING SYSTEM VALUE
VALUES (700000, '00000000-0000-0000-0000-000000000006', 600001, 'parentmod', 'queued', 0);
\endif
SET session_replication_role = origin;
PREPARE head(uuid,int,text[]) AS SELECT EXISTS (
  SELECT 1 FROM queue.tasks t
  JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
  WHERE t.root_id = $1 AND t.state IN ('queued','delayed','running') AND o.depth < $2 AND t.module <> ALL($3));
PREPARE change(uuid,int,text[]) AS SELECT EXISTS (
  SELECT FROM queue.tasks t
  WHERE t.root_id = $1 AND t.state IN ('queued','delayed','running') AND t.module <> ALL($3)
    AND (SELECT o.depth FROM analysis.observables o WHERE o.root_id = t.root_id AND o.id = t.observable_id) < $2);
PREPARE shallowest(uuid,text[]) AS SELECT min((SELECT o.depth FROM analysis.observables o
                       WHERE o.root_id = t.root_id AND o.id = t.observable_id))
  FROM queue.tasks t
  WHERE t.root_id = $1 AND t.state IN ('queued', 'delayed', 'running') AND t.module <> ALL($2);
PREPARE pending_above_40(uuid,int,text[]) AS SELECT EXISTS (
  SELECT FROM queue.tasks t
  WHERE t.root_id = $1 AND t.state IN ('queued','delayed','running') AND t.depth < $2 AND t.module <> ALL($3));
PREPARE shallowest_40(uuid,text[]) AS SELECT t.depth
  FROM queue.tasks t
  WHERE t.root_id = $1 AND t.state IN ('queued', 'delayed', 'running')
    AND t.depth IS NOT NULL AND t.module <> ALL($2)
  ORDER BY t.depth ASC LIMIT 1;
\set big '00000000-0000-0000-0000-000000000006'
\echo ######## STALE
SET plan_cache_mode = force_custom_plan;
\echo ==== head, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE head(:'big', 2, '{}');
\echo ==== change, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE change(:'big', 2, '{}');
\echo ==== shallowest, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest(:'big', '{}');
\echo ==== pending_above_40, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE pending_above_40(:'big', 2, '{}');
\echo ==== shallowest_40, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest_40(:'big', '{}');
SET plan_cache_mode = force_generic_plan;
\echo ==== head, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE head(:'big', 2, '{}');
\echo ==== change, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE change(:'big', 2, '{}');
\echo ==== shallowest, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest(:'big', '{}');
\echo ==== pending_above_40, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE pending_above_40(:'big', 2, '{}');
\echo ==== shallowest_40, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest_40(:'big', '{}');
VACUUM ANALYZE analysis.observables;
VACUUM ANALYZE queue.tasks;
\echo ######## FRESH
SET plan_cache_mode = force_custom_plan;
\echo ==== head, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE head(:'big', 2, '{}');
\echo ==== change, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE change(:'big', 2, '{}');
\echo ==== shallowest, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest(:'big', '{}');
\echo ==== pending_above_40, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE pending_above_40(:'big', 2, '{}');
\echo ==== shallowest_40, custom
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest_40(:'big', '{}');
SET plan_cache_mode = force_generic_plan;
\echo ==== head, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE head(:'big', 2, '{}');
\echo ==== change, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE change(:'big', 2, '{}');
\echo ==== shallowest, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest(:'big', '{}');
\echo ==== pending_above_40, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE pending_above_40(:'big', 2, '{}');
\echo ==== shallowest_40, generic
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE shallowest_40(:'big', '{}');
