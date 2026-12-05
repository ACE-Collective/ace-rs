-- Issue #36 (docs/measurements/task-cost.md, *The recursive walks fenced (#36)*): the five recursive
-- walks, a base commit's SQL and the working tree's, on copies of roots that the statistics don't hold
-- (stale), then again after ANALYZE (fresh), each under a custom plan and a generic one, :runs runs
-- after a warm-up. `run` calls it, after prepare.py's PREPAREs, in a database copied from a base.
-- Vars: src (the largest root), esrc (the largest with an email result), yrsrc (the largest with a
-- YARA result), copies (copies of src linked into one tree, values suffixed past the first), label,
-- runs. It writes its rows to the table m.
\set ON_ERROR_STOP 1
SET client_min_messages = warning;
\set dst '00000000-0000-0000-0000-0000000036a1'
\set edst '00000000-0000-0000-0000-0000000036e1'
\set ydst '00000000-0000-0000-0000-0000000036a2'
\set yrdst '00000000-0000-0000-0000-0000000036a3'
SET session_replication_role = replica;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time)
VALUES (:'dst', 'analysis', 'now', now()), (:'edst', 'analysis', 'now', now()),
       (:'ydst', 'analysis', 'now', now()), (:'yrdst', 'analysis', 'now', now());
CREATE TEMP TABLE copies AS
SELECT :'src'::uuid AS src, :'dst'::uuid AS dst, k, (k + 1)::bigint * 100000000 AS off
FROM generate_series(0, :copies - 1) k
UNION ALL SELECT :'src'::uuid, :'ydst'::uuid, k, (k + 1)::bigint * 100000000 + 50000000
FROM generate_series(0, :copies - 1) k
UNION ALL SELECT :'esrc'::uuid, :'edst'::uuid, 0, 900000000
UNION ALL SELECT :'yrsrc'::uuid, :'yrdst'::uuid, 0, 950000000;
INSERT INTO analysis.observables (id, root_id, type, value, depth, tags, directives, time)
OVERRIDING SYSTEM VALUE
SELECT o.id + c.off, c.dst, o.type, CASE WHEN c.k = 0 THEN o.value ELSE o.value || '#' || c.k END,
       o.depth, o.tags, o.directives, o.time
FROM analysis.observables o JOIN copies c ON o.root_id = c.src;
INSERT INTO analysis.results (id, root_id, observable_id, module, analysis_type, schema_version, details)
OVERRIDING SYSTEM VALUE
SELECT r.id + c.off, c.dst, r.observable_id + c.off, r.module, r.analysis_type, r.schema_version, r.details
FROM analysis.results r JOIN copies c ON r.root_id = c.src;
INSERT INTO analysis.result_additions (id, root_id, result_id, observable_id, path, ignored)
OVERRIDING SYSTEM VALUE
SELECT a.id + c.off, c.dst, a.result_id + c.off, a.observable_id + c.off, a.path, a.ignored
FROM analysis.result_additions a JOIN copies c ON a.root_id = c.src;
INSERT INTO queue.tasks (id, root_id, observable_id, module, state)
OVERRIDING SYSTEM VALUE
SELECT t.id + c.off, c.dst, t.observable_id + c.off, t.module, 'done'
FROM queue.tasks t JOIN copies c ON t.root_id = c.src;
SET session_replication_role = origin;

-- where the walks start, in the first copy: the root's file at depth 0 (below), its three deepest
-- files (up, for origins), the email root's deepest observable (up); the module with the most tasks on
-- the root's files, for last_pending_below
SELECT id AS top FROM analysis.observables
WHERE root_id = :'dst' AND id < 200000000 AND depth = 0 ORDER BY (type = 'file') DESC, id LIMIT 1 \gset
-- with more than one copy, the first copy's top file's first result adds each other copy's top file, so
-- a walk below it covers every copy: one tree :copies times the source's size
INSERT INTO analysis.result_additions (root_id, result_id, observable_id)
SELECT :'dst', (SELECT min(id) FROM analysis.results WHERE root_id = :'dst' AND observable_id = :top),
       :top + k::bigint * 100000000
FROM generate_series(1, :copies - 1) k;
INSERT INTO analysis.result_additions (root_id, result_id, observable_id)
SELECT :'ydst', (SELECT min(id) FROM analysis.results WHERE root_id = :'ydst' AND observable_id = :top + 50000000),
       :top + 50000000 + k::bigint * 100000000
FROM generate_series(1, :copies - 1) k;
-- the second tree's deepest file gets a YARA result that matched a rule, so its root has one
SELECT id AS ydeep FROM analysis.observables
WHERE root_id = :'ydst' AND id < 200000000 AND type = 'file' ORDER BY depth DESC, id LIMIT 1 \gset
INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details)
VALUES (:'ydst', :ydeep, 'walk_plans_yara', 'yara_scan_results', 1, '{"scan_results": [{"rule": "walk_plans_rule"}]}');
SELECT id AS yrtop FROM analysis.observables WHERE root_id = :'yrdst' AND depth = 0 ORDER BY (type = 'file') DESC, id LIMIT 1 \gset
SELECT id AS deepest FROM analysis.observables WHERE root_id = :'dst' AND id < 200000000 ORDER BY depth DESC, id LIMIT 1 \gset
SELECT array_agg(value)::text AS deep FROM (
  SELECT value FROM analysis.observables
  WHERE root_id = :'dst' AND id < 200000000 AND type = 'file' ORDER BY depth DESC, id LIMIT 3) d \gset
SELECT id AS edeep FROM analysis.observables WHERE root_id = :'edst' ORDER BY depth DESC, id LIMIT 1 \gset
SELECT t.module AS lastmod FROM queue.tasks t JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
WHERE t.root_id = :'dst' AND t.id < 200000000 AND o.type = 'file' AND o.id <> :top
GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1 \gset
-- one queued task of that module, on a file nothing in the tree added, so the answer is no and the
-- walks below and above run to their ends
WITH f AS (
  INSERT INTO analysis.observables (root_id, type, value, depth)
  VALUES (:'dst', 'file', 'walk-plans-elsewhere', 0) RETURNING id)
INSERT INTO queue.tasks (root_id, observable_id, module, state) SELECT :'dst', id, :'lastmod', 'queued' FROM f;

CREATE TABLE IF NOT EXISTS m (label text, stats text, mode text, stmt text, ver text, run int,
  rows_read bigint, by_table jsonb, buffers bigint, exec_ms numeric, plan_ms numeric, answer bigint, plan jsonb);
CREATE TEMP TABLE calls (stmt text, call text, vers text[]);
INSERT INTO calls VALUES
  ('last_pending_below', format('lpb(%L, %s, ARRAY[%L], ''file'')', :'dst', :top, :'lastmod'), '{base,new}'),
  ('yara_rules_below', format('yara(%L, %s, ''yara_scan_results'')', :'dst', :top), '{base,fenced,new}'),
  ('yara_rules_below with one', format('yara(%L, %s, ''yara_scan_results'')', :'ydst', :top + 50000000), '{base,fenced,new}'),
  ('yara_rules_below yara root', format('yara(%L, %s, ''yara_scan_results'')', :'yrdst', :yrtop), '{base,fenced,new}'),
  ('observables_below', format('obs(%L, %s, ARRAY[''url''])', :'dst', :top), '{base,new}'),
  ('carrying_email', format('email(%L, %s, ''email_analysis'')', :'edst', :edeep), '{base,new,gate}'),
  ('carrying_email no email', format('email(%L, %s, ''email_analysis'')', :'dst', :deepest), '{base,new,gate}'),
  ('origins', format('origins(%L, %L::text[])', :'dst', :'deep'), '{base,new}');

CREATE FUNCTION pg_temp.measure(label text, stats text, runs int) RETURNS void LANGUAGE plpgsql AS $$
DECLARE c record; mode text; ver text; r int; j json; before jsonb; after jsonb; n bigint;
BEGIN
  FOR c IN SELECT * FROM calls LOOP
    FOREACH mode IN ARRAY ARRAY['custom', 'generic'] LOOP
      PERFORM set_config('plan_cache_mode', 'force_' || mode || '_plan', true);
      FOREACH ver IN ARRAY c.vers LOOP
        FOR r IN 0..runs LOOP
          SELECT jsonb_object_agg(schemaname || '.' || relname, COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0))
            INTO before FROM pg_stat_xact_user_tables;
          EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) EXECUTE ' || ver || '_' || c.call INTO j;
          SELECT jsonb_object_agg(schemaname || '.' || relname, COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0))
            INTO after FROM pg_stat_xact_user_tables;
          INSERT INTO m SELECT label, stats, mode, c.stmt, ver, r,
            (SELECT sum(v::bigint - COALESCE((before ->> k)::bigint, 0)) FROM jsonb_each_text(after) t(k, v)),
            (SELECT jsonb_object_agg(k, v::bigint - COALESCE((before ->> k)::bigint, 0)) FROM jsonb_each_text(after) t(k, v)
              WHERE v::bigint <> COALESCE((before ->> k)::bigint, 0)),
            (j -> 0 -> 'Plan' ->> 'Shared Hit Blocks')::bigint + (j -> 0 -> 'Plan' ->> 'Shared Read Blocks')::bigint,
            (j -> 0 ->> 'Execution Time')::numeric, (j -> 0 ->> 'Planning Time')::numeric,
            (j -> 0 -> 'Plan' ->> 'Actual Rows')::numeric::bigint,
            CASE WHEN r = 1 THEN j::jsonb END;
        END LOOP;
      END LOOP;
    END LOOP;
  END LOOP;
END $$;

SELECT pg_temp.measure(:'label', 'stale', :runs);
ANALYZE analysis.observables, analysis.results, analysis.result_additions, queue.tasks;
SELECT pg_temp.measure(:'label', 'fresh', :runs);
-- the sizes, for the record
SELECT :'label' AS label, (SELECT count(*) FROM analysis.roots) AS roots,
       (SELECT count(*) FROM analysis.observables WHERE root_id = :'dst') AS observables,
       (SELECT count(*) FROM analysis.results WHERE root_id = :'dst') AS results,
       (SELECT count(*) FROM analysis.result_additions WHERE root_id = :'dst') AS additions,
       (SELECT count(*) FROM analysis.observables WHERE root_id = :'edst') AS email_observables,
       :top AS top, :'deep' AS deep, :edeep AS edeep, :'lastmod' AS lastmod;
