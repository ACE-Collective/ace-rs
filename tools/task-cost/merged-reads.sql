-- The reads under a root's lock that issue #32 merged (B1 to B3), before and after, explained on a
-- large root the statistics don't hold and again once they do (docs/measurements/task-cost.md,
-- *Steps 5 to 7: the reads under the lock merged (B1 to B3)*). Run it on a scratch database
-- migrated to the latest migration, which it fills:
--
--   docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d <scratch> -X -q -f -' \
--     < tools/task-cost/merged-reads.sql
--
-- Five finished roots of 2,000 observables are analyzed. Then a root of 20,000 observables, every
-- tenth a file with one path, its bytes stored and typed, each with two done tasks, two results, an addition, a relationship and
-- a directive's source, is added after the statistics (stale), and each statement is explained with
-- a custom plan and a generic one; then the tables are analyzed (fresh) and they are explained
-- again. The scoped reads are of the root's last 20 observables in id order, where a scan of the root
-- by `root_id` alone reads the most before it reaches them. The statements are the code's, with
-- their parameters bound; HEAD's are `daae1907`'s.
\set ON_ERROR_STOP 1
SET statement_timeout = '300s';
SET session_replication_role = replica;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time)
SELECT ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid, 'analysis', 'now', now()
FROM generate_series(1, 6) r;
CREATE TEMP TABLE sizes AS SELECT r, CASE WHEN r = 6 THEN 20000 ELSE 2000 END AS n FROM generate_series(1, 6) r;
-- each root's rows, the sixth after the statistics
CREATE FUNCTION pg_temp.fill(r int, n int) RETURNS void LANGUAGE sql AS $$
  INSERT INTO analysis.observables (id, root_id, type, value, depth)
  OVERRIDING SYSTEM VALUE
  SELECT r * 100000 + i, ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid,
         CASE WHEN i % 10 = 0 THEN 'file' ELSE 'ipv4' END,
         CASE WHEN i % 10 = 0 THEN encode(sha256((r || '.' || i)::bytea), 'hex') ELSE r || '.' || i END,
         CASE WHEN i = 1 THEN 0 ELSE 2 END
  FROM generate_series(1, n) i;
  INSERT INTO queue.tasks (root_id, observable_id, module, state)
  SELECT o.root_id, o.id, 'mod' || m, 'done'
  FROM analysis.observables o, generate_series(0, 1) m WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid;
  INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details)
  SELECT o.root_id, o.id, 'mod' || m, 't', 1, jsonb_build_object('n', o.id)
  FROM analysis.observables o, generate_series(0, 1) m WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid;
  INSERT INTO analysis.result_additions (root_id, result_id, observable_id)
  SELECT o.root_id, p.id, o.id
  FROM analysis.observables o
  JOIN analysis.results p ON p.root_id = o.root_id AND p.observable_id = r * 100000 + 1 AND p.module = 'mod0'
  WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid AND o.depth > 0;
  INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type, target_value)
  SELECT o.root_id, o.id, 'related_to', 'fqdn', 'x' || o.id
  FROM analysis.observables o WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid;
  INSERT INTO analysis.directive_sources (root_id, observable_id, directive, source, added_by)
  SELECT o.root_id, o.id, 'sandbox', 'analyst', 'user:1'
  FROM analysis.observables o WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid;
  INSERT INTO analysis.files (root_id, observable_id, path, depth, analyzed)
  SELECT o.root_id, o.id, 'f/' || o.id, 2, true
  FROM analysis.observables o
  WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid AND o.type = 'file';
  -- each file's bytes in the store, with a size and a type
  INSERT INTO store.objects (pool, sha256, size)
  SELECT 'alert_files', o.value, 100
  FROM analysis.observables o
  WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid AND o.type = 'file';
  INSERT INTO store.file_types (sha256, description, mime, is_ole_file, is_rtf_file, has_pdf_marker,
                                is_pe_file, is_zip_file, is_jar_file, is_x509, is_lnk_file,
                                is_email_file, tests)
  SELECT o.value, 'data', 'text/plain', false, false, false, false, false, false, false, false,
         false, '{}'
  FROM analysis.observables o
  WHERE o.root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid AND o.type = 'file';
  UPDATE analysis.observables SET type_result = true
  WHERE root_id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid AND type = 'file';
  UPDATE analysis.roots SET observables_added = n, results_added = 2 * n
  WHERE id = ('00000000-0000-0000-0000-0000000000' || lpad(r::text, 2, '0'))::uuid;
$$;
-- no analyze but the script's own, so the large root stays one the statistics don't hold until then
ALTER TABLE analysis.observables SET (autovacuum_enabled = off);
ALTER TABLE analysis.results SET (autovacuum_enabled = off);
ALTER TABLE analysis.result_additions SET (autovacuum_enabled = off);
ALTER TABLE analysis.relationships SET (autovacuum_enabled = off);
ALTER TABLE analysis.directive_sources SET (autovacuum_enabled = off);
ALTER TABLE analysis.files SET (autovacuum_enabled = off);
ALTER TABLE queue.tasks SET (autovacuum_enabled = off);
ALTER TABLE store.objects SET (autovacuum_enabled = off);
ALTER TABLE store.file_types SET (autovacuum_enabled = off);
SELECT pg_temp.fill(r, n) FROM sizes WHERE r < 6;
VACUUM ANALYZE analysis.observables, analysis.results, analysis.result_additions, analysis.relationships,
               analysis.directive_sources, analysis.files, queue.tasks, store.objects, store.file_types;
SELECT pg_temp.fill(6, 20000);
SET session_replication_role = origin;

-- B1, HEAD: eligibility's three reads
PREPARE h_observables(uuid, bigint[]) AS
  SELECT id, type AS kind, value, directives, exclude_modules, limit_modules, type_result
  FROM analysis.observables WHERE root_id = $1 AND ($2::bigint[] IS NULL OR id = ANY($2)) ORDER BY id;
PREPARE h_results(uuid, bigint[]) AS
  SELECT observable_id, module FROM analysis.results
  WHERE root_id = $1 AND ($2::bigint[] IS NULL OR observable_id = ANY($2));
PREPARE h_tasks(uuid, bigint[], bool) AS
  SELECT t.id, t.observable_id, t.module, t.state, t.declined IS NOT NULL,
         (t.state = 'done' AND t.incomplete
          AND ($3 OR (SELECT o.changes FROM analysis.observables o
                      WHERE o.root_id = t.root_id AND o.id = t.observable_id) > COALESCE(t.seen_changes, -1)))
  FROM queue.tasks t WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2));
-- B1, the change: `orchestrator::eligibility_read`
PREPARE c_eligibility(uuid, bigint[], bool) AS
  SELECT 1 AS part, id AS observable, type AS kind, value, directives, exclude_modules, limit_modules,
         type_result, NULL::text AS module, NULL::bigint AS task, NULL::queue.task_state AS state,
         NULL::bool AS declined, NULL::bool AS rerun
  FROM analysis.observables
  WHERE root_id = $1 AND ($2::bigint[] IS NULL OR id = ANY($2))
  UNION ALL
  SELECT 2, observable_id, NULL, NULL, NULL, NULL, NULL, NULL, module, NULL, NULL, NULL, NULL
  FROM analysis.results
  WHERE root_id = $1 AND ($2::bigint[] IS NULL OR observable_id = ANY($2))
  UNION ALL
  SELECT 3, t.observable_id, NULL, NULL, NULL, NULL, NULL, NULL, t.module, t.id, t.state,
         t.declined IS NOT NULL,
         t.state = 'done' AND t.incomplete
         AND ($3 OR (SELECT o.changes FROM analysis.observables o
                     WHERE o.root_id = t.root_id AND o.id = t.observable_id)
                    > COALESCE(t.seen_changes, -1))
  FROM queue.tasks t
  WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2));
-- B1 as JSON aggregates of the same three reads, the form not taken
PREPARE j_eligibility(uuid, bigint[], bool) AS
  SELECT
    (SELECT COALESCE(json_agg(json_build_object(
                'id', id, 'kind', type, 'value', value, 'directives', directives,
                'exclude_modules', exclude_modules, 'limit_modules', limit_modules,
                'type_result', type_result) ORDER BY id), '[]')
     FROM analysis.observables
     WHERE root_id = $1 AND ($2::bigint[] IS NULL OR id = ANY($2))) AS observables,
    (SELECT COALESCE(json_agg(json_build_array(observable_id, module)), '[]')
     FROM analysis.results
     WHERE root_id = $1 AND ($2::bigint[] IS NULL OR observable_id = ANY($2))) AS results,
    (SELECT COALESCE(json_agg(json_build_array(
                t.id, t.observable_id, t.module, t.state,
                t.declined IS NOT NULL,
                t.state = 'done' AND t.incomplete
                AND ($3 OR (SELECT o.changes FROM analysis.observables o
                            WHERE o.root_id = t.root_id AND o.id = t.observable_id)
                           > COALESCE(t.seen_changes, -1)))), '[]')
     FROM queue.tasks t
     WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2))) AS tasks;

-- B2, HEAD: `takes::held`'s reads (the six and the directives' sources)
PREPARE h_held(uuid, bigint[], text) AS
  SELECT o.id, (o.redirection_type IS NOT NULL), (o.depth = 0), o.value, f.path, f.yara_meta, f.role, s.size
  FROM analysis.observables o
  LEFT JOIN LATERAL (
      SELECT path, yara_meta, role FROM analysis.files
      WHERE root_id = o.root_id AND observable_id = o.id
      ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1
  ) f ON o.type = 'file'
  LEFT JOIN store.objects s ON o.type = 'file' AND s.pool = $3 AND s.sha256 = o.value
  WHERE o.root_id = $1 AND o.id = ANY($2);
PREPARE h_facts(text[]) AS
  SELECT sha256, description, mime, is_ole_file, is_rtf_file, has_pdf_marker, is_pe_file,
         is_zip_file, is_jar_file, is_x509, is_lnk_file, is_email_file, tests, javascript
  FROM store.file_types WHERE sha256 = ANY($1);
PREPARE h_relationships(uuid, bigint[]) AS
  SELECT observable_id, kind, target_type, target_value FROM analysis.relationships
  WHERE root_id = $1 AND observable_id = ANY($2)
  ORDER BY observable_id, kind, target_type, target_value;
PREPARE h_added_by(uuid, bigint[]) AS
  SELECT a.observable_id, r.module
  FROM analysis.result_additions a JOIN analysis.results r ON r.id = a.result_id
  WHERE a.root_id = $1 AND a.observable_id = ANY($2)
  GROUP BY a.observable_id, r.module ORDER BY a.observable_id, min(a.id);
PREPARE h_sources(uuid, bigint[]) AS
  SELECT DISTINCT observable_id, directive, source FROM analysis.directive_sources
  WHERE root_id = $1 AND observable_id = ANY($2) AND source <> 'unrecorded';
PREPARE h_typed(uuid, bigint[]) AS
  SELECT o.id, f.path, t.description
  FROM analysis.observables o
  JOIN store.file_types t ON t.sha256 = o.value
  JOIN LATERAL (
      SELECT path FROM analysis.files
      WHERE root_id = o.root_id AND observable_id = o.id
      ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1
  ) f ON true
  WHERE o.root_id = $1 AND o.id = ANY($2) AND o.type = 'file' AND o.type_result;
PREPARE h_details(uuid, bigint[], text[]) AS
  SELECT observable_id, module, details FROM analysis.results
  WHERE root_id = $1 AND observable_id = ANY($2) AND module = ANY($3);
-- B2, the change: `takes::held`
PREPARE c_held(uuid, bigint[], text, bool, bool, text[]) AS
  SELECT o.id, (o.redirection_type IS NOT NULL), (o.depth = 0), o.type_result,
         f.path, f.yara_meta, f.role, s.size,
         t.description, t.mime, t.is_ole_file, t.is_rtf_file, t.has_pdf_marker, t.is_pe_file,
         t.is_zip_file, t.is_jar_file, t.is_x509, t.is_lnk_file, t.is_email_file, t.tests, t.javascript,
         (SELECT json_agg(json_build_array(r.kind, r.target_type, r.target_value)
                          ORDER BY r.kind, r.target_type, r.target_value)
          FROM analysis.relationships r
          WHERE r.root_id = o.root_id AND r.observable_id = o.id),
         CASE WHEN $4 THEN ARRAY(
             SELECT m.module FROM (
                 SELECT r.module, min(a.id) AS first
                 FROM analysis.result_additions a
                 JOIN analysis.results r ON r.id = a.result_id
                 WHERE a.root_id = o.root_id AND a.observable_id = o.id
                 GROUP BY r.module) m
             ORDER BY m.first) END,
         CASE WHEN $5 THEN (
             SELECT json_agg(json_build_array(d.directive, d.source))
             FROM (SELECT DISTINCT directive, source FROM analysis.directive_sources
                   WHERE root_id = o.root_id AND observable_id = o.id
                     AND source <> 'unrecorded') d) END,
         (SELECT jsonb_object_agg(r.module, r.details) FROM analysis.results r
          WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = ANY($6))
  FROM analysis.observables o
  LEFT JOIN LATERAL (
      SELECT path, yara_meta, role FROM analysis.files
      WHERE root_id = o.root_id AND observable_id = o.id
      ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1
  ) f ON o.type = 'file'
  LEFT JOIN store.objects s ON o.type = 'file' AND s.pool = $3 AND s.sha256 = o.value
  LEFT JOIN store.file_types t ON f.path IS NOT NULL AND t.sha256 = o.value
  WHERE o.root_id = $1 AND o.id = ANY($2);

-- B3, HEAD: the pre rules' head, the touched observables and their files
PREPARE h_head(uuid) AS
  SELECT origin ->> 'alert_type', origin ->> 'queue',
         CASE WHEN jsonb_typeof(origin -> 'tags') = 'array'
              THEN ARRAY(SELECT jsonb_array_elements_text(origin -> 'tags')) END,
         tags, observables_added, results_added
  FROM analysis.roots WHERE id = $1;
PREPARE h_nodes(uuid, bigint[], text, text) AS
  SELECT o.id, o.type, o.value, o.tags, o.directives, o.display_type, o.display_value, o.ignored, o.time,
         o.limit_modules, o.exclude_modules,
         (SELECT r.details FROM analysis.results r
          WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = $3),
         ARRAY(SELECT t.module FROM (
                   SELECT t.id, t.module FROM queue.tasks t
                   WHERE t.root_id = o.root_id AND t.observable_id = o.id
                     AND t.state = 'done' AND t.module <> $4
                     AND (SELECT r.id FROM analysis.results r
                          WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                            AND r.module = t.module) IS NULL
                   OFFSET 0) t
               ORDER BY t.id)
  FROM analysis.observables o WHERE o.root_id = $1 AND o.id = ANY($2) ORDER BY o.id;
PREPARE h_files(uuid, bigint[]) AS
  SELECT observable_id, path, yara_meta FROM analysis.files
  WHERE root_id = $1 AND observable_id = ANY($2)
  ORDER BY observable_id, analyzed DESC, depth, path COLLATE "C";
-- B3, the change: `hooks::head_and_nodes`
PREPARE c_part(uuid, bigint[], text, text) AS
  SELECT h.*, n.*
  FROM (SELECT origin ->> 'alert_type' AS alert_type, origin ->> 'queue' AS queue,
               CASE WHEN jsonb_typeof(origin -> 'tags') = 'array'
                    THEN ARRAY(SELECT jsonb_array_elements_text(origin -> 'tags'))
               END AS root_tags,
               tags AS core_tags, observables_added, results_added
        FROM analysis.roots WHERE id = $1) h
  LEFT JOIN (
      SELECT o.id, o.type AS kind, o.value, o.tags, o.directives, o.display_type,
             o.display_value, o.ignored, o.time, o.limit_modules, o.exclude_modules,
             (SELECT r.details FROM analysis.results r
              WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = $3)
               AS modifier,
             ARRAY(SELECT t.module FROM (
                       SELECT t.id, t.module FROM queue.tasks t
                       WHERE t.root_id = o.root_id AND t.observable_id = o.id
                         AND t.state = 'done' AND t.module <> $4
                         AND (SELECT r.id FROM analysis.results r
                              WHERE r.root_id = t.root_id
                                AND r.observable_id = t.observable_id
                                AND r.module = t.module) IS NULL
                       OFFSET 0) t
                   ORDER BY t.id) AS no_analysis,
             (SELECT json_agg(json_build_array(f.path, f.yara_meta)
                              ORDER BY f.analyzed DESC, f.depth, f.path COLLATE "C")
              FROM analysis.files f
              WHERE f.root_id = o.root_id AND f.observable_id = o.id) AS files
      FROM analysis.observables o WHERE o.root_id = $1 AND o.id = ANY($2)
  ) n ON true
  ORDER BY n.id;

\set big '00000000-0000-0000-0000-000000000006'
\set ids '{619981,619982,619983,619984,619985,619986,619987,619988,619989,619990,619991,619992,619993,619994,619995,619996,619997,619998,619999,620000}'
\set files '{}'
SELECT array_agg(value) AS files FROM analysis.observables WHERE id = ANY(:'ids') AND type = 'file' \gset files_
\set explain 'EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF)'

-- every statement under one plan mode; `\ir` would need a file, so the list is repeated by \gexec
CREATE TEMP TABLE runs (n numeric, label text, statement text);
INSERT INTO runs VALUES
  (1, 'B1 HEAD observables, scoped', format('EXECUTE h_observables(%L, %L)', :'big', :'ids')),
  (2, 'B1 HEAD results, scoped', format('EXECUTE h_results(%L, %L)', :'big', :'ids')),
  (3, 'B1 HEAD tasks, scoped', format('EXECUTE h_tasks(%L, %L, false)', :'big', :'ids')),
  (4, 'B1 change, scoped', format('EXECUTE c_eligibility(%L, %L, false)', :'big', :'ids')),
  (5, 'B1 HEAD observables, whole root', format('EXECUTE h_observables(%L, NULL)', :'big')),
  (6, 'B1 HEAD results, whole root', format('EXECUTE h_results(%L, NULL)', :'big')),
  (7, 'B1 HEAD tasks, whole root', format('EXECUTE h_tasks(%L, NULL, false)', :'big')),
  (8, 'B1 change, whole root', format('EXECUTE c_eligibility(%L, NULL, false)', :'big')),
  (8.5, 'B1 as JSON, whole root', format('EXECUTE j_eligibility(%L, NULL, false)', :'big')),
  (9, 'B2 HEAD observables', format('EXECUTE h_held(%L, %L, %L)', :'big', :'ids', 'alert_files')),
  (10, 'B2 HEAD types', format('EXECUTE h_facts(%L)', :'files_files')),
  (11, 'B2 HEAD relationships', format('EXECUTE h_relationships(%L, %L)', :'big', :'ids')),
  (12, 'B2 HEAD added by', format('EXECUTE h_added_by(%L, %L)', :'big', :'ids')),
  (13, 'B2 HEAD directive sources', format('EXECUTE h_sources(%L, %L)', :'big', :'ids')),
  (14, 'B2 HEAD file_type results', format('EXECUTE h_typed(%L, %L)', :'big', :'ids')),
  (15, 'B2 HEAD results', format('EXECUTE h_details(%L, %L, %L)', :'big', :'ids', '{file_type,mod0}')),
  (16, 'B2 change', format('EXECUTE c_held(%L, %L, %L, true, true, %L)', :'big', :'ids', 'alert_files', '{file_type,mod0}')),
  (17, 'B3 HEAD head', format('EXECUTE h_head(%L)', :'big')),
  (18, 'B3 HEAD observables', format('EXECUTE h_nodes(%L, %L, %L, %L)', :'big', :'ids', 'observable_modifier', 'file_type')),
  (19, 'B3 HEAD files', format('EXECUTE h_files(%L, %L)', :'big', :'ids')),
  (20, 'B3 change', format('EXECUTE c_part(%L, %L, %L, %L)', :'big', :'ids', 'observable_modifier', 'file_type'));

-- planning and execution, ms, the median of 21 runs of each statement under one plan mode: EXPLAIN
-- EXECUTE's "Planning Time" is the plan cache's (a custom plan made, or the generic one taken; the
-- generic one is made at the first run, which the median leaves out), its "Execution Time" the run's
CREATE FUNCTION pg_temp.timed(mode text) RETURNS TABLE (n numeric, label text, planning numeric,
                                                       execution numeric, summed numeric)
LANGUAGE plpgsql AS $$
DECLARE
  r record;
  plan json;
  p numeric[];
  e numeric[];
  b numeric[];
BEGIN
  PERFORM set_config('plan_cache_mode', mode, false);
  FOR r IN SELECT * FROM runs WHERE runs.n <> 8.5 ORDER BY runs.n LOOP
    p := '{}';
    e := '{}';
    b := '{}';
    FOR i IN 1..21 LOOP
      EXECUTE 'EXPLAIN (ANALYZE, TIMING OFF, SUMMARY, FORMAT JSON) ' || r.statement INTO plan;
      p := p || (plan -> 0 ->> 'Planning Time')::numeric;
      e := e || (plan -> 0 ->> 'Execution Time')::numeric;
      b := b || (p[i] + e[i]);
    END LOOP;
    n := r.n;
    label := r.label;
    planning := (SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY x) FROM unnest(p) x);
    execution := (SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY x) FROM unnest(e) x);
    summed := (SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY x) FROM unnest(b) x);
    RETURN NEXT;
  END LOOP;
END
$$;
\set timed 'SELECT c.label, c.planning AS "custom: plan", c.execution AS "exec", c.summed AS "both", g.planning AS "generic: plan", g.execution AS "exec", g.summed AS "both" FROM pg_temp.timed(''force_custom_plan'') c JOIN pg_temp.timed(''force_generic_plan'') g USING (n) ORDER BY c.n'

\echo ######## STALE
:timed;
SET plan_cache_mode = force_custom_plan;
SELECT format('SELECT %L AS "#### custom"', label), :'explain' || ' ' || statement FROM runs ORDER BY n \gexec
SET plan_cache_mode = force_generic_plan;
SELECT format('SELECT %L AS "#### generic"', label), :'explain' || ' ' || statement FROM runs ORDER BY n \gexec
\echo ######## FRESH
VACUUM ANALYZE analysis.observables, analysis.results, analysis.result_additions, analysis.relationships,
               analysis.directive_sources, analysis.files, queue.tasks, store.objects, store.file_types;
SET plan_cache_mode = force_custom_plan;
SELECT format('SELECT %L AS "#### custom"', label), :'explain' || ' ' || statement FROM runs ORDER BY n \gexec
SET plan_cache_mode = force_generic_plan;
SELECT format('SELECT %L AS "#### generic"', label), :'explain' || ' ' || statement FROM runs ORDER BY n \gexec
:timed;
