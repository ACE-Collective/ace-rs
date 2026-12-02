-- What `hooks::slice` reads for a `descendants` condition from the observable :start, its walk down
-- stopped at :limit rows (all when unset). The statements are slice's, each timed, with its arrays
-- bound as parameters; what the next statements take from a walk or a result is read again, untimed.
\set ON_ERROR_STOP 1
\set root 00000000-0000-0000-0000-000000000001
\if :{?limit}
\else
\set limit ALL
\endif
\set start_ids '{' :start '}'
\o /dev/null
\timing on
\echo MARK
SELECT origin ->> 'alert_type', origin ->> 'queue', CASE WHEN jsonb_typeof(origin -> 'tags') = 'array' THEN ARRAY(SELECT jsonb_array_elements_text(origin -> 'tags')) END, tags, observables_added, results_added FROM analysis.roots WHERE id = $1 \bind :root \g
SELECT o.id, o.type, o.value, o.tags, o.directives, o.display_type, o.display_value, o.ignored, o.time, o.limit_modules, o.exclude_modules, (SELECT r.details FROM analysis.results r WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = $3), ARRAY(SELECT t.module FROM (SELECT t.id, t.module FROM queue.tasks t WHERE t.root_id = o.root_id AND t.observable_id = o.id AND t.state = 'done' AND t.module <> $4 AND (SELECT r.id FROM analysis.results r WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id AND r.module = t.module) IS NULL OFFSET 0) t ORDER BY t.id) FROM analysis.observables o WHERE o.root_id = $1 AND o.id = ANY($2) ORDER BY o.id \bind :root :start_ids 'observable_modifier' 'file_type' \g
SELECT observable_id, path, yara_meta FROM analysis.files WHERE root_id = $1 AND observable_id = ANY($2) ORDER BY observable_id, analyzed DESC, depth, path COLLATE "C" \bind :root :start_ids \g
-- the walk down
WITH RECURSIVE down (id) AS (SELECT unnest($2::bigint[]) UNION SELECT below.observable_id FROM down, LATERAL (SELECT a.observable_id FROM analysis.result_additions a WHERE NOT a.ignored AND a.result_id = ANY(ARRAY(SELECT r.id FROM analysis.results r WHERE r.root_id = $1 AND r.observable_id = down.id)) OFFSET 0) below) SELECT id FROM down LIMIT :limit \bind :root :start_ids \g
\timing off
WITH RECURSIVE down (id) AS (SELECT unnest(:'start_ids'::bigint[]) UNION SELECT below.observable_id FROM down, LATERAL (SELECT a.observable_id FROM analysis.result_additions a WHERE NOT a.ignored AND a.result_id = ANY(ARRAY(SELECT r.id FROM analysis.results r WHERE r.root_id = :'root' AND r.observable_id = down.id)) OFFSET 0) below), walked AS (SELECT id FROM down LIMIT :limit) SELECT array_agg(id)::text AS below_ids, count(*) AS n FROM walked \gset
\echo below :n
\timing on
SELECT id, observable_id, module, CASE WHEN $4 OR module = ANY($5) THEN details END FROM analysis.results WHERE root_id = $1 AND observable_id = ANY($2) UNION SELECT id, observable_id, module, CASE WHEN $4 OR module = ANY($5) THEN details END FROM analysis.results WHERE id = ANY($3) ORDER BY 1 \bind :root :below_ids '{}' false '{observable_modifier}' \g
\timing off
SELECT array_agg(id)::text AS result_ids FROM analysis.results WHERE root_id = :'root' AND observable_id = ANY(:'below_ids'::bigint[]) \gset
\timing on
SELECT id, result_id, observable_id FROM analysis.result_additions WHERE result_id = ANY($1) AND NOT ignored ORDER BY id \bind :result_ids \g
-- add_nodes over what the walk reached, and its files and type results
SELECT o.id, o.type, o.value, o.tags, o.directives, o.display_type, o.display_value, o.ignored, o.time, o.limit_modules, o.exclude_modules, (SELECT r.details FROM analysis.results r WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = $3), ARRAY(SELECT t.module FROM (SELECT t.id, t.module FROM queue.tasks t WHERE t.root_id = o.root_id AND t.observable_id = o.id AND t.state = 'done' AND t.module <> $4 AND (SELECT r.id FROM analysis.results r WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id AND r.module = t.module) IS NULL OFFSET 0) t ORDER BY t.id) FROM analysis.observables o WHERE o.root_id = $1 AND o.id = ANY($2) ORDER BY o.id \bind :root :below_ids 'observable_modifier' 'file_type' \g
SELECT observable_id, path, yara_meta FROM analysis.files WHERE root_id = $1 AND observable_id = ANY($2) ORDER BY observable_id, analyzed DESC, depth, path COLLATE "C" \bind :root :below_ids \g
SELECT o.id, f.path, t.description FROM analysis.observables o JOIN store.file_types t ON t.sha256 = o.value JOIN LATERAL (SELECT path FROM analysis.files WHERE root_id = o.root_id AND observable_id = o.id ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1) f ON true WHERE o.root_id = $1 AND o.id = ANY($2) AND o.type = 'file' AND o.type_result \bind :root :below_ids \g
