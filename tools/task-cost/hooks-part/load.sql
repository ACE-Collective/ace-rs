-- What `hooks::load` reads of the root: its head and six statements.
\set ON_ERROR_STOP 1
\set root 00000000-0000-0000-0000-000000000001
\o /dev/null
\timing on
\echo MARK
SELECT origin ->> 'alert_type', origin ->> 'queue', CASE WHEN jsonb_typeof(origin -> 'tags') = 'array' THEN ARRAY(SELECT jsonb_array_elements_text(origin -> 'tags')) END, tags, observables_added, results_added FROM analysis.roots WHERE id = $1 \bind :root \g
SELECT id, type, value, tags, directives, display_type, display_value, ignored, time, limit_modules, exclude_modules FROM analysis.observables WHERE root_id = $1 ORDER BY id LIMIT $2 \bind :root 20001 \g
SELECT observable_id, path, yara_meta FROM analysis.files WHERE root_id = $1 ORDER BY observable_id, analyzed DESC, depth, path COLLATE "C" \bind :root \g
SELECT id, observable_id, module, CASE WHEN $3 OR module = ANY($4) THEN details END AS details FROM analysis.results WHERE root_id = $1 ORDER BY id LIMIT $2 \bind :root 20001 false '{observable_modifier}' \g
SELECT o.id, f.path, t.description FROM analysis.observables o JOIN store.file_types t ON t.sha256 = o.value JOIN LATERAL (SELECT path FROM analysis.files WHERE root_id = o.root_id AND observable_id = o.id ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1) f ON true WHERE o.root_id = $1 AND o.type = 'file' AND o.type_result \bind :root \g
SELECT id, result_id, observable_id FROM analysis.result_additions WHERE root_id = $1 AND NOT ignored ORDER BY id \bind :root \g
SELECT t.observable_id, t.module FROM queue.tasks t WHERE t.root_id = $1 AND t.state = 'done' AND t.module <> $2 AND NOT EXISTS (SELECT 1 FROM analysis.results r WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id AND r.module = t.module) ORDER BY t.id \bind :root 'file_type' \g
