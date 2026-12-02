\set ON_ERROR_STOP 1
-- A root of 19,000 observables in a binary tree (observable k added by a result on k / 2), each with one
-- result and three done tasks, two of them with no result, and one file, so within both of the caps
-- `hooks::slice` reads a part to (20,000 observables and 20,000 results); among 37 roots of 11,111
-- observables with two results each. `run` measures on the first.
SET session_replication_role = replica; -- skips the notify triggers while filling
CREATE TEMP TABLE spec AS
SELECT n AS rootno, ('00000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid AS id,
       CASE WHEN n = 1 THEN 19000 ELSE 11111 END AS size
FROM generate_series(1, 38) n;
INSERT INTO analysis.roots (id, analysis_mode, event_time_source, event_time, observables_added, results_added)
SELECT id, 'analysis', 'now', now(), size, CASE WHEN rootno = 1 THEN size ELSE 2*size END FROM spec;
INSERT INTO analysis.observables (id, root_id, type, value)
OVERRIDING SYSTEM VALUE
SELECT s.rootno*100000+k, s.id, CASE WHEN k=1 THEN 'file' ELSE 'ipv4' END, 'v'||s.rootno||'-'||k
FROM spec s, generate_series(1, s.size) k;
INSERT INTO analysis.results (id, root_id, observable_id, module, analysis_type, schema_version, details)
OVERRIDING SYSTEM VALUE
SELECT 2*(s.rootno*100000+k)+m, s.id, s.rootno*100000+k, CASE m WHEN 0 THEN 'mod_a' ELSE 'mod_b' END, 't', 1, '{}'
FROM spec s, generate_series(1, s.size) k,
     generate_series(0, CASE WHEN s.rootno = 1 THEN 0 ELSE 1 END) m;
INSERT INTO analysis.result_additions (id, root_id, result_id, observable_id)
OVERRIDING SYSTEM VALUE
SELECT s.rootno*100000+k, s.id, 2*(s.rootno*100000+k/2), s.rootno*100000+k
FROM spec s, generate_series(2, s.size) k;
INSERT INTO queue.tasks (id, root_id, observable_id, module, state)
OVERRIDING SYSTEM VALUE
SELECT 3*(s.rootno*100000+k)+m, s.id, s.rootno*100000+k, (ARRAY['mod_a','mod_b','mod_c'])[m+1], 'done'
FROM spec s, generate_series(1, s.size) k, generate_series(0,2) m;
INSERT INTO analysis.files (root_id, observable_id, path) SELECT id, rootno*100000+1, 'f'||rootno FROM spec;
SET session_replication_role = origin;
VACUUM ANALYZE;
