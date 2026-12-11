-- Cap per-column MCV lists on `root_id` to one entry (issue #37,
-- docs/measurements/task-cost.md).
--
-- With PostgreSQL's default statistics target (100), `root_id` lists up to 100 most-common roots.
-- Whenever the database holds 100 or fewer analyzed roots, or heavy skew lets the largest roots
-- take almost all of the MCV frequency, a root created after the last ANALYZE has remaining
-- selectivity near zero and is estimated at one row. On a one-row estimate, a scan by `root_id`
-- alone ties with a scan by `(root_id, id)` or `(root_id, observable_id)` and wins the tie,
-- turning joins into a scan of the whole root per outer row.
--
-- `SET STATISTICS 1` keeps at most one MCV while ANALYZE still estimates `n_distinct` from the
-- table's sample, so once at least two roots are analyzed any un-analyzed root is estimated at
-- the mean size of the non-MCV roots instead of one row. Catalog-only: each ALTER acquires
-- ShareUpdateExclusiveLock (does not block reads or writes) and takes effect at the next ANALYZE.
-- Bound the lock wait so a rolling deploy fails fast if autovacuum holds ShareUpdateExclusiveLock.
SET LOCAL lock_timeout = '5s';

ALTER TABLE analysis.observables ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.results ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.result_additions ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.files ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.relationships ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.directive_sources ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE analysis.detections ALTER COLUMN root_id SET STATISTICS 1;
ALTER TABLE queue.tasks ALTER COLUMN root_id SET STATISTICS 1;
