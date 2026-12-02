-- How many observables and results have been added to a root (issue #22). At a landing, the
-- observable modifier's pre rules read only the part of the tree around what it touched
-- (`ace_core::hooks::slice`), which matches what the whole tree does only while the root is within the
-- caps the whole tree is read to (`ace_sdk::tree`'s MAX_TREE_OBSERVABLES and MAX_TREE_RESULTS). These
-- say so without counting the root's rows at each landing.
--
-- The writers count, once a transaction (`ace_core::tree::Added`): a landing, a submission and the
-- hooks add up the rows they inserted, an upsert's insert included and its update not, and update the
-- root's row once, which they hold already. A trigger per row would update the same row once per
-- insert, and a transaction's own versions of a row can't be pruned before it ends, so each update
-- would walk every version before it. A delete isn't counted, so after one a count is more than the
-- rows: that only makes the hooks read the whole tree. A root made before this migration has no
-- counts, and its hooks read the whole tree, as they did.
--
-- Nullable columns, so the table isn't rewritten. The ALTER's lock is short, but it can queue behind a
-- long transaction on the table, so one held that long fails the migration, which runs again on the
-- next start, rather than stopping the core's writes.
SET LOCAL lock_timeout = '5s';

ALTER TABLE analysis.roots
    ADD COLUMN observables_added bigint,
    ADD COLUMN results_added bigint;

-- a default only for the roots made from now on; the ones above stay unknown
ALTER TABLE analysis.roots
    ALTER COLUMN observables_added SET DEFAULT 0,
    ALTER COLUMN results_added SET DEFAULT 0;
