-- Supporting indexes for analysis cache inspection and invalidation (issue #79).
-- Parent indexes are created metadata-only (`ON ONLY`) so the migration takes ShareLock only on the
-- parent table and finishes immediately under `lock_timeout`. New partitions inherit them
-- automatically; `Db::migrate` builds and attaches indexes on existing child partitions outside a
-- transaction via `CREATE INDEX CONCURRENTLY` and `ALTER INDEX ... ATTACH PARTITION`.
SET LOCAL lock_timeout = '5s';

-- Keyset-paged listing of active entries ordered newest-first.
CREATE INDEX IF NOT EXISTS results_created_id_idx
    ON ONLY cache.results (created_at DESC, id DESC);

-- Per-module counts, filtered listing, and batched per-module invalidation.
CREATE INDEX IF NOT EXISTS results_module_expires_idx
    ON ONLY cache.results (module, expires_at DESC, created_at DESC, id DESC);

-- Observable-scoped invalidation across or within a module, hashed so long URLs stay under
-- PostgreSQL's 2,704-byte B-tree v4 tuple limit (matching `analysis.observables`).
CREATE INDEX IF NOT EXISTS results_observable_expires_idx
    ON ONLY cache.results (observable_type, analysis.value_hash(observable_value), expires_at DESC);

-- Single-entry invalidation by id.
CREATE INDEX IF NOT EXISTS results_id_idx
    ON ONLY cache.results (id);
