-- Supporting indexes for analysis cache inspection and invalidation (issue #79).
-- PostgreSQL does not support CREATE INDEX CONCURRENTLY on partitioned parent tables;
-- SET LOCAL lock_timeout bounds lock waits so the migration fails fast rather than
-- queuing behind active writers on a live database.
SET LOCAL lock_timeout = '5s';

-- Keyset-paged listing of active entries ordered newest-first.
CREATE INDEX IF NOT EXISTS results_created_id_idx
    ON cache.results (created_at DESC, id DESC);

-- Per-module counts, filtered listing, and batched per-module invalidation.
CREATE INDEX IF NOT EXISTS results_module_expires_idx
    ON cache.results (module, expires_at DESC, created_at DESC, id DESC);

-- Observable-scoped filtering and invalidation across or within a module.
CREATE INDEX IF NOT EXISTS results_observable_expires_idx
    ON cache.results (observable_type, observable_value, expires_at DESC);

-- Single-entry invalidation by id.
CREATE INDEX IF NOT EXISTS results_id_idx
    ON cache.results (id);
