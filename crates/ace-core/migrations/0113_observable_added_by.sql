-- Who manually added an observable to an existing alert (`Service::add_observable`, issue #61):
-- the actor JSON (`RecordedActor`), NULL for observables added at submission or by a module's
-- result. The row's `created_at` is when it was added. Additive and metadata-only on Postgres 11+.
-- Bound the ALTER's lock wait so a rolling deploy never queues live reads and writes behind a
-- long query on `analysis.observables`.
SET LOCAL lock_timeout = '5s';

ALTER TABLE analysis.observables ADD COLUMN added_by jsonb;
