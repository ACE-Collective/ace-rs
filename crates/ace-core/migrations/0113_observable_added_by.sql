-- Who manually added an observable to an existing alert (`Service::add_observable`, issue #61):
-- the actor JSON (`RecordedActor`), NULL for observables added at submission or by a module's
-- result. The row's `created_at` is when it was added. Additive and metadata-only on Postgres 11+.
ALTER TABLE analysis.observables ADD COLUMN added_by jsonb;
