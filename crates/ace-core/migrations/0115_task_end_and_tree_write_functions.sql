-- Shared SQL functions for ending a task's run and writing a result's tree additions (issue #45).
--
-- Previously, the run-end bookkeeping on queue.tasks was duplicated across four UPDATE statements
-- (delay_in, retry_later, finish_ended, finish_storing), the result upsert was duplicated between
-- tree::store_result and Worker::finish_storing, and the five tree writes were duplicated between
-- their one-row writers and tree::add_from_result. Moving each write into a SQL function keeps
-- every column list, reset rule, and conflict handler in one place while keeping every batched
-- landing a single statement.
--
-- Purely additive (CREATE FUNCTION only): takes no table locks and leaves older code unaffected.

-- Computes a task's updated run totals when a run ends or delays. Resets totals when the root's
-- pass changes so each pass's metrics count only its own runs (migrations 0068 and 0088).
CREATE FUNCTION queue.ended_run(
    t queue.tasks,
    new_pass integer,
    added_analyze double precision,
    added_cpu double precision
) RETURNS TABLE (
    run_seconds double precision,
    runs integer,
    analyze_seconds double precision,
    cpu_seconds double precision,
    run_pass integer
)
LANGUAGE sql STABLE PARALLEL SAFE ROWS 1
AS $$
    SELECT
        CASE WHEN t.run_pass = new_pass THEN t.run_seconds ELSE 0 END
            + GREATEST(COALESCE(EXTRACT(EPOCH FROM now() - t.claimed_at)::float8, 0), 0),
        CASE WHEN t.run_pass = new_pass THEN t.runs ELSE 0 END + 1,
        queue.add_known(CASE WHEN t.run_pass = new_pass THEN t.analyze_seconds END, added_analyze),
        queue.add_known(CASE WHEN t.run_pass = new_pass THEN t.cpu_seconds END, added_cpu),
        new_pass
$$;

-- Stores a module's result for an observable, or replaces it when an earlier incomplete run wrote
-- one (PLAN.md decision 34). Called by tree::store_result and queue::Worker::finish_storing.
CREATE FUNCTION analysis.store_result(
    p_root_id uuid,
    p_observable_id bigint,
    p_module text,
    p_analysis_type text,
    p_schema_version integer,
    p_details jsonb,
    p_summary text,
    p_tags text[],
    p_error text,
    p_cached_at timestamptz,
    p_pivot_links jsonb
) RETURNS TABLE (id bigint, replaced boolean)
LANGUAGE sql VOLATILE ROWS 1
AS $$
    INSERT INTO analysis.results AS r
        (root_id, observable_id, module, analysis_type, schema_version, details, summary,
         tags, error, cached_at, pivot_links)
    VALUES (p_root_id, p_observable_id, p_module, p_analysis_type, p_schema_version,
            p_details, p_summary, p_tags, p_error, p_cached_at, p_pivot_links)
    ON CONFLICT (root_id, observable_id, module) DO UPDATE
        SET analysis_type = EXCLUDED.analysis_type,
            schema_version = EXCLUDED.schema_version,
            details = EXCLUDED.details,
            summary = EXCLUDED.summary,
            tags = EXCLUDED.tags,
            error = EXCLUDED.error,
            cached_at = EXCLUDED.cached_at,
            pivot_links = EXCLUDED.pivot_links
    RETURNING r.id, (xmax <> 0)
$$;

-- Inserts an observable into a root or merges into the existing row for (root_id, type,
-- value_hash). Called by tree::upsert_observable_unrefreshed and tree::add_from_result.
CREATE FUNCTION analysis.upsert_observable(
    p_root_id uuid,
    p_type text,
    p_value text,
    p_time timestamptz,
    p_tags text[],
    p_directives text[],
    p_exclude_modules text[],
    p_redirection_type text,
    p_redirection_value text,
    p_display_type text,
    p_depth integer,
    p_limit_modules text[]
) RETURNS TABLE (id bigint, inserted boolean)
LANGUAGE sql VOLATILE ROWS 1
AS $$
    INSERT INTO analysis.observables AS o
        (root_id, type, value, time, tags, directives, exclude_modules, redirection_type,
         redirection_value, display_type, depth, limit_modules)
    VALUES (p_root_id, p_type, p_value, p_time, p_tags, p_directives, p_exclude_modules,
            p_redirection_type, p_redirection_value, p_display_type, p_depth, p_limit_modules)
    ON CONFLICT (root_id, type, value_hash) DO UPDATE SET
        time = COALESCE(o.time, EXCLUDED.time),
        depth = LEAST(o.depth, EXCLUDED.depth),
        display_type = COALESCE(EXCLUDED.display_type, o.display_type),
        redirection_type = CASE
            WHEN o.redirection_value IS NULL
              OR (EXCLUDED.redirection_type, EXCLUDED.redirection_value)
                 < (o.redirection_type, o.redirection_value)
            THEN EXCLUDED.redirection_type ELSE o.redirection_type END,
        redirection_value = CASE
            WHEN o.redirection_value IS NULL
              OR (EXCLUDED.redirection_type, EXCLUDED.redirection_value)
                 < (o.redirection_type, o.redirection_value)
            THEN EXCLUDED.redirection_value ELSE o.redirection_value END,
        tags = analysis.merged(o.tags, EXCLUDED.tags),
        directives = analysis.merged(o.directives, EXCLUDED.directives),
        exclude_modules = analysis.merged(o.exclude_modules, EXCLUDED.exclude_modules),
        limit_modules = analysis.merged(o.limit_modules, EXCLUDED.limit_modules)
    RETURNING o.id, (xmax = 0)
$$;

-- Inserts relationships from an observable, skipping any already recorded. Called by
-- tree::add_relationships and tree::add_from_result.
CREATE FUNCTION analysis.add_relationships(
    p_root_id uuid,
    p_observable_id bigint,
    p_relationships jsonb
) RETURNS void
LANGUAGE sql VOLATILE
AS $$
    INSERT INTO analysis.relationships
        (root_id, observable_id, kind, target_type, target_value)
    SELECT p_root_id, p_observable_id, r.kind, r.target_type, r.target_value
    FROM jsonb_to_recordset(COALESCE(p_relationships, '[]'::jsonb))
        AS r (kind text, target_type text, target_value text)
    ON CONFLICT DO NOTHING
$$;

-- Records where an observable's directives came from, skipping duplicates. Called by
-- tree::record_directive_sources and tree::add_from_result.
CREATE FUNCTION analysis.record_directive_sources(
    p_root_id uuid,
    p_observable_id bigint,
    p_directives text[],
    p_source text,
    p_added_by text
) RETURNS void
LANGUAGE sql VOLATILE
AS $$
    INSERT INTO analysis.directive_sources
        (root_id, observable_id, directive, source, added_by)
    SELECT p_root_id, p_observable_id, d, p_source, p_added_by
    FROM unnest(p_directives) AS d
    ON CONFLICT DO NOTHING
$$;

-- Records a file observable's path in a root, merging yara_meta, depth, and role on conflict.
-- Called by tree::add_file_at and tree::add_from_result.
CREATE FUNCTION analysis.add_file(
    p_root_id uuid,
    p_observable_id bigint,
    p_path text,
    p_yara_meta text[],
    p_depth integer,
    p_role text
) RETURNS void
LANGUAGE sql VOLATILE
AS $$
    INSERT INTO analysis.files AS f
        (root_id, observable_id, path, yara_meta, depth, role)
    VALUES (p_root_id, p_observable_id, p_path, p_yara_meta, p_depth, p_role)
    ON CONFLICT (root_id, observable_id, path)
    DO UPDATE SET yara_meta = analysis.merged(f.yara_meta, EXCLUDED.yara_meta),
                  depth = LEAST(f.depth, EXCLUDED.depth),
                  role = COALESCE(f.role, EXCLUDED.role)
$$;

-- Records that a result added an observable, and under what path when it is a file. When
-- p_skip_existing is true (a replaced result), skips additions the result already recorded.
-- Called by tree::add_result_addition and tree::add_from_result.
CREATE FUNCTION analysis.add_result_addition(
    p_root_id uuid,
    p_result_id bigint,
    p_observable_id bigint,
    p_path text,
    p_skip_existing boolean DEFAULT false
) RETURNS void
LANGUAGE sql VOLATILE
AS $$
    INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path)
    SELECT p_root_id, p_result_id, p_observable_id, p_path
    WHERE NOT (
        p_skip_existing AND EXISTS (
            SELECT 1 FROM analysis.result_additions x
            WHERE x.root_id = p_root_id
              AND x.result_id = p_result_id
              AND x.observable_id = p_observable_id
              AND x.path IS NOT DISTINCT FROM p_path
        )
    )
$$;
