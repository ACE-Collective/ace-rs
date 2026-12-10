-- Persisted per-alert remediation coverage and per-source filter states (issue #64).
--
-- Previously, remediation coverage was computed on read in Rust (`assemble_coverage`) and
-- duplicated in SQL (`analysis.remediation_states`, `analysis.remediation_matches`, migration
-- 0100) so the alert list's Remediation filter could evaluate it in one query. Now
-- `ace_core::remediation_coverage` computes coverage once in Rust inside the same transaction
-- as the action or `email_delivery` observable write that changes it, and persists both the
-- alert's full `Coverage` (`queue.remediation_coverage`, read by the column, event page, and
-- timeline) and its non-'none' per-source filter states (`queue.remediation_coverage_states`,
-- read by `analysis.filtered_alerts`).
--
-- Both tables live in `queue`, which `ace_rs_ai` (migration 0064) cannot use. Two thin lookup
-- functions in `analysis` carry `STRICT` and `SET search_path = pg_catalog, pg_temp` so
-- `analysis.filtered_alerts` (which omits `SET search_path` so PostgreSQL inlines it) still
-- plans and runs for `ace_rs_ai` under `force_generic_plan` when no Remediation filter is set,
-- while refusing `ace_rs_ai` with `permission denied` if one is supplied. Neither function
-- duplicates the coverage rule; both only look up persisted rows.

SET LOCAL lock_timeout = '5s';

CREATE TABLE queue.remediation_coverage (
    root_id uuid PRIMARY KEY REFERENCES analysis.roots (id) ON DELETE CASCADE,
    coverage jsonb NOT NULL
);

CREATE TABLE queue.remediation_coverage_states (
    root_id uuid NOT NULL REFERENCES analysis.roots (id) ON DELETE CASCADE,
    source text NOT NULL CHECK (length(source) BETWEEN 1 AND 64),
    state text NOT NULL CHECK (state IN (
        'failed',
        'not_in_mailbox',
        'remediated',
        'partial',
        'remediating',
        'watching',
        'not_remediated'
    )),
    PRIMARY KEY (root_id, source)
);

CREATE INDEX remediation_coverage_states_by_source_state
    ON queue.remediation_coverage_states (source, state, root_id);

-- Alerts matching any non-'none' `(source, state)` pair in a Remediation filter.
CREATE FUNCTION analysis.remediation_coverage_matching(sources text[], states text[])
    RETURNS TABLE (root_id uuid)
    LANGUAGE sql STABLE STRICT PARALLEL SAFE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT c.root_id
    FROM unnest(sources, states) AS p(source, state)
    JOIN queue.remediation_coverage_states c
      ON c.source = p.source AND c.state = p.state
    WHERE p.state <> 'none'
$$;

-- Alerts that do NOT match a Remediation filter containing at least one `(source, 'none')`
-- pair: they have a non-'none' row for every 'none'-requested source and match none of the
-- non-'none' pairs.
CREATE FUNCTION analysis.remediation_coverage_excluded(sources text[], states text[])
    RETURNS TABLE (root_id uuid)
    LANGUAGE sql STABLE STRICT PARALLEL SAFE
    SET search_path = pg_catalog, pg_temp AS $$
    WITH pairs AS (
        SELECT DISTINCT p.source, p.state FROM unnest(sources, states) AS p(source, state)
    ),
    none_sources AS (
        SELECT source FROM pairs WHERE state = 'none'
    ),
    active_for_all_none AS (
        SELECT c.root_id
        FROM queue.remediation_coverage_states c
        JOIN none_sources ns ON ns.source = c.source
        GROUP BY c.root_id
        HAVING count(*) = (SELECT count(*) FROM none_sources)
    )
    SELECT a.root_id
    FROM active_for_all_none a
    WHERE NOT EXISTS (
        SELECT 1
        FROM pairs p
        JOIN queue.remediation_coverage_states m
          ON m.root_id = a.root_id AND m.source = p.source AND m.state = p.state
        WHERE p.state <> 'none'
    )
$$;

-- Replace `analysis.filtered_alerts` (migration 0110) so the Remediation filter reads
-- `queue.remediation_coverage_states` through the two `STRICT` lookup functions above.
CREATE OR REPLACE FUNCTION analysis.filtered_alerts(f jsonb) RETURNS SETOF analysis.roots
    LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH rem_in_match AS MATERIALIZED (
        SELECT x.root_id
        FROM analysis.remediation_coverage_matching(
            CASE WHEN NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[])))
                 THEN analysis.jsonb_texts(f -> 'remediation' -> 'sources') END,
            CASE WHEN NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[])))
                 THEN analysis.jsonb_texts(f -> 'remediation' -> 'states') END
        ) x
    ),
    rem_in_excl AS MATERIALIZED (
        SELECT x.root_id
        FROM analysis.remediation_coverage_excluded(
            CASE WHEN 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[]))
                 THEN analysis.jsonb_texts(f -> 'remediation' -> 'sources') END,
            CASE WHEN 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[]))
                 THEN analysis.jsonb_texts(f -> 'remediation' -> 'states') END
        ) x
    ),
    rem_out_match AS MATERIALIZED (
        SELECT x.root_id
        FROM analysis.remediation_coverage_matching(
            CASE WHEN NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[])))
                 THEN analysis.jsonb_texts(f -> 'not_remediation' -> 'sources') END,
            CASE WHEN NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[])))
                 THEN analysis.jsonb_texts(f -> 'not_remediation' -> 'states') END
        ) x
    ),
    rem_out_excl AS MATERIALIZED (
        SELECT x.root_id
        FROM analysis.remediation_coverage_excluded(
            CASE WHEN 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[]))
                 THEN analysis.jsonb_texts(f -> 'not_remediation' -> 'sources') END,
            CASE WHEN 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[]))
                 THEN analysis.jsonb_texts(f -> 'not_remediation' -> 'states') END
        ) x
    )
    SELECT r.*
    FROM analysis.roots r
    WHERE r.alerted_at IS NOT NULL
      -- Alert Date, Event Date, and Disposition Date: any of the windows, or none
      AND (f -> 'alert_date' IS NULL OR EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'alert_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'alert_date' -> 'ends')
            ) w(s, e)
            WHERE r.alerted_at BETWEEN w.s AND w.e))
      AND (f -> 'not_alert_date' IS NULL OR NOT EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'not_alert_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'not_alert_date' -> 'ends')
            ) w(s, e)
            WHERE r.alerted_at BETWEEN w.s AND w.e))
      AND (f -> 'event_date' IS NULL OR EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'event_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'event_date' -> 'ends')
            ) w(s, e)
            WHERE r.event_time BETWEEN w.s AND w.e))
      AND (f -> 'not_event_date' IS NULL OR NOT EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'not_event_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'not_event_date' -> 'ends')
            ) w(s, e)
            WHERE r.event_time BETWEEN w.s AND w.e))
      AND (f -> 'disposition_date' IS NULL OR EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'disposition_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'disposition_date' -> 'ends')
            ) w(s, e)
            WHERE r.dispositioned_at BETWEEN w.s AND w.e))
      AND (f -> 'not_disposition_date' IS NULL OR NOT EXISTS (
            SELECT FROM unnest(
                analysis.jsonb_timestamptzs(f -> 'not_disposition_date' -> 'starts'),
                analysis.jsonb_timestamptzs(f -> 'not_disposition_date' -> 'ends')
            ) w(s, e)
            WHERE r.dispositioned_at BETWEEN w.s AND w.e))
      -- Description: contains any, case-insensitive
      AND (f -> 'description' IS NULL
           OR r.description ILIKE ANY (analysis.jsonb_texts(f -> 'description')))
      AND (f -> 'not_description' IS NULL
           OR NOT r.description ILIKE ANY (analysis.jsonb_texts(f -> 'not_description')))
      -- Disposition, with OPEN for none
      AND (f -> 'disposition' IS NULL
           OR COALESCE(r.disposition, 'OPEN') = ANY (analysis.jsonb_texts(f -> 'disposition')))
      AND (f -> 'not_disposition' IS NULL
           OR NOT COALESCE(r.disposition, 'OPEN') = ANY (analysis.jsonb_texts(f -> 'not_disposition')))
      -- Disposition By: the name the row recorded, or None for no disposition
      AND (f -> 'disposition_by' IS NULL
           OR (r.dispositioned_by ->> 'name') = ANY (
               COALESCE(analysis.jsonb_texts(f -> 'disposition_by' -> 'names'), '{}'::text[]))
           OR (COALESCE((f -> 'disposition_by' ->> 'none')::boolean, false)
               AND r.dispositioned_by IS NULL))
      AND (f -> 'not_disposition_by' IS NULL OR NOT COALESCE(
           (r.dispositioned_by ->> 'name') = ANY (
               COALESCE(analysis.jsonb_texts(f -> 'not_disposition_by' -> 'names'), '{}'::text[]))
           OR (COALESCE((f -> 'not_disposition_by' ->> 'none')::boolean, false)
               AND r.dispositioned_by IS NULL), false))
      -- Observable: a (type, value) the alert holds, '' for any type
      AND (f -> 'observable' IS NULL OR EXISTS (
            SELECT FROM analysis.observables o
            JOIN unnest(
                analysis.jsonb_texts(f -> 'observable' -> 'types'),
                analysis.jsonb_texts(f -> 'observable' -> 'values')
            ) p(t, v)
              ON (p.t = '' OR o.type = p.t)
             AND o.value_hash = analysis.value_hash(p.v) AND o.value = p.v
            WHERE o.root_id = r.id))
      AND (f -> 'not_observable' IS NULL OR NOT EXISTS (
            SELECT FROM analysis.observables o
            JOIN unnest(
                analysis.jsonb_texts(f -> 'not_observable' -> 'types'),
                analysis.jsonb_texts(f -> 'not_observable' -> 'values')
            ) p(t, v)
              ON (p.t = '' OR o.type = p.t)
             AND o.value_hash = analysis.value_hash(p.v) AND o.value = p.v
            WHERE o.root_id = r.id))
      -- Tag: on the root, any of its observables, or its results, * matching anything
      AND (f -> 'tag' IS NULL
           OR EXISTS (SELECT FROM unnest(r.tags) t(tag)
                      WHERE t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'tag')))
           OR EXISTS (SELECT FROM analysis.observables o, unnest(o.tags) t(tag)
                      WHERE o.root_id = r.id AND t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'tag')))
           OR EXISTS (SELECT FROM analysis.results x, unnest(x.tags) t(tag)
                      WHERE x.root_id = r.id AND t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'tag'))))
      AND (f -> 'not_tag' IS NULL OR NOT (
           EXISTS (SELECT FROM unnest(r.tags) t(tag)
                   WHERE t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'not_tag')))
           OR EXISTS (SELECT FROM analysis.observables o, unnest(o.tags) t(tag)
                   WHERE o.root_id = r.id AND t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'not_tag')))
           OR EXISTS (SELECT FROM analysis.results x, unnest(x.tags) t(tag)
                      WHERE x.root_id = r.id AND t.tag ILIKE ANY (analysis.jsonb_texts(f -> 'not_tag')))))
      -- Observable Pattern: one of the (type, value)s its patterns matched
      AND (f -> 'observable_pattern' IS NULL OR EXISTS (
            SELECT FROM analysis.observables o
            JOIN unnest(
                analysis.jsonb_texts(f -> 'observable_pattern' -> 'types'),
                analysis.jsonb_texts(f -> 'observable_pattern' -> 'values')
            ) p(t, v)
              ON o.type = p.t
             AND o.value_hash = analysis.value_hash(p.v) AND o.value = p.v
            WHERE o.root_id = r.id))
      AND (f -> 'not_observable_pattern' IS NULL OR NOT EXISTS (
            SELECT FROM analysis.observables o
            JOIN unnest(
                analysis.jsonb_texts(f -> 'not_observable_pattern' -> 'types'),
                analysis.jsonb_texts(f -> 'not_observable_pattern' -> 'values')
            ) p(t, v)
              ON o.type = p.t
             AND o.value_hash = analysis.value_hash(p.v) AND o.value = p.v
            WHERE o.root_id = r.id))
      -- Analysis: a result of one of the modules
      AND (f -> 'analysis' IS NULL OR EXISTS (
            SELECT FROM analysis.results x
            WHERE x.root_id = r.id AND x.module = ANY (analysis.jsonb_texts(f -> 'analysis'))))
      AND (f -> 'not_analysis' IS NULL OR NOT EXISTS (
            SELECT FROM analysis.results x
            WHERE x.root_id = r.id AND x.module = ANY (analysis.jsonb_texts(f -> 'not_analysis'))))
      -- Detection Point: a detection by the signature, '' for any version
      AND (f -> 'detection_point' IS NULL OR EXISTS (
            SELECT FROM analysis.detections d
            JOIN unnest(
                analysis.jsonb_texts(f -> 'detection_point' -> 'uuids'),
                analysis.jsonb_texts(f -> 'detection_point' -> 'versions')
            ) g(u, v)
              ON lower(d.signature_uuid) = g.u
             AND (g.v = '' OR d.signature_version = g.v)
            WHERE d.root_id = r.id))
      AND (f -> 'not_detection_point' IS NULL OR NOT EXISTS (
            SELECT FROM analysis.detections d
            JOIN unnest(
                analysis.jsonb_texts(f -> 'not_detection_point' -> 'uuids'),
                analysis.jsonb_texts(f -> 'not_detection_point' -> 'versions')
            ) g(u, v)
              ON lower(d.signature_uuid) = g.u
             AND (g.v = '' OR d.signature_version = g.v)
            WHERE d.root_id = r.id))
      -- Queue: the alert's, $USER_QUEUE standing for the viewer's own (7.13)
      AND (f -> 'queue' IS NULL OR r.queue = ANY (analysis.jsonb_texts(f -> 'queue'))
           OR ('$USER_QUEUE' = ANY (analysis.jsonb_texts(f -> 'queue')) AND COALESCE(r.queue = (
                 SELECT u.queue FROM service.users u WHERE u.id = (f ->> 'viewer')::uuid), false)))
      AND (f -> 'not_queue' IS NULL OR NOT (r.queue = ANY (analysis.jsonb_texts(f -> 'not_queue'))
           OR ('$USER_QUEUE' = ANY (analysis.jsonb_texts(f -> 'not_queue')) AND COALESCE(r.queue = (
                 SELECT u.queue FROM service.users u WHERE u.id = (f ->> 'viewer')::uuid), false))))
      -- Owner: what the owner is called or their username, None for nobody, and $USER for viewer (7.17)
      AND (f -> 'owner' IS NULL
           OR (COALESCE((f -> 'owner' ->> 'none')::boolean, false) AND r.owner_id IS NULL)
           OR EXISTS (SELECT FROM service.users u
                      WHERE u.id = r.owner_id
                        AND (COALESCE(u.display_name, u.username::text) = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'owner' -> 'names'), '{}'::text[]))
                             OR u.username::text = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'owner' -> 'names'), '{}'::text[]))
                             OR ('$USER' = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'owner' -> 'names'), '{}'::text[]))
                                 AND u.id = (f ->> 'viewer')::uuid))))
      AND (f -> 'not_owner' IS NULL OR NOT (
           (COALESCE((f -> 'not_owner' ->> 'none')::boolean, false) AND r.owner_id IS NULL)
           OR EXISTS (SELECT FROM service.users u
                      WHERE u.id = r.owner_id
                        AND (COALESCE(u.display_name, u.username::text) = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'not_owner' -> 'names'), '{}'::text[]))
                             OR u.username::text = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'not_owner' -> 'names'), '{}'::text[]))
                             OR ('$USER' = ANY (
                                 COALESCE(analysis.jsonb_texts(f -> 'not_owner' -> 'names'), '{}'::text[]))
                                 AND u.id = (f ->> 'viewer')::uuid)))))
      -- Unconfirmed Detections: an inherited TP of several signatures (7.14)
      AND (f -> 'unconfirmed_detections' IS NULL
           OR ('True' = ANY (analysis.jsonb_texts(f -> 'unconfirmed_detections')) AND EXISTS (
            SELECT FROM analysis.detections d
            LEFT JOIN analysis.detection_verdicts v ON v.detection_id = d.id
            WHERE d.root_id = r.id
              AND analysis.detection_verdict_source(
                    r.disposition,
                    COALESCE(analysis.jsonb_texts(f -> 'tp_dispositions'), '{}'::text[]),
                    COALESCE(analysis.jsonb_texts(f -> 'fp_dispositions'), '{}'::text[]),
                    v.verdict,
                    EXISTS (SELECT FROM analysis.detections x
                            WHERE x.root_id = d.root_id
                              AND x.signature_uuid IS DISTINCT FROM d.signature_uuid),
                    svs.unreviewed_run(d.root_id))
                  = 'inherited_multi'))
           OR ('False' = ANY (analysis.jsonb_texts(f -> 'unconfirmed_detections')) AND NOT EXISTS (
            SELECT FROM analysis.detections d
            LEFT JOIN analysis.detection_verdicts v ON v.detection_id = d.id
            WHERE d.root_id = r.id
              AND analysis.detection_verdict_source(
                    r.disposition,
                    COALESCE(analysis.jsonb_texts(f -> 'tp_dispositions'), '{}'::text[]),
                    COALESCE(analysis.jsonb_texts(f -> 'fp_dispositions'), '{}'::text[]),
                    v.verdict,
                    EXISTS (SELECT FROM analysis.detections x
                            WHERE x.root_id = d.root_id
                              AND x.signature_uuid IS DISTINCT FROM d.signature_uuid),
                    svs.unreviewed_run(d.root_id))
                  = 'inherited_multi')))
      AND (f -> 'not_unconfirmed_detections' IS NULL OR NOT (
           ('True' = ANY (analysis.jsonb_texts(f -> 'not_unconfirmed_detections')) AND EXISTS (
            SELECT FROM analysis.detections d
            LEFT JOIN analysis.detection_verdicts v ON v.detection_id = d.id
            WHERE d.root_id = r.id
              AND analysis.detection_verdict_source(
                    r.disposition,
                    COALESCE(analysis.jsonb_texts(f -> 'tp_dispositions'), '{}'::text[]),
                    COALESCE(analysis.jsonb_texts(f -> 'fp_dispositions'), '{}'::text[]),
                    v.verdict,
                    EXISTS (SELECT FROM analysis.detections x
                            WHERE x.root_id = d.root_id
                              AND x.signature_uuid IS DISTINCT FROM d.signature_uuid),
                    svs.unreviewed_run(d.root_id))
                  = 'inherited_multi'))
           OR ('False' = ANY (analysis.jsonb_texts(f -> 'not_unconfirmed_detections')) AND NOT EXISTS (
            SELECT FROM analysis.detections d
            LEFT JOIN analysis.detection_verdicts v ON v.detection_id = d.id
            WHERE d.root_id = r.id
              AND analysis.detection_verdict_source(
                    r.disposition,
                    COALESCE(analysis.jsonb_texts(f -> 'tp_dispositions'), '{}'::text[]),
                    COALESCE(analysis.jsonb_texts(f -> 'fp_dispositions'), '{}'::text[]),
                    v.verdict,
                    EXISTS (SELECT FROM analysis.detections x
                            WHERE x.root_id = d.root_id
                              AND x.signature_uuid IS DISTINCT FROM d.signature_uuid),
                    svs.unreviewed_run(d.root_id))
                  = 'inherited_multi'))))
      -- Remediation: persisted coverage states per source (`queue.remediation_coverage_states`);
      -- an alert with no row for a source is 'none'. Kept as separate top-level boolean clauses
      -- (not CASE) so PostgreSQL folds the inactive branch away and pulls IN / NOT EXISTS into
      -- a semi-join or anti-join.
      AND (f -> 'remediation' IS NULL
           OR 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[]))
           OR r.id IN (SELECT x.root_id FROM rem_in_match x))
      AND (f -> 'remediation' IS NULL
           OR NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[])))
           OR NOT EXISTS (SELECT 1 FROM rem_in_excl x WHERE x.root_id = r.id))
      AND (f -> 'not_remediation' IS NULL
           OR 'none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[]))
           OR NOT EXISTS (SELECT 1 FROM rem_out_match x WHERE x.root_id = r.id))
      AND (f -> 'not_remediation' IS NULL
           OR NOT ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[])))
           OR r.id IN (SELECT x.root_id FROM rem_out_excl x))
$$;

DROP FUNCTION analysis.remediation_matches(text[], text[]);
DROP FUNCTION analysis.remediation_states(text);
