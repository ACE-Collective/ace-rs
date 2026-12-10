-- The alert list's filter predicate (issue #98): one set-returning SQL function over
-- `analysis.roots`, analogous to `svs.run_matches` (migration 0054), so `alert_page` and
-- `alert_counts` apply the same conditions and remediation CTEs without duplicating inline SQL.
--
-- `f` is a single jsonb object of resolved filter inputs built by `ace_service::alerts`, so adding a
-- filter later replaces this function body without changing its signature. Omitted keys leave their
-- conditions inactive.
--
-- This function intentionally omits `SET search_path` so PostgreSQL inlines it into the calling query
-- and pushes outer predicates (such as search scope `r.id = ANY(...)`) and indexes onto
-- `analysis.roots`, `analysis.observables`, `analysis.results`, and `analysis.detections`.
-- `analysis.remediation_matches` keeps its own `STRICT` and `SET search_path` (migration 0100), so
-- `ace_rs_ai` (migration 0064) can plan and run queries calling `analysis.filtered_alerts` without a
-- remediation filter even under a generic plan, while still being refused access to `queue` if a
-- remediation filter is supplied.

CREATE FUNCTION analysis.jsonb_texts(j jsonb) RETURNS text[]
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE
        WHEN jsonb_typeof(j) = 'array' THEN ARRAY(SELECT jsonb_array_elements_text(j))
    END
$$;

CREATE FUNCTION analysis.jsonb_timestamptzs(j jsonb) RETURNS timestamptz[]
    LANGUAGE sql STABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE
        WHEN jsonb_typeof(j) = 'array'
        THEN ARRAY(SELECT e::timestamptz FROM jsonb_array_elements_text(j) AS e)
    END
$$;

CREATE FUNCTION analysis.filtered_alerts(f jsonb) RETURNS SETOF analysis.roots
    LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH remediation_in AS MATERIALIZED (
        SELECT * FROM analysis.remediation_matches(
            analysis.jsonb_texts(f -> 'remediation' -> 'sources'),
            analysis.jsonb_texts(f -> 'remediation' -> 'states')
        )
    ),
    remediation_out AS MATERIALIZED (
        SELECT * FROM analysis.remediation_matches(
            analysis.jsonb_texts(f -> 'not_remediation' -> 'sources'),
            analysis.jsonb_texts(f -> 'not_remediation' -> 'states')
        )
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
      -- Remediation: the state the Remediation column shows, by source (5.16);
      -- an alert with no rows from the sources is 'none'
      AND (f -> 'remediation' IS NULL
           OR r.id IN (SELECT x.root_id FROM remediation_in x WHERE x.matched)
           OR ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'remediation' -> 'states'), '{}'::text[]))
               AND r.id NOT IN (SELECT x.root_id FROM remediation_in x)))
      AND (f -> 'not_remediation' IS NULL
           OR NOT (r.id IN (SELECT x.root_id FROM remediation_out x WHERE x.matched)
                   OR ('none' = ANY (COALESCE(analysis.jsonb_texts(f -> 'not_remediation' -> 'states'), '{}'::text[]))
                       AND r.id NOT IN (SELECT x.root_id FROM remediation_out x))))
$$;
