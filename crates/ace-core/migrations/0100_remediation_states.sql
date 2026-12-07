-- The alerts' email remediation states, the ones the alert list's Remediation column shows (PLAN.md
-- 5.16, ace3's b8b921e7, bedc57e3 and d73567ff), for its Remediation filter: ace3's
-- `remediation_filter_value`. The column works a state out in Rust for one page of alerts
-- (`ace_service::Coverage::filter_value`, over `assemble_coverage`); a filter has to decide it for
-- every alert, so this is the same rule again in SQL. ace-service's `remediation_filter_tests` run every
-- case through both, so a change to one is a change to the other, here as a new migration that
-- replaces these functions.
--
-- `remediation_states(source)` is every alert that has a remediation or a check from `source`, with its
-- state. An alert it leaves out has none of either, so its state is 'none'. `source` is 'Any', every
-- remediator and probe as the column counts them, or one remediator's or probe's name, whose rows
-- alone it then reads, less the probe's SUPERSEDED rows: such a row says another probe or ACE
-- confirmed the email first, so it is that source's result, not this probe's.
--
-- An alert's targets are its email_delivery observables, each with the latest of ACE's remediations of
-- its value (by any alert, as a removal through one alert removes it for each), and the values its
-- probes watch that it has no observable for, which never take ACE's rows. Each alert's probe rows are
-- read once, grouped by value, and both kinds of target join them.
--
-- It works on every such alert at once, since the filter needs them all: one pass over the
-- remediations and checks, by hash joins. Deciding each alert alone, through an index each time, cost
-- about 90 microseconds an alert, so 9 seconds over 100,000 alerts against the list's 10-second
-- timeout; this costs what the queue's remediation rows cost to read, 140 ms for 31,000 of them
-- (PLAN.md 5.16 has the measurement).
--
-- Both functions are in `analysis`, not `queue`, whose rows they read, because the alert list's query
-- names them and the AI API's role (migration 0064) runs that query: the role may use `analysis` and
-- not `queue`, and a name in a schema it can't use fails the whole query as it is parsed, filter or
-- none. They run with the caller's rights, so the role still reads nothing of the queue through them.
-- Their SET keeps the planner from inlining them, which would parse the body (and its `queue` names)
-- with the caller's rights wherever a generic plan can't fold the filter away.
CREATE FUNCTION analysis.remediation_states(source text) RETURNS TABLE (root_id uuid, state text)
    LANGUAGE sql STABLE PARALLEL SAFE
    SET search_path = pg_catalog, pg_temp AS $$
    WITH probes AS MATERIALIZED (
        SELECT ar.root_id, a.observable_value AS value,
               bool_or(a.status <> 'COMPLETED') AS pending,
               bool_or(a.status = 'COMPLETED' AND a.result IS NOT DISTINCT FROM 'CONFIRMED') AS confirmed,
               -- whatever its status, as assemble_coverage credits it
               bool_or(a.result IS NOT DISTINCT FROM 'SUPERSEDED') AS superseded
        FROM queue.actions a
        JOIN queue.action_roots ar ON ar.action_id = a.id
        WHERE a.kind = 'remediation_check' AND a.observable_type = 'email_delivery'
          AND (source = 'Any' OR (a.handler = source AND a.result IS DISTINCT FROM 'SUPERSEDED'))
        GROUP BY ar.root_id, a.observable_value
    ),
    latest AS MATERIALIZED (
        SELECT DISTINCT ON (x.observable_value) x.observable_value AS value, x.action, x.status, x.result
        FROM queue.actions x
        WHERE x.kind = 'remediation' AND x.observable_type = 'email_delivery'
          AND (source = 'Any' OR x.handler = source)
        ORDER BY x.observable_value, x.id DESC
    ),
    -- the alerts with a check, or with an observable ACE remediated
    touched AS (
        SELECT p.root_id FROM probes p
        UNION
        SELECT o.root_id FROM latest l
        JOIN analysis.observables o ON o.type = 'email_delivery'
         AND o.value_hash = analysis.value_hash(l.value) AND o.value = l.value
    ),
    mapped AS MATERIALIZED (
        SELECT o.root_id, o.value,
               l.status IS NOT NULL AS ace,
               coalesce(l.status <> 'COMPLETED', false) AS ace_pending,
               coalesce(l.status <> 'COMPLETED' AND l.action = 'remove', false) AS remediating,
               coalesce(l.status = 'COMPLETED' AND l.action = 'remove', false) AS removed,
               l.result,
               -- the journal's delivery tag the email module put on it, the first, without case
               (SELECT lower(t.tag) FROM unnest(o.tags) WITH ORDINALITY AS t(tag, at)
                WHERE lower(t.tag) IN ('delivery_forwarded', 'delivery_expanded', 'delivery_not_journaled')
                ORDER BY t.at LIMIT 1) AS undelivered,
               p.root_id IS NOT NULL AS probed,
               coalesce(p.pending, false) AS probe_pending,
               coalesce(p.confirmed, false) AS confirmed,
               coalesce(p.superseded, false) AS superseded
        FROM touched t
        JOIN analysis.observables o ON o.root_id = t.root_id AND o.type = 'email_delivery'
        LEFT JOIN latest l ON l.value = o.value
        LEFT JOIN probes p ON p.root_id = o.root_id AND p.value = o.value
    ),
    mapped_flags AS (
        SELECT root_id,
               ace OR probed AS attempted,
               coalesce(removed AND result IN ('FAILED', 'ERROR'), false) AS failed,
               remediating,
               ace_pending OR probe_pending AS pending,
               coalesce(removed AND result = 'SUCCESS', false) AS success,
               coalesce(removed AND result = 'NOT_FOUND', false) AS not_found,
               confirmed,
               superseded,
               -- journal_explains: the journal accounts for the finished removal finding nothing
               coalesce(removed AND CASE undelivered
                   WHEN 'delivery_expanded' THEN result IN ('NOT_FOUND', 'FAILED', 'ERROR')
                   WHEN 'delivery_forwarded' THEN result IN ('NOT_FOUND', 'FAILED')
                   WHEN 'delivery_not_journaled' THEN result = 'NOT_FOUND'
               END, false) AS explained
        FROM mapped
    ),
    targets AS (
        -- SUPERSEDED is left out of `counted` on purpose: assemble_coverage credits it after
        -- deciding that
        SELECT root_id,
               NOT (explained AND NOT (success OR confirmed) AND NOT pending) AS counted,
               attempted, failed, remediating, pending,
               success OR confirmed OR superseded AS remediated,
               success OR confirmed OR superseded OR not_found AS covered
        FROM mapped_flags
        UNION ALL
        SELECT p.root_id, true, true, false, false, p.pending,
               p.confirmed OR p.superseded, p.confirmed OR p.superseded
        FROM probes p
        WHERE NOT EXISTS (SELECT FROM mapped m WHERE m.root_id = p.root_id AND m.value = p.value)
    )
    -- in the order Coverage::state decides, Pending split as filter_value splits it
    SELECT root_id, CASE
        WHEN NOT coalesce(bool_or(counted AND attempted), false) THEN 'none'
        WHEN coalesce(bool_or(counted AND failed AND NOT remediated), false) THEN 'failed'
        WHEN coalesce(bool_or(counted AND covered), false)
             AND NOT coalesce(bool_or(counted AND remediated), false) THEN 'not_in_mailbox'
        WHEN NOT coalesce(bool_or(counted AND NOT covered), false) THEN 'remediated'
        WHEN coalesce(bool_or(counted AND covered), false) THEN 'partial'
        WHEN coalesce(bool_or(counted AND remediating), false) THEN 'remediating'
        WHEN coalesce(bool_or(counted AND pending), false) THEN 'watching'
        ELSE 'not_remediated'
    END
    FROM targets
    GROUP BY root_id
$$;

-- The Remediation filter's [source, state] pairs, ORed, over every alert `remediation_states` lists
-- for one of their sources: whether that alert is in one of the pairs' states. An alert it leaves out
-- has no rows from any of the sources, so it matches exactly when 'none' is one of `states`, which
-- the alert list's query decides. Each source's states are read once. STRICT, so a filter that isn't
-- there reads nothing.
CREATE FUNCTION analysis.remediation_matches(sources text[], states text[])
    RETURNS TABLE (root_id uuid, matched boolean)
    LANGUAGE sql STABLE STRICT PARALLEL SAFE
    SET search_path = pg_catalog, pg_temp AS $$
    WITH pairs AS (
        SELECT DISTINCT p.source, p.state FROM unnest(sources, states) AS p(source, state)
    ),
    found AS MATERIALIZED (
        SELECT s.source, x.root_id, x.state
        FROM (SELECT DISTINCT source FROM pairs) s
        CROSS JOIN LATERAL analysis.remediation_states(s.source) x
    )
    SELECT a.root_id, bool_or(coalesce(f.state, 'none') = p.state)
    FROM (SELECT DISTINCT found.root_id FROM found) a
    CROSS JOIN pairs p
    LEFT JOIN found f ON f.root_id = a.root_id AND f.source = p.source
    GROUP BY a.root_id
$$;
