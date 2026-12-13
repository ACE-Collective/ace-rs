-- Merge overlapping lookbacks before reading the live decisions for each key.
WITH targets AS MATERIALIZED (
    SELECT c.root_id, c.alerted_at, c.rule, c.version, c.anchors, c.attributes,
           dense_rank() OVER (ORDER BY c.rule, c.version, c.anchors) AS key
    FROM analysis.activity c JOIN analysis.roots r ON r.id = c.root_id AND r.alerted_at = c.alerted_at
    WHERE c.root_id = ANY($1) AND NOT c.pending AND c.reason IS NULL
), windows AS (
    SELECT key, rule, version, anchors,
           unnest(range_agg(tstzrange(alerted_at - interval '720 hours', alerted_at))) AS span
    FROM targets GROUP BY key, rule, version, anchors
), timeline AS (
    SELECT key, root_id, alerted_at, attributes, true AS target,
           NULL::text AS disposition, NULL::boolean AS analyst, NULL::timestamptz AS decided_at
    FROM targets
    UNION ALL
    SELECT w.key, p.root_id, p.alerted_at, p.attributes, false, r.disposition,
           r.dispositioned_by ->> 'kind' <> 'internal', r.dispositioned_at
    FROM windows w JOIN analysis.activity p
      ON p.rule = w.rule AND p.version = w.version
      AND analysis.value_hash(p.anchors::text) = analysis.value_hash(w.anchors::text)
      AND p.anchors = w.anchors
      AND p.alerted_at >= lower(w.span) AND p.alerted_at < upper(w.span)
    JOIN analysis.roots r ON r.id = p.root_id AND r.alerted_at = p.alerted_at
    WHERE NOT p.pending AND p.reason IS NULL
)
-- A target comes before decisions at the same instant. The worker stores bounded
-- fields, but only the displayed examples need to send them to the service.
SELECT key AS "key!", root_id AS "id!", alerted_at AS "at!", target AS "target!",
       dense_rank() OVER (PARTITION BY key ORDER BY attributes) AS "pattern!",
       row_number() OVER (PARTITION BY key ORDER BY analyst DESC NULLS LAST,
           decided_at DESC NULLS LAST, alerted_at DESC, root_id) AS "rank!",
       disposition AS "disposition?", analyst AS "analyst?"
FROM timeline
ORDER BY key, alerted_at, target DESC
LIMIT $2
