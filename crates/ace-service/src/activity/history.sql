-- Keep the queue order even when the same alert id arrives twice.
WITH targets AS (
    SELECT id, min(position) AS position
    FROM unnest($1::uuid[]) WITH ORDINALITY AS ids(id, position) GROUP BY id
)
SELECT r.id, r.alerted_at AS "end!",
       r.alerted_at - interval '720 hours' AS "start!",
       c.rule, c.version AS "version?", c.reason,
       c.anchors AS "anchors: Json<Fields>", c.attributes AS "attributes: Json<Fields>",
       (c.pending IS NOT FALSE OR EXISTS (SELECT FROM analysis.activity_backfill)
           OR EXISTS (SELECT FROM analysis.activity due WHERE due.pending
                      AND due.alerted_at >= r.alerted_at - interval '720 hours'
                      AND due.alerted_at < r.alerted_at)) AS "incomplete!",
       h.exact AS "exact?", h.total AS "total?", h.analyst_fp AS "analyst_fp?",
       h.analyst_tp AS "analyst_tp?", h.automation_fp AS "automation_fp?",
       h.automation_tp AS "automation_tp?", h.open AS "open?",
       h.prior_id AS "prior_id?", h.prior_time AS "prior_time?", h.disposition,
       h.dispositioned_by AS "reviewer?: serde_json::Value", h.dispositioned_at,
       h.prior_fields AS "prior_fields?: Json<Fields>"
FROM targets t JOIN analysis.roots r ON r.id = t.id AND r.alerted_at IS NOT NULL
LEFT JOIN analysis.activity c ON c.root_id = t.id AND c.alerted_at = r.alerted_at
LEFT JOIN LATERAL (
    SELECT candidates.*,
           count(*) OVER pattern AS total,
           count(*) FILTER (WHERE analyst AND disposition = ANY($2)) OVER pattern AS analyst_fp,
           count(*) FILTER (WHERE analyst AND disposition = ANY($3)) OVER pattern AS analyst_tp,
           count(*) FILTER (WHERE NOT analyst AND disposition = ANY($2)) OVER pattern AS automation_fp,
           count(*) FILTER (WHERE NOT analyst AND disposition = ANY($3)) OVER pattern AS automation_tp,
           count(*) FILTER (WHERE disposition IS NULL OR disposition = 'OPEN') OVER pattern AS open,
           row_number() OVER (PARTITION BY exact ORDER BY analyst DESC NULLS LAST,
               dispositioned_at DESC NULLS LAST, prior_time DESC, prior_id) AS rank
    FROM (
        SELECT p.root_id AS prior_id, p.alerted_at AS prior_time, p.attributes AS prior_fields,
               p.attributes = c.attributes AS exact, a.disposition, a.dispositioned_by,
               a.dispositioned_at, a.dispositioned_by ->> 'kind' <> 'internal' AS analyst
        FROM analysis.activity p JOIN analysis.roots a ON a.id = p.root_id AND a.alerted_at = p.alerted_at
        WHERE NOT p.pending AND p.reason IS NULL AND NOT c.pending AND c.reason IS NULL
          AND p.rule = c.rule AND p.version = c.version
          AND analysis.value_hash(p.anchors::text) = analysis.value_hash(c.anchors::text)
          AND p.anchors = c.anchors
          AND p.alerted_at >= r.alerted_at - interval '720 hours'
          AND p.alerted_at < r.alerted_at
    ) candidates
    WINDOW pattern AS (PARTITION BY exact)
) h ON h.rank <= $4
ORDER BY t.position, h.exact, h.rank
