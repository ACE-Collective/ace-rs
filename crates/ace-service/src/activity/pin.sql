-- Look up the pin separately from the limited list of prior examples. Both
-- the source and the selected alert must still have the exact fields we stored.
SELECT c.id AS comment_id, c.root_id AS source, p.author_id, u.username::text AS "author!",
       c.comment, p.expires_at
FROM analysis.activity t
JOIN analysis.roots current_alert ON current_alert.id = t.root_id
    AND current_alert.alerted_at = t.alerted_at
    AND current_alert.pass > 0 AND current_alert.pass = current_alert.completed_pass
    AND current_alert.cancelled_at IS NULL
    AND (current_alert.disposition IS NULL OR current_alert.disposition = 'OPEN'
        OR current_alert.disposition = ANY($2))
JOIN analysis.activity_pins p ON p.rule = t.rule AND p.version = t.version
    AND analysis.value_hash(p.anchors::text) = analysis.value_hash(t.anchors::text)
    AND analysis.value_hash(p.attributes::text) = analysis.value_hash(t.attributes::text)
    AND p.anchors = t.anchors AND p.attributes = t.attributes
JOIN analysis.alert_comments c ON c.id = p.comment_id AND c.author_id = p.author_id
    AND c.created_at = p.revision AND c.edited_at IS NULL
JOIN service.users u ON u.id = c.author_id
JOIN analysis.roots r ON r.id = c.root_id AND r.disposition = p.disposition
    AND r.dispositioned_at = p.revision AND r.dispositioned_by = c.created_by
JOIN analysis.activity s ON s.root_id = r.id AND s.alerted_at = r.alerted_at
    AND s.rule = p.rule AND s.version = p.version
    AND s.anchors = p.anchors AND s.attributes = p.attributes
WHERE t.root_id = $1 AND NOT t.pending AND t.reason IS NULL
    AND NOT s.pending AND s.reason IS NULL AND p.expires_at > statement_timestamp()
    AND p.disposition = ANY($2)
    AND (s.root_id = t.root_id OR
         (s.alerted_at >= t.alerted_at - interval '720 hours' AND s.alerted_at < t.alerted_at))
    AND r.pass > 0 AND r.pass = r.completed_pass AND r.cancelled_at IS NULL
    AND NOT EXISTS (SELECT FROM queue.tasks q WHERE q.root_id IN (r.id, t.root_id)
        AND (q.state IN ('failed','running','queued','delayed') OR (q.state = 'done' AND q.incomplete)))
    AND NOT EXISTS (SELECT FROM analysis.results x WHERE x.root_id = r.id AND x.error IS NOT NULL)
    AND NOT EXISTS (
        SELECT FROM analysis.detections d
        LEFT JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
        WHERE d.root_id = r.id AND o.ignored IS NOT TRUE)
ORDER BY (s.root_id = t.root_id) DESC, p.revision DESC, p.comment_id DESC
LIMIT 1
