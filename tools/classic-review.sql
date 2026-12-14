-- Run with psql -v start=... -v stop=... (UTC timestamps). Each event belongs
-- to one review. Only the GUI server writes confirmations and corrections.
WITH events AS (
    SELECT *, kind IN ('confirmation', 'correction') AS success,
           (timing->>'seq')::bigint AS seq, timing->>'phase' AS phase
    FROM workspace_metrics.events
    WHERE expires_at > now() AND recorded_at >= :'start'::timestamptz
      AND recorded_at < :'stop'::timestamptz
      AND kind <> 'preference_change' AND screen <> 'shell'
), sessions AS (
    SELECT review_id,
           max(workspace) FILTER (WHERE success) AS committed_in,
           max(alert_type) AS alert_type, max(queue_class) AS queue_class,
           bool_and(is_default) AS site_default,
           bool_and(workspace = 'classic' AND renderer = 'classic') AS classic,
           bool_and(workspace = 'triage' AND renderer = 'triage'
                    AND workspace_version = renderer_version) AS triage,
           bool_and(workspace = 'casefile' AND renderer = 'casefile'
                    AND workspace_version = renderer_version) AS casefile,
           bool_or(kind = 'exposure' AND screen = 'preview' AND phase = 'start') AS read_preview,
           bool_or(screen = 'investigation') AS investigated,
           bool_or(success AND screen = 'queue') AS finished_in_queue,
           count(DISTINCT alert) AS alerts,
           max(renderer_version) AS version,
           count(DISTINCT renderer_version) AS versions,
           count(*) FILTER (WHERE success) AS affected,
           max(bulk_count) AS targets,
           count(*) FILTER (WHERE kind = 'technical_outcome' OR phase = 'error') AS errors,
           count(*) FILTER (WHERE kind = 'cancellation') AS cancellations,
           count(*) FILTER (WHERE kind = 'evidence_expansion') AS expansions,
           bool_or(has_comment AND success) AS commented,
           bool_or(kind = 'correction') AS corrected,
           bool_or(success AND outcome = 'false_positive') AS fp,
           bool_or(phase = 'abandon') AS abandoned,
           count(*) FILTER (WHERE phase = 'start') AS starts,
           count(*) FILTER (WHERE phase = 'submit') AS submits,
           max(seq) FILTER (WHERE phase = 'submit') AS submitted,
           max(seq) AS last_seq, count(seq) AS observed,
           coalesce(max(seq) - count(DISTINCT seq), 0) AS gaps,
           max((timing->>'first_ms')::bigint) AS first_ms,
           sum((timing->>'active_ms')::bigint) AS active_ms,
           sum((timing->>'wait_ms')::bigint) AS wait_ms,
           sum((timing->>'hidden_ms')::bigint) AS hidden_ms,
           sum((timing->>'idle_ms')::bigint) AS idle_ms
    FROM events GROUP BY analyst, review_id
), classified AS (
    SELECT *, CASE
        WHEN targets > 1 THEN 'bulk'
        WHEN affected = 0 AND abandoned THEN 'abandoned'
        WHEN affected = 0 THEN 'incomplete'
        WHEN affected <> 1 OR starts <> 1 OR gaps > 0 OR last_seq <> observed
            OR submitted IS DISTINCT FROM last_seq OR abandoned OR first_ms IS NULL THEN 'unmeasured'
        WHEN casefile AND versions = 1 AND alerts = 1 AND targets = 1
            AND submits = 1 AND errors = 0 AND NOT corrected THEN
            CASE WHEN investigated THEN 'casefile investigation'
                 WHEN read_preview AND finished_in_queue THEN 'casefile expansion'
                 ELSE 'unmeasured' END
        WHEN triage AND versions = 1 AND alerts = 1 AND targets = 1 AND read_preview
            AND submits = 1 AND errors = 0 AND NOT corrected THEN
            CASE WHEN investigated THEN 'triage investigation'
                 WHEN finished_in_queue THEN 'triage reading pane'
                 ELSE 'unmeasured' END
        WHEN NOT classic OR versions <> 1 THEN 'mixed or trial'
        WHEN corrected THEN 'correction'
        WHEN errors > 0 THEN 'with errors'
        WHEN fp THEN 'classic false positive'
        ELSE 'classic other'
    END AS cohort
    FROM sessions
)
SELECT :'start'::timestamptz AS window_start, :'stop'::timestamptz AS window_stop,
       cohort, committed_in, version, site_default,
       CASE WHEN targets > 1 THEN 'bulk' ELSE alert_type END AS alert_type,
       CASE WHEN targets > 1 THEN 'bulk' ELSE queue_class END AS queue_class,
       count(*) AS reviews, sum(affected)::bigint AS affected,
       sum(greatest(targets - affected, 0))::bigint AS failed,
       sum(errors) AS errors, sum(cancellations) AS cancellations, sum(expansions) AS expansions,
       count(*) FILTER (WHERE commented) AS with_comment, sum(gaps)::bigint AS missing_events,
       count(*) FILTER (WHERE affected > 0 AND submitted IS NULL) AS missing_submit,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY first_ms) AS median_first_ms,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY active_ms) AS median_active_ms,
       min(active_ms) AS min_active_ms, max(active_ms) AS max_active_ms,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY wait_ms) AS median_wait_ms,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY hidden_ms) AS median_hidden_ms,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY idle_ms) AS median_idle_ms
FROM classified GROUP BY 3, 4, 5, 6, 7, 8 ORDER BY 3, 4, 5, 6, 7, 8;
