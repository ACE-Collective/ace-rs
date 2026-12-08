-- no-transaction
-- Concurrent partial index for SQS unsent task sweeps (PLAN.md 8.6).

CREATE INDEX CONCURRENTLY IF NOT EXISTS tasks_sqs_unsent ON queue.tasks (run_after, id)
    WHERE state IN ('queued', 'delayed') AND sqs_sent_at IS NULL;
