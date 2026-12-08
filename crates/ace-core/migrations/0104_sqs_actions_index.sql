-- no-transaction
-- Concurrent partial index for SQS unsent action sweeps (PLAN.md 8.6).

CREATE INDEX CONCURRENTLY IF NOT EXISTS actions_sqs_unsent ON queue.actions (run_after, id)
    WHERE status <> 'COMPLETED' AND lease_owner IS NULL AND sqs_sent_at IS NULL;
