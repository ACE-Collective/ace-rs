-- no-transaction
-- Concurrent partial index for SQS unsent scan sweeps (PLAN.md 8.9).

CREATE INDEX CONCURRENTLY IF NOT EXISTS scans_sqs_unsent ON queue.scans (id)
    WHERE state = 'queued' AND sqs_sent_at IS NULL;
