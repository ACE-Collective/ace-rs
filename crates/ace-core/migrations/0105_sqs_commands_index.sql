-- no-transaction
-- Concurrent partial index for SQS unsent command sweeps (PLAN.md 8.6).

CREATE INDEX CONCURRENTLY IF NOT EXISTS commands_sqs_unsent ON queue.commands (id)
    WHERE state = 'queued' AND sqs_sent_at IS NULL;
