-- SQS delivery state for queued tasks, actions and commands (PLAN.md 8.6, 0007 *How work moves*).
-- Postgres stays the record of every work item; `sqs_sent_at` records when the core last delivered
-- a notification message to SQS so the dispatcher sends newly committed items immediately and a
-- periodic sweep resends items whose message went missing or whose >15-minute `run_after` delay
-- has entered SQS's 15-minute `DelaySeconds` window.
-- Indexes are built CONCURRENTLY in 0103..0105 so live tables stay writable.

SET LOCAL lock_timeout = '5s';

ALTER TABLE queue.tasks ADD COLUMN sqs_sent_at timestamptz;
ALTER TABLE queue.actions ADD COLUMN sqs_sent_at timestamptz;
ALTER TABLE queue.commands ADD COLUMN sqs_sent_at timestamptz;

-- Clear `sqs_sent_at` whenever a task, action or command returns to a deliverable state or its
-- `run_after` moves (delays, retries, wakes, expired-lease reaps), without interfering when only
-- `sqs_sent_at` itself is updated.
CREATE FUNCTION queue.tasks_reset_sqs_sent() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('queued', 'delayed')
       AND (OLD.state IS DISTINCT FROM NEW.state OR OLD.run_after IS DISTINCT FROM NEW.run_after)
    THEN
        NEW.sqs_sent_at := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER tasks_reset_sqs_sent
    BEFORE UPDATE ON queue.tasks
    FOR EACH ROW EXECUTE FUNCTION queue.tasks_reset_sqs_sent();

CREATE FUNCTION queue.actions_reset_sqs_sent() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'COMPLETED' AND NEW.lease_owner IS NULL
       AND (OLD.lease_owner IS NOT NULL
            OR OLD.run_after IS DISTINCT FROM NEW.run_after
            OR OLD.status IS DISTINCT FROM NEW.status)
    THEN
        NEW.sqs_sent_at := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER actions_reset_sqs_sent
    BEFORE UPDATE ON queue.actions
    FOR EACH ROW EXECUTE FUNCTION queue.actions_reset_sqs_sent();

CREATE FUNCTION queue.commands_reset_sqs_sent() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'queued' AND OLD.state IS DISTINCT FROM NEW.state THEN
        NEW.sqs_sent_at := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER commands_reset_sqs_sent
    BEFORE UPDATE ON queue.commands
    FOR EACH ROW EXECUTE FUNCTION queue.commands_reset_sqs_sent();

-- Notify the SQS dispatcher on a separate channel when a task or action becomes deliverable with
-- a short delay (<= 15 minutes), so SQS `DelaySeconds` messages go out immediately after commit
-- without waking pull-loop lease waiters on `ace_rs_tasks`.
CREATE FUNCTION queue.notify_sqs_delayed_task() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('queued', 'delayed')
       AND NEW.run_after > now()
       AND NEW.run_after <= now() + interval '15 minutes'
    THEN
        PERFORM pg_notify('ace_rs_sqs', NEW.module);
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER tasks_notify_sqs_delayed
    AFTER INSERT OR UPDATE OF state, run_after ON queue.tasks
    FOR EACH ROW EXECUTE FUNCTION queue.notify_sqs_delayed_task();

CREATE FUNCTION queue.notify_sqs_delayed_action() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'COMPLETED'
       AND NEW.lease_owner IS NULL
       AND NEW.run_after > now()
       AND NEW.run_after <= now() + interval '15 minutes'
    THEN
        PERFORM pg_notify('ace_rs_sqs', '@' || NEW.kind::text || '/' || NEW.handler);
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER actions_notify_sqs_delayed
    AFTER INSERT OR UPDATE OF status, run_after, lease_owner ON queue.actions
    FOR EACH ROW EXECUTE FUNCTION queue.notify_sqs_delayed_action();
