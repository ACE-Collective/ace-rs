-- SQS delivery state for queued scanner jobs (`queue.scans`, PLAN.md 8.9).
-- Concurrent partial index is built in 0107 so live tables stay writable.

SET LOCAL lock_timeout = '5s';

ALTER TABLE queue.scans ADD COLUMN sqs_sent_at timestamptz;

CREATE FUNCTION queue.scans_reset_sqs_sent() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'queued' AND OLD.state IS DISTINCT FROM NEW.state THEN
        NEW.sqs_sent_at := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER scans_reset_sqs_sent
    BEFORE UPDATE ON queue.scans
    FOR EACH ROW EXECUTE FUNCTION queue.scans_reset_sqs_sent();
