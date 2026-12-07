-- A remediation check's transient errors and its vendor's rate limits are no longer tries (ace3 29d57ba6,
-- bd7e0c0f and 7c5e11b9; ace_core::actions).
--
-- `attempts` now counts, for a check, only the tries its vendor answered, as ace3's retry_count does
-- since 29d57ba6. A try that failed leaves it as it was and adds to `error_streak`, the transient errors
-- since the last answer, which back off on their own schedule (the initial delay, doubling with each
-- one), so a vendor's outage neither moves a check along its backoff nor spends its tries. An answer
-- ends the streak, and `max_attempts` errors in a row end the check ERROR. The other kinds leave it 0.
--
-- A constant default doesn't rewrite the table, and a NOT VALID check doesn't scan it: every row has
-- 0. The ALTER's lock is short, but it can queue behind a long transaction on the table, so one held
-- that long fails the migration, which runs again on the next start, rather than stopping the queue.
SET LOCAL lock_timeout = '5s';

ALTER TABLE queue.actions
    ADD COLUMN error_streak integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT actions_error_streak_counts CHECK (error_streak >= 0) NOT VALID;

-- A handler paused for its vendor's rate limit. A rate limit covers every call a handler makes, from
-- whichever pool, so the pause is the core's: the claim gives none of the handler's actions to any pool
-- before `paused_until`, but one past its deadline, which ends without a try. No pool holds a lease
-- through a pause, and the clock a deadline is checked by is read when the pause is over. One row a
-- handler, moved only later, never earlier.
CREATE TABLE queue.action_pauses (
    kind queue.action_kind NOT NULL,
    handler text NOT NULL CHECK (handler ~ '^[a-z0-9_-]{1,64}$'),
    paused_until timestamptz NOT NULL,
    PRIMARY KEY (kind, handler)
);
