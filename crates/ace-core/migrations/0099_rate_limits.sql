-- A vendor's rate limit that holds across every pool and node (PLAN.md decision 80, ace_core::rate_limits):
-- ace3's saq/rate_limit.py (ed21a36c, 89657691), which keeps it in Redis. A lookup asks for a slot through
-- the lease API's `rate-limit-slot` read, and reports a vendor's 429 through `rate-limit-pause`.
--
-- One row a limit, by the name the modules that share it declare (`Module::RATE_LIMITS`). Every time is
-- the database's clock.
--
-- `taken` holds the times of the calls still in the window, oldest first: a slot is taken only while fewer
-- than the limit are, so the array is never longer than the largest limit a module asked with (at most
-- 1,000, which the core checks). A take locks the row for its statements, so two takers can't both have
-- the last slot.
--
-- `paused_until` holds every take back until then, without taking a slot; the latest pause holds, as
-- ace3's does.
--
-- A refused take writes nothing: it is told when a slot frees or the pause ends, the same time for every
-- refused taker, as ace3's.
--
-- Names come from code, so the table has a row for each limit a module has declared and taken a slot of,
-- and doesn't grow with the calls.
CREATE TABLE queue.rate_limits (
    name text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_.:-]{0,63}$'),
    taken timestamptz[] NOT NULL DEFAULT '{}' CHECK (cardinality(taken) <= 1000),
    paused_until timestamptz
);
