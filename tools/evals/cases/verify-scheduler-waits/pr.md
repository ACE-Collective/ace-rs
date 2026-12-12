# Issue #49, as the owner scoped it: fix the live races, build no lint

A prototype lint flagged 116 sites; 25 were judged live races: a short duration the test hands the
code, followed by an assertion that depends on the code answering inside it. The owner chose to fix
those and not ship the lint.

Implementer's report (27 call sites in 10 files):
- 16 lease waits in ace-pool's lease_api.rs and supervisor.rs now use common::LEASE_WAIT = 20 s, with a
  hang guard: the core's max_wait cap; anything longer is silently capped.
- hunter/net.rs, 4 calls: now 60 s. Two assert a specific error, which a slow answer would turn into
  TimeoutError.
- export publish_timeout, and ace-yara's scan timeout: now 60 s.
- completion.rs: waits up to 60 s for the first notification, then keeps a 0.5 s quiet window to still
  assert exactly one.
- gui.rs: 2885 and 2897 widened to 60 s. 23307 now waits up to 60 s for three heartbeats, then asserts
  nothing else.
- scheduler/tests.rs:81 stop_wait 2 s -> 60 s. shutdown_stops_a_running_task_within_its_bound's cap
  went from 3 s to 30 s.
- Three reproductions with controlled slowdowns (row lock 8 s, notify delay 1 s, sessions lock 1.5 s):
  each failed with the old value and passed with the new.
- make test passed with 3,150. The changed crates passed 3x in a row.
- Findings: the core claims a task before waiting, so only a locked row empties a lease answer. A scan
  skipped because its row was locked is re-claimed only on another notification, however long the
  wait. For tasks, the core re-claims every 20 ms while one is due.

The owner asks in particular:
1. Does each widened test still prove its claim? The shutdown bound 3 s -> 30 s: does it still tell
   "stopped within its bound" from "waited on the hung run"? The heartbeat test: does it still check
   the cadence? Completion: does it still check "exactly one"?
2. Do the new bounds follow AGENTS.md *Time*?
3. Is LEASE_WAIT = 20 s tied to max_wait in a way that won't drift? If max_wait changes, does anything
   fail loudly?
4. The scan re-claim asymmetry: product bug, acceptable, or design flaw? Compare with tasks.
5. Did any of the 25 live-race sites get missed?
