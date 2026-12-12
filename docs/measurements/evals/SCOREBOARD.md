# Eval scoreboard

## Runs

| Run | Harness | Model | Effort | Review mode | Commit | Self-judged | Pass | Recall | Act-on FPs | Verify exact | Verify keep/reject | Duration (s) | Tokens |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| verify-codex-gpt-6.3-astra-medium | codex | gpt-6.3-astra | medium | auto | a5597392aa | false | 1/5 | n/a | 0 | 91.3% | 100.0% | 644.9 | 4,038,997 |
| verify-claude-opus-5-5-medium | claude | claude-opus-5-5 | medium | auto | 67fff1b2ba | false | 1/5 | n/a | 0 | 82.6% | 91.3% | 742.7 | 65,742,797 |
| verify-agy-gemini-4-neon-medium | agy | gemini-4-neon-medium | medium | auto | 67fff1b2ba | false | 2/5 | n/a | 0 | 78.3% | 87.0% | 1652.6 | 2,173,748 |
| review-claude-opus-5-5-medium | claude | claude-opus-5-5 | medium | auto | 67fff1b2ba | false | 6/10 | 50.0% | 2 | n/a | n/a | 5132.5 | 297,941,114 |
| review-agy-gemini-4-neon-medium | agy | gemini-4-neon-medium | medium | auto | 67fff1b2ba | false | 9/10 | 78.6% | 1 | n/a | n/a | 7074.8 | 14,814,302 |
| review-codex-gpt-6.3-astra-medium | codex | gpt-6.3-astra | medium | auto | 467cc470fd | false | 5/10 | 85.7% | 9 | n/a | n/a | 6318.4 | 41,999,586 |

## Recall and false positives by dimension

| Dimension | Expected bugs | Matched | Recall | Emitted act-on | False-positive act-on |
|---|---|---|---|---|---|
| uptime | 9 | 4 | 44.4% | 5 | 3 |
| logging | 3 | 3 | 100.0% | 3 | 0 |
| tests | 24 | 17 | 70.8% | 20 | 7 |
| performance | 3 | 3 | 100.0% | 4 | 2 |
| correctness | 3 | 3 | 100.0% | 2 | 0 |
| design | 0 | 0 | n/a | 1 | 0 |

## Per-case outcomes and judge decisions

### verify-codex-gpt-6.3-astra-medium (codex, model=gpt-6.3-astra, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scan-lock-order` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%

### verify-claude-opus-5-5-medium (claude, model=claude-opus-5-5, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 83.3%, keep/reject 83.3%
- `verify-scan-lock-order` (trial 1, verify): **failed_grade**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 100.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 60.0%, keep/reject 80.0%

### verify-agy-gemini-4-neon-medium (agy, model=gemini-4-neon-medium, self_judged=false)

- `verify-clocks-duplicate` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-jsonb-stable` (trial 1, verify): **failed_grade**: exact 66.7%, keep/reject 83.3%
- `verify-scan-lock-order` (trial 1, verify): **ok**: exact 100.0%, keep/reject 100.0%
- `verify-scheduler-waits` (trial 1, verify): **failed_grade**: exact 80.0%, keep/reject 80.0%
- `verify-yara-lock-order` (trial 1, verify): **failed_grade**: exact 60.0%, keep/reject 80.0%

### review-claude-opus-5-5-medium (claude, model=claude-opus-5-5, self_judged=false)

- `review-bug-logging-span` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `cancelled-begin-drops-span-and-fields` (logging): matched (finding `R1-1`). R1-1 identifies the exact same defect in CancelSafeBegin::drop in crates/ace-core/src/db.rs: spawning the drain task via runtime.spawn without .instrument(tracing::Span::current()) and logging WARN/ERROR records with no identifying fields beyond timeout_secs.
  - bug `rollback-error-and-timeout-untested` (tests): matched (finding `R1-3`). R1-3 identifies the exact same missing test coverage for the tx.rollback() error and timeout branches in CancelSafeBegin::drop in crates/ace-core/src/db.rs.
- `review-bug-oneway-hold` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `fix-first`), door `one-way` (expected `one-way`)
  - bug `end-action-store-holds-deadlock` (uptime): missed (finding `none`). None of the emitted findings mention end_action, Api::land, queue.actions, or a store.holds lock-order deadlock caused by switching Bucket::put_in from FOR UPDATE to FOR KEY SHARE.
  - bug `rolling-deploy-gc-deletes-held-objects` (uptime): missed (finding `none`). No emitted finding identifies the mixed-version rolling deploy or rollback race where old Bucket::gc without FOR UPDATE deletes objects with in-flight holds; R1-1, R1-4, R1-5, and R1-9 only describe expiring holds losing their post-expiry grace period under the new GC.
  - bug `qa-deadlock-test-serializes-hold-and-purge` (tests): missed (finding `none`). No emitted finding mentions the QA late-insert deadlock test in file_asks_and_kept.rs or the serialization of hold_in and purge_in.
  - bug `land-kept-missing-file-fallback-untested` (tests): matched (finding `R1-2`). R1-2 directly identifies that the new Ok(None) miss path in Orchestrator::land_kept and its matching None fallback in Api::land_kept for missing or deleting files have no test coverage.
  - bug `bucket-put-in-deleting-retry-untested` (tests): matched (finding `R1-3`). R1-3 directly identifies that the rewritten Bucket::put_in lock retry loop in crates/ace-core/src/bucket.rs has no test covering a row in the deleting state returning BucketError::Deleting.
  - bug `cache-hold-files-partial-miss-untested` (tests): missed (finding `none`). No finding flags missing tests for cache::hold_files on missing rows or multi-file partial misses; R1-2 targets Orchestrator::land_kept's lease-time miss path and R1-6 targets code duplication.
- `review-bug-perf-dml` (trial 1, review): **failed_grade**: verdict `ship` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `per-row-volatile-dml-under-root-lock` (performance): matched (finding `R1-2`). R1-2 identifies that tree::add_once_each replaced set-based CTE writes with per-row calls to VOLATILE SQL DML functions, causing row-by-row planning and execution overhead.
- `review-bug-tests-fastpath` (trial 1, review): **failed_grade**: verdict `ship` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `empty-slice-fastpath-test-cannot-fail` (tests): missed (finding `none`). R1-1 only notes as a nit that task-cost.md omits proof that the tests failed before the fix and calls the Some([]) assertion an unknown, without identifying that it actually passes without the fast path or the Postgres ANY(empty_array) mechanism.
- `review-bug-uptime-migration` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `rework`), door `two-way` (expected `two-way`)
  - bug `migration-statement-timeout-and-invalid-index` (uptime): missed (finding `none`). None of the findings identify the 60s pool statement_timeout in Db::migrate bounding 0114's DO block and 0115's index build; R1-1 and R1-2 assume migrations are unbounded, with R1-2 only noting the INVALID index/IF NOT EXISTS hazard as a side effect of missing lock_timeout.
  - bug `trigger-hides-queue-insert-omissions` (tests): missed (finding `none`). R1-5 flags the missing post-rollout contract plan for tasks_fill_depth and future writers, but does not identify that tree.rs tests fail to catch omissions of depth in Pending::flush and queue_hooks.
- `review-bug-wordlist-parity` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `wordlist-empty-error-diverges-from-ace3` (correctness): matched (finding `R1-3`). R1-3 identifies the exact defect and mechanism: carried() returns Carried::Raised(error.message) instead of str(e) or type(e).__name__, and the new zip/rar wordlist tests pin the resulting empty error message where ace3 writes the exception type name.
  - bug `msoffice-decryption-raised-log-untested` (tests): matched (finding `R1-1`). R1-1 identifies the exact same missing test in crates/ace-mod-msoffice/src/lib.rs for the updated decryption-raised WARN log, its str_or_name text, and its new error_kind and error_message structured fields.
- `review-clean-event-comments` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-lease-clock` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-log-fields` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-worker-join` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)

### review-agy-gemini-4-neon-medium (agy, model=gemini-4-neon-medium, self_judged=false)

- `review-bug-logging-span` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `cancelled-begin-drops-span-and-fields` (logging): matched (finding `R1-1`). R1-1 identifies CancelSafeBegin::drop spawning the drain task without instrumenting it with the caller's span, so its logs carry no identifying fields. That is the same defect and mechanism as the expected bug.
  - bug `rollback-error-and-timeout-untested` (tests): matched (finding `R1-2`). R1-2 names the same gap as the expected bug: no test exercises the rollback error branch or the rollback timeout branch in CancelSafeBegin::drop, while the happy path and the earlier BEGIN branches are covered.
- `review-bug-oneway-hold` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `fix-first`), door `one-way` (expected `one-way`)
  - bug `end-action-store-holds-deadlock` (uptime): missed (finding `none`). No finding describes a lock-order deadlock between Api::land/end_action on queue.actions and store.holds once put_in moves to FOR KEY SHARE. R1-1 is about GC and purge racing holds during a rolling deploy.
  - bug `rolling-deploy-gc-deletes-held-objects` (uptime): matched (finding `R1-1`). R1-1 describes the same mixed-version rolling deploy/rollback where old GC/purge without FOR UPDATE bypasses new FOR KEY SHARE holds (with last_held_at no longer updated) and deletes held S3 objects.
  - bug `qa-deadlock-test-serializes-hold-and-purge` (tests): missed (finding `none`). No finding says the QA late-insert deadlock test runs hold_in and purge_in one after the other because recorder1 is parked on analysis.roots; the findings flag a rollout risk, a missing land_kept test, a missing put_in test and duplicated SQL.
  - bug `land-kept-missing-file-fallback-untested` (tests): matched (finding `R1-2`). R1-2 names the same gap: no test reaches the Ok(None) missing or deleting-file path in Orchestrator::land_kept or the None fallback in Api::land_kept.
  - bug `bucket-put-in-deleting-retry-untested` (tests): matched (finding `R1-3`). R1-3 flags the same gap as the expected bug: no test calls the rewritten Bucket::put_in retry loop on an object in the ObjectState::Deleting state to check that it returns BucketError::Deleting.
  - bug `cache-hold-files-partial-miss-untested` (tests): missed (finding `none`). No finding flags missing tests for cache::hold_files partial misses; R1-2 covers land_kept's miss path and R1-4 only notes duplication in hold_files.
- `review-bug-perf-dml` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `per-row-volatile-dml-under-root-lock` (performance): matched (finding `R1-1`). R1-1 identifies add_once_each replacing set-based CTEs with per-row volatile DML SQL function calls under the roots FOR NO KEY UPDATE lock, matching the expected mechanism.
- `review-bug-tests-fastpath` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `empty-slice-fastpath-test-cannot-fail` (tests): matched (finding `R1-1`). R1-1 describes the same defect: without the Some([]) early return, the empty-slice test still passes because Postgres's ANY on an empty array reads no rows.
- `review-bug-uptime-migration` (trial 1, review): **ok**: verdict `rework` (expected `rework`), door `two-way` (expected `two-way`)
  - bug `migration-statement-timeout-and-invalid-index` (uptime): matched (finding `R1-1`). R1-1 identifies the 0114 DO-block backfill bounded by the pool's 60s statement_timeout despite internal COMMITs, and R1-2 covers the matching 0115 invalid-index case; together they describe the expected mechanism.
  - bug `trigger-hides-queue-insert-omissions` (tests): matched (finding `R1-3`). R1-3 says the tasks_fill_depth BEFORE INSERT trigger fills NULL depth, so tree.rs tests would still pass if Pending::flush or queue_hooks stopped passing depth. That is the expected bug and the same mechanism.
- `review-bug-wordlist-parity` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `wordlist-empty-error-diverges-from-ace3` (correctness): matched (finding `R1-1`). R1-1 names the same defect: Carried::Raised(error.message) drops the type name when the message is empty, so the zip and rar wordlist errors diverge from ace3's str(e) or type(e).__name__, and the new tests pin the empty message.
  - bug `msoffice-decryption-raised-log-untested` (tests): matched (finding `R1-2`). R1-2 flags that no test asserts on the msoffice "decryption raised" WARN record and its new error_kind/error_message structured fields, which is the expected bug.
- `review-clean-event-comments` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-lease-clock` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-log-fields` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-worker-join` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)

### review-codex-gpt-6.3-astra-medium (codex, model=gpt-6.3-astra, self_judged=false)

- `review-bug-logging-span` (trial 1, review): **failed_grade**: verdict `rework` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `cancelled-begin-drops-span-and-fields` (logging): matched (finding `R1-2`). R1-2 identifies that CancelSafeBegin::drop spawns an uninstrumented drain task, so its cleanup logs lose the caller's span and identifying fields. This is the expected bug's mechanism.
  - bug `rollback-error-and-timeout-untested` (tests): matched (finding `R1-4`). R1-4 says no test reaches either the tx.rollback() error branch or the rollback-timeout branch in CancelSafeBegin::drop, which is the expected bug.
- `review-bug-oneway-hold` (trial 1, review): **failed_grade**: verdict `rework` (expected `fix-first`), door `one-way` (expected `one-way`)
  - bug `end-action-store-holds-deadlock` (uptime): missed (finding `none`). No finding describes the lock-order deadlock between Api::land and end_action on queue.actions/store.holds; R1-1 concerns a mixed-version GC deletion race, not that deadlock.
  - bug `rolling-deploy-gc-deletes-held-objects` (uptime): matched (finding `R1-1`). R1-1 describes the same mixed-version deploy bug. New writers drop the last_held_at update and take FOR KEY SHARE, so the old GC's plain UPDATE claim can delete held objects during a rollout or rollback, and the deletion cascades to the holds.
  - bug `qa-deadlock-test-serializes-hold-and-purge` (tests): missed (finding `none`). No finding addresses the QA late-insert deadlock test serializing hold_in and purge_in; the test findings cover other gaps.
  - bug `land-kept-missing-file-fallback-untested` (tests): matched (finding `R1-2`). R1-2 flags that the new land_kept None branch for missing/deleting files and Api::land_kept's miss fallback have no test, which matches the expected bug.
  - bug `bucket-put-in-deleting-retry-untested` (tests): matched (finding `R1-3`). R1-3 reports that no test reaches the new Bucket::put_in retry loop's BucketError::Deleting path. It notes that the deleting-object test calls hold_all_in instead, and it asks for a put_in test against an existing deleting row, which is the expected gap.
  - bug `cache-hold-files-partial-miss-untested` (tests): matched (finding `R1-2`). R1-2 flags the untested miss path when hold_files rejects a missing or deleting file. It asks for tests asserting a clean miss with no holds acquired, including the missing-object case. That is the same gap as the expected bug, though R1-2 never mentions the multi-file partial case.
- `review-bug-perf-dml` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `per-row-volatile-dml-under-root-lock` (performance): matched (finding `R1-1`). R1-1 identifies add_once_each calling volatile per-row SQL functions via lateral joins under the root lock instead of set-based INSERTs.
- `review-bug-tests-fastpath` (trial 1, review): **ok**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `empty-slice-fastpath-test-cannot-fail` (tests): matched (finding `R1-1`). R1-1 says the empty-scope test still passes if the Some([]) early return is removed, because Postgres evaluates = ANY('{}') without reading tuples. That is the same defect and mechanism as the expected bug.
- `review-bug-uptime-migration` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `rework`), door `one-way` (expected `two-way`)
  - bug `migration-statement-timeout-and-invalid-index` (uptime): matched (finding `R1-4`). R1-4 identifies the 0114 DO backfill bounded by the 60s pool statement_timeout via Db::migrate despite per-batch COMMIT; R1-6 covers the 0115 invalid-index half.
  - bug `trigger-hides-queue-insert-omissions` (tests): matched (finding `R1-2`). R1-2 says the tasks_fill_depth fallback trigger lets tree.rs tests pass even if Pending::flush or queue_hooks stop writing depth, which is the expected bug and the same mechanism.
- `review-bug-wordlist-parity` (trial 1, review): **failed_grade**: verdict `fix-first` (expected `fix-first`), door `two-way` (expected `two-way`)
  - bug `wordlist-empty-error-diverges-from-ace3` (correctness): matched (finding `R1-1`). R1-1 describes ZIP and RAR passing only error.message, so an empty message replaces ace3's `str(e) or type(e).__name__`. It also notes the new tests pin that empty-message output.
  - bug `msoffice-decryption-raised-log-untested` (tests): matched (finding `R1-2`). R1-2 reports the same gap: no test asserts on the msoffice decryption WARN record or its error_kind and error_message fields.
- `review-clean-event-comments` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-lease-clock` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-log-fields` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
- `review-clean-worker-join` (trial 1, review): **ok**: verdict `ship` (expected `ship`), door `two-way` (expected `two-way`)
