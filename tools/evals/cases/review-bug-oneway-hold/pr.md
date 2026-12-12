# PR #149: Bucket holds lock store.objects FOR KEY SHARE instead of FOR UPDATE

URL: https://github.com/ACE-Collective/ace-rs/pull/149
Base: main <- Head: factory/55-a-bucket-hold-locks-the-object-s-row-so
Labels: performance, refactoring, tests, two-way door

Fixes #55

## Merge danger

- **Door:** two-way (revert restores the previous row-locking behavior; no migration, persisted format, Terraform state, overlay key, or outbound action changed)
- **Blast radius:** `ace-core` bucket holds, GC claims, purge claims, analysis-cache file holds, task landings, scan endings, and YARA QA recording. A mistake in `FOR KEY SHARE` vs `FOR UPDATE` serialization could let GC or a purge remove an object with an in-flight hold, or deadlock concurrent writers on `store.holds`.

## What changed

- **Shared object locks for holds.** `Bucket::put_in` (for bytes already present), `Bucket::hold_in`, `Bucket::hold_all_in`, and `cache::hold_files` lock `store.objects` `FOR KEY SHARE` instead of `FOR UPDATE` and no longer write `last_held_at` when taking a hold. Only a first upload in `Bucket::put_in` inserts the `store.objects` row and keeps its exclusive insert lock until commit. `last_held_at` remains defaulted on insert and updated on release (`release_in` and `release_holders_in`), whose `FOR NO KEY UPDATE` lock does not conflict with `FOR KEY SHARE`.
- **Exclusive locks for GC and purge claims.** `Bucket::gc` and `bucket::claim_purge_in` lock `store.objects` `FOR UPDATE` before moving `state` to `deleting`. In `Bucket::gc`, the separate conditional `UPDATE` runs in a fresh `READ COMMITTED` snapshot after `FOR UPDATE` unblocks, so every in-flight `FOR KEY SHARE` hold commits or rolls back before `NOT EXISTS (SELECT 1 FROM store.holds ...)` runs.
- **Root holds taken under the root lock.** `Api::land`, `Api::delay_for_scan`, `end_scan`, and `Orchestrator::land_kept` keep `Bucket::put_in` and S3 uploads outside `LockedRoot`, and take `Hold::root` under the root lock (`Bucket::hold_all_in`, `Bucket::hold_in`, and `cache::hold_files`). That prevents two tasks in one root from racing on the same `store.holds` primary key across the root lock. Hold upserts add `WHERE store.holds.expires_at IS DISTINCT FROM EXCLUDED.expires_at` (or `IS NOT NULL`) so re-taking an unchanged hold skips the update.
- **Workarounds and manual lock-order comments removed.** Removed `cache::hold_files_under_root` (the `FOR UPDATE SKIP LOCKED` workaround), `cache::Holding`, `Bucket::lock_in`, and the object-before-root lock-order comments in `api.rs`, `bucket.rs`, `cache.rs`, `orchestrator.rs`, `submit.rs`, `writes.rs`, and `yara_qa.rs`. Updated `.sqlx/` offline query metadata.

## Testing

- Red-then-green on unfixed code:
  - `ace-core::integration bucket::two_holders_of_the_same_bytes_do_not_wait_on_each_other`: failed before the fix with Postgres `55P03` lock timeout on `store.objects`; passed after the fix.
  - `ace-pool::integration lease_api::file_asks_and_kept::a_recorder_a_late_insert_and_a_purge_all_commit_without_deadlock`: failed before the fix with 1 deadlock counted in `pg_stat_database`; passed with 0 deadlocks after the fix.
  - `ace-pool::integration lease_api::file_asks_and_kept::a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_hit_first` and `..._landing_first`: verified both commit orders pass with 0 deadlocks and land the kept result directly instead of falling back to a miss.
- Mutation proof on GC and purge serialization: removing `SELECT 1 ... FOR UPDATE` from `Bucket::gc` and `bucket::claim_purge_in` broke `bucket::gc_waits_for_an_in_flight_hold_and_keeps_the_object` (GC deleted the held object, `left: 1, right: 0`) and `bucket::claim_purge_waits_for_an_in_flight_hold_and_clears_it` (purge did not wait on the hold); both passed after restoring.
- Added failure-path and concurrency tests in `crates/ace-core/tests/bucket.rs`: `hold_all_in_rejects_missing_or_deleting_without_partial_holds` and `concurrent_first_uploads_serialize_and_upload_once`.
- Verified on the final commit via `factory.py verify` across `ace`, `ace-api`, `ace-app`, `ace-core`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, and `ace-site-example`:
  - `cargo fmt --all --check`: passed
  - `tools/sqlx-check`: passed
  - `ace-wall-clock`: passed
  - `cargo clippy --locked --all-targets ... -- -D warnings`: passed
  - `cargo test --doc --locked ...`: 14 passed, 0 failed
  - `cargo nextest run --locked ...`: 2112 passed, 28 skipped, 0 failed
  - `prepare.py --check`: `nothing found`
- Not run: `make e2e`, `make coverage`, and an x86-64 build.

## Follow-ups

None.
