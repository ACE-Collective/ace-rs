# PR #147: Move task run-end bookkeeping and tree writes into shared SQL functions

URL: https://github.com/ACE-Collective/ace-rs/pull/147
Branch: factory/45-ending-a-task-s-run-and-writing-a-result -> main
Labels: refactoring, tests, two-way door

Fixes #45.

Moves the duplicated task run-end bookkeeping, result upsert, and tree addition writes into seven shared SQL functions in Postgres so each column list, pass-reset rule, and conflict handler exists once.

## Merge danger

- **Door:** two-way (migration `0115_task_end_and_tree_write_functions.sql` runs only `CREATE FUNCTION` statements with no table locks, schema changes, or wire format changes; reverting restores the prior inline SQL and leaves the functions unused)
- **Blast radius:** `ace-core` task run-time and cost recording on delay, retry, and completion (`queue.tasks`), result writes (`analysis.results`), and tree addition writes (`analysis.observables`, `analysis.relationships`, `analysis.directive_sources`, `analysis.files`, `analysis.result_additions`).

## What changed

- Added `crates/ace-core/migrations/0115_task_end_and_tree_write_functions.sql` with seven SQL functions:
  - `queue.ended_run(t queue.tasks, new_pass integer, added_analyze double precision, added_cpu double precision)` (`LANGUAGE sql STABLE PARALLEL SAFE ROWS 1`, inlined by Postgres into the `UPDATE` plan) to compute `run_seconds`, `runs`, `analyze_seconds`, `cpu_seconds`, and `run_pass`.
  - `analysis.store_result(...)` to insert or replace an `analysis.results` row and return `(id, replaced)`.
  - `analysis.upsert_observable(...)`, `analysis.add_relationships(...)`, `analysis.record_directive_sources(...)`, `analysis.add_file(...)`, and `analysis.add_result_addition(...)` for tree writes.
- Updated `Worker::delay_in`, `Worker::retry_later`, `Worker::finish_ended`, and `Worker::finish_storing` in `crates/ace-core/src/queue.rs` to call `queue.ended_run`. Updated `Worker::finish_storing` to call `analysis.store_result` through `CROSS JOIN LATERAL` over the `ended` CTE so a lost lease writes nothing.
- Updated `tree::store_result`, `tree::upsert_observable_unrefreshed`, `tree::add_relationships`, `tree::record_directive_sources`, `tree::add_file_at`, `tree::add_result_addition`, and `tree::add_from_result` (`add_once_each`) in `crates/ace-core/src/tree.rs` to call the shared `analysis.*` functions. Shared `ResultColumns::of` with `tree::insert_result_from` and extracted `relationships_json` for relationship encoding.
- Regenerated `.sqlx/` offline query metadata for the 11 changed queries.
- Added two integration tests in `crates/ace-core/tests/end_statements.rs`: `all_four_run_ends_share_ended_run_bookkeeping` (verifies all four run-ending paths call `queue.ended_run` and agree on same-pass accumulation, future and null `claimed_at` clamping, and pass-change resets) and `one_row_writers_and_add_from_result_call_shared_sql_functions` (verifies `tree::store_result`, the five one-row writers, and `tree::add_from_result` call the shared `analysis.*` functions and persist the expected rows).

## Testing

- **Red run (pre-change `ace-core`):** both new tests failed on their assertions (`delay_in must call queue.ended_run` and `one-row writers must call analysis.store_result`).
- **Green run (`ace-core`):** `cargo nextest run --locked -p ace-core` passed 485 tests (4 skipped), including all unchanged `completion::`, `end_rows::`, and `end_statements::` equivalence tests.
- **Scoped verification (`factory.py verify`):** ran against `ace-core` and its 8 dependent crates (`ace`, `ace-api`, `ace-app`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, `ace-site-example`):
  - `cargo fmt --all --check`: passed.
  - `cargo clippy --locked --all-targets ... -- -D warnings`: passed.
  - `cargo nextest run --locked --no-fail-fast ...`: 2107 passed, 0 failed, 28 skipped.
  - `cargo test --doc --locked ...`: 14 passed, 0 failed.
  - `cargo run --locked --quiet -p ace-wall-clock`: passed.
  - `tools/sqlx-check`: passed (applied migration 115 cleanly in a fresh database).
- **Host checks:** `tools/check-migrations --base origin/main --head HEAD` passed; `prepare.py --check` printed `nothing found`.
- **Not run:** `make e2e`, `make coverage`, and x86-64 builds.

## Follow-ups

None.
