# PR #138: Keep an observable's depth on its task so shallowest_pending and pending_above probe an index

- URL: https://github.com/ACE-Collective/ace-rs/pull/138
- Base: main
- Head: factory/40-keep-an-observable-s-depth-on-its-task-s
- Labels: enhancement, performance, two-way door

Fixes #40

## Merge danger

- **Door:** two-way (purely additive migrations: nullable `queue.tasks.depth` column, triggers that also fill `depth` for older writers during a rolling deploy, batched backfill touching only the new column, and a concurrent partial index; reverting restores the previous behavior)
- **Blast radius:** file analysis-path settling in `ace-core` (`tree::shallowest_pending` under the root's lock in `settle_paths`, and `tree::pending_above` on lease path checks). Wrong task depths could settle a file under a deeper path or hold a file until `PATH_HOLD_LIMIT` (60 s).

## What changed

- **Migrations (`0113_task_depth.sql`, `0114_task_depth_backfill.sql`, `0115_task_depth_index.sql`):**
  - `0113` adds nullable `queue.tasks.depth integer` under `SET LOCAL lock_timeout = '5s'`, adds a `BEFORE INSERT ... WHEN (NEW.depth IS NULL)` trigger (`tasks_fill_depth`) so inserts omitting `depth` still populate it, and adds an `AFTER UPDATE OF depth ... WHEN (NEW.depth IS DISTINCT FROM OLD.depth)` trigger (`observables_sync_task_depth`) so `queue.tasks.depth` stays in sync if `analysis.observables.depth` decreases when a shallower parent adds an existing observable.
  - `0114` (`-- no-transaction`) backfills existing `queue.tasks` rows where `depth IS NULL` in 1,000-row batches, each with `SET LOCAL lock_timeout = '5s'` and its own `COMMIT`.
  - `0115` (`-- no-transaction`) creates `tasks_pending_depth` concurrently on `(root_id, depth) WHERE state IN ('queued', 'delayed', 'running')`. Keeping the index narrow (same 20-byte key width as `tasks_by_root`, over unfinished rows only) keeps its B-tree height at or below `tasks_by_root`'s so custom plans on roots newer than statistics always pick it.
- **Task inserts (`crates/ace-core/src/queue.rs`):** `Pending::flush` (which already joins `analysis.observables`) and `queue_hooks` write `o.depth` directly, so the `BEFORE INSERT` trigger is skipped on normal queueing.
- **Indexed probes (`crates/ace-core/src/tree.rs`):** `tree::pending_above` checks `t.depth < $2` and `tree::shallowest_pending` uses `SELECT t.depth ... AND t.depth IS NOT NULL ORDER BY t.depth ASC LIMIT 1` against `tasks_pending_depth`.
- **Measurement (`tools/task-cost/settle-paths.sql`, `docs/measurements/task-cost.md`):** Added `pending_above_40` and `shallowest_40` to `settle-paths.sql` and recorded three-run results in `docs/measurements/task-cost.md`. On 29,997 queued tasks (PostgreSQL 18.7), `shallowest_pending` drops from 90,629 to 90,633 shared buffers (21.3 to 39.1 ms) to 3 to 4 buffers (0.013 to 0.034 ms), and `pending_above` stays at 2 to 4 buffers (0.010 to 0.020 ms) across stale and fresh statistics, custom and generic plans, and both task states.

## Testing

- **Red on HEAD (`58f037f0`):** `cargo nextest run --locked -p ace-core --test integration root_plans::pending_depth_reads_do_not_grow_with_unfinished_tasks` failed on the first case with `shallowest_pending (with_shallow=false, fresh=false, Custom): small=41, large=2041`.
- **Green with the change:**
  - `factory.py verify 40 --repo ace-rs` passed all checks across `ace-core` and its 8 dependent crates (`ace`, `ace-api`, `ace-app`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, `ace-site-example`): `cargo fmt --all --check`, `cargo clippy --locked --all-targets ... -- -D warnings`, `cargo nextest run --locked` (2,077 run, 2,077 passed, 28 skipped), `cargo test --doc --locked` (4 passed, 0 failed), `ace-wall-clock`, and `tools/sqlx-check`.
  - New and updated tests: `root_plans::pending_depth_reads_do_not_grow_with_unfinished_tasks`, `root_plans::the_lookups_answer_as_the_joins_did` (now comparing `tree::shallowest_pending` directly against #30's SQL across 40 varied roots), `root_plans::pending_above_reads_the_same_rows_however_many_observables_the_root_has`, `root_plans::settling_files_reads_the_unfinished_tasks_once`, `tree::task_depth_tracks_observable_depth_on_queue_and_update`, and `tree::migration_0114_backfills_task_depth_in_batches_and_is_idempotent`.
  - `python3 .agents/skills/ace-review/scripts/prepare.py --check --repo <worktree>` printed `nothing found`.
- **Not run:** `make e2e`, full-stack `tools/task-cost/measure` runs on the small sample roots, and an x86-64 build.
