# PR #150: Split scoped and unscoped eligibility reads so generic plans use indexes

- URL: https://github.com/ACE-Collective/ace-rs/pull/150
- Base: main
- Head: factory/38-the-scoped-eligibility-read-can-t-use-it
- Labels: bug, performance, tests, two-way door

Fixes #38

## Merge danger

- **Door:** two-way (revert restores the previous combined SQL statement; no migration, persisted format, wire contract, Terraform state, or outbound action)
- **Blast radius:** Eligibility reads in `ace-core` under the root lock; a wrong filter or row decode would skip or duplicate queued tasks for a root.

## What changed

`orchestrator::eligibility_read` (`crates/ace-core/src/orchestrator.rs`) previously ran one `UNION ALL` statement for both scoped and whole-root reads, filtering each branch with `($2::bigint[] IS NULL OR id = ANY($2))` (and `observable_id = ANY($2)` on `analysis.results` and `queue.tasks`). Under a generic plan, Postgres cannot push that `IS NULL OR = ANY($2)` predicate into the `(root_id, id)` or `(root_id, observable_id)` index conditions, so a scoped read scanned every row of the root on all three tables. Under Postgres's default `plan_cache_mode = auto`, seven unscoped calls on one connection switched that prepared statement to a generic whole-root scan for subsequent scoped landings.

- Split `orchestrator::eligibility_read` into a scoped query (`WHERE root_id = $1 AND id = ANY($2)` / `observable_id = ANY($2)`), an unscoped query (`WHERE root_id = $1`), and an empty-slice fast path (`Some([])`), decoding both queries through a shared `EligibilityRow` struct.
- Updated `.sqlx/` offline query metadata for the two queries and removed the old combined query entry.
- Updated `docs/measurements/task-cost.md` to cross-reference #38 and added a *Scoped and unscoped eligibility reads (#38)* section with three-run `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)` results on PostgreSQL 18.7 (20,000-observable root, 40,000 results, 40,000 tasks): scoped generic reads of 20 observables drop from 2,317 buffers (8.43 to 13.97 ms) stale and 1,627 buffers (7.92 to 19.25 ms) fresh to 16 buffers (0.039 to 0.084 ms) stale and 14 buffers (0.041 to 0.146 ms) fresh.

## Testing

- **Red on HEAD (`809e847a`):** `cargo nextest run --locked -p ace-core --test integration root_plans::the_scoped_eligibility_read_reads_the_same_rows_however_large_the_root` failed with `fresh=false, analysis.observables: rows read, on the root and with 1000 more observables: 60, 1060`.
- **Green after fix:**
  - `root_plans::the_scoped_eligibility_read_reads_the_same_rows_however_large_the_root` passed under `plan_cache_mode = force_generic_plan` across both stale and fresh statistics for all three tables (`analysis.observables`, `analysis.results`, `queue.tasks`).
  - `root_plans::unscoped_eligibility_reads_do_not_switch_scoped_reads_to_a_whole_root_scan` passed under default `plan_cache_mode = auto` after seven unscoped calls on one connection, confirming both bounded scoped reads on all three tables and zero rows read for `Some(&[])`.
  - `root_plans::the_lookups_answer_as_the_joins_did` passed with `only = Some(&[])` added alongside `None` and `Some(ids)` across all 40 varied roots.
- **Full verification (`factory.py verify 38 --repo ace-rs` on commit `c85f0cee`):**
  - `cargo fmt --all --check`: passed
  - `cargo clippy --locked --all-targets` on `ace-core` and its 8 dependent crates: passed
  - `cargo nextest run --locked` on `ace-core` and its 8 dependent crates: 2,107 passed, 0 failed, 28 skipped
  - `cargo test --doc --locked` on the same 9 crates: 14 passed, 0 failed
  - `ace-wall-clock`: 986 files, no unguarded bound on a measured time
  - `tools/sqlx-check`: passed
- `python3 .agents/skills/ace-review/scripts/prepare.py --check --repo <worktree>`: `nothing found`
- **Not run:** `make e2e`, full-stack `tools/task-cost/measure`, and x86-64 builds.
