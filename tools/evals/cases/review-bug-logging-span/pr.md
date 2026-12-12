# PR #118: Drain cancelled Postgres transaction begins before returning pooled connections

- URL: https://github.com/ACE-Collective/ace-rs/pull/118
- Branch: `factory/99-intermittent-postgres-25001-in-fragment` -> `main`
- Labels: `bug`, `tests`, `two-way door`

## Body

Fixes #99

## Merge danger

- **Door:** two-way (reverting the PR restores the previous `PgPool::begin` and `PgPool::begin_with` calls; no migration, persisted format, wire contract, Terraform state, or outbound action changes)
- **Blast radius:** `Db::begin` and `Db::transaction` in `ace-core`, which start every database transaction across `ace-core`, `ace-service`, `ace-api`, `ace-gui`, and `ace-app`. A defect in the begin wrapper would affect transaction startup or connection release when a caller cancels a future mid-`BEGIN`.

## Problem

In `sqlx` 0.9.0, `PgTransactionManager::begin` queues `BEGIN` (or `BEGIN ISOLATION LEVEL ...`) and awaits `wait_until_ready()` before incrementing `conn.inner.transaction_depth` from 0 to 1. Both `Rollback::drop` and `Transaction::drop` only queue `ROLLBACK` when `transaction_depth > 0`.

When a caller drops a transaction future while `BEGIN` is in flight (such as dropping an SSE stream while `alert::live` starts its `Gate::read` transaction), neither drop handler queues `ROLLBACK`. `PoolConnection::drop` then runs `PgConnection::ping()` (`Sync` + `wait_until_ready()`), which accepts `ReadyForQuery('T')` and releases the connection back into the pool still inside an open Postgres transaction with `transaction_depth == 0`. The next plain pool query executes inside that leaked transaction, and the next `Db::transaction` call fails with Postgres `25001` (`SET TRANSACTION ISOLATION LEVEL must be called before any query`).

## Changes

- `crates/ace-core/src/db.rs`:
  - Added `Db::begin_connection` and `CancelSafeBegin`, used by both `Db::begin` and `Db::transaction`.
  - `Db::begin_connection` acquires the pooled connection before starting `BEGIN`, so cancellations while waiting for a pool permit spawn no background work.
  - On the normal path, `CancelSafeBegin` polls `sqlx::Transaction::begin` inline with no extra round trip or spawned task. If dropped after polling and before completion, `Drop` hands the in-flight future to a background task bounded by `begin_drain_timeout` (`statement_timeout + 5s`, or `60s` when `statement_timeout` is zero) so `BEGIN` finishes and `tx.rollback()` runs before the connection returns to the pool.
  - Added unit tests in `db::tests` covering error, timeout, and outside-runtime drain logging.
- `crates/ace-core/tests/transactions.rs`:
  - Added deterministic single-connection regression tests (`cancelling_db_transaction_at_any_await_leaves_no_open_transaction` and `cancelling_db_begin_at_any_await_leaves_no_open_transaction`) that cancel at every `Poll::Pending` yield, run a plain pool query, run a subsequent `Db::transaction` at a different isolation level, and assert zero `idle in transaction` sessions in `pg_stat_activity`.

## Testing

- Red run before the fix (`cargo nextest run --locked --no-fail-fast -p ace-core --test integration transactions::cancelling_db_`):
  both `cancelling_db_begin_at_any_await_leaves_no_open_transaction` and `cancelling_db_transaction_at_any_await_leaves_no_open_transaction` failed at pending #2 with Postgres `25001` (`SET TRANSACTION ISOLATION LEVEL must be called before any query`).
- Green run after the fix (`cargo nextest run --locked --no-fail-fast -p ace-core --test integration transactions::cancelling_db_`): 2 passed, 0 failed.
- Unit tests (`cargo nextest run --locked -p ace-core --lib db::tests`): 3 passed, 0 failed.
- Scoped suite (`cargo nextest run --locked -p ace-core -p ace-service -p ace-gui`): 1405 passed, 4 skipped, 0 failed.
- Factory verification (`factory.py verify 99 --repo ace-rs` across `ace`, `ace-api`, `ace-app`, `ace-core`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, `ace-site-example`):
  - `cargo fmt --all --check`: passed
  - `cargo clippy --locked --all-targets ... -- -D warnings`: passed
  - `cargo nextest run --locked ...`: 1988 passed, 28 skipped, 0 failed
  - `cargo test --doc --locked ...`: passed
  - `cargo run --locked --quiet -p ace-wall-clock`: passed (886 files, no unguarded bound on a measured time)
- `prepare.py --check`: `nothing found`.
- Not run: `make e2e` and x86-64 builds.

## Follow-ups

- Once an upstream `sqlx` release fixes `PgTransactionManager::begin` cancellation handling (rolling back when `begin` is dropped before `transaction_depth` increments), `CancelSafeBegin` can be removed.
