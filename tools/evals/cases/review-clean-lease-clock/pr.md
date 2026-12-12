# PR #135: Check task lease expiry against Postgres now() in api::read

URL: https://github.com/ACE-Collective/ace-rs/pull/135
Base: main
Head: factory/127-check-task-lease-expiry-against-postgres
Labels: bug, two-way door

Fixes #127

Move the task lease expiry check in `api::read` from the `ace serve` host clock (`Utc::now()`) to Postgres `now()`, matching how `queue.tasks.lease_expires_at` is written on claim and renewal and checked by the lease reaper.

## Merge danger

- **Door:** two-way (revert restores the previous behavior; no migration, persisted format, wire format, Terraform state, or outbound action)
- **Blast radius:** `ace serve` worker read requests (`POST /api/worker/v1/tasks/{id}/reads/{read}`). A wrong expiry predicate would either reject valid lookup reads with 409 `LeaseLost` or allow reads on expired leases (including mutating reads such as `rate-limit-slot`, `archived-email`, `root-cache-*`, and `remediation-check`) until the reaper clears them.

## What changed

- `crates/ace-core/src/queue.rs`: added `Worker::owned_unexpired`, sharing the query with `Worker::owned` through `owned_where` and evaluating `AND (NOT $3 OR t.lease_expires_at > now())` in Postgres. `Worker::owned` keeps its signature and behavior.
- `crates/ace-core/src/api.rs`: replaced `worker.owned(TaskId(id)).await?.filter(|task| task.lease_expires_at > Utc::now())` in `api::read` with `worker.owned_unexpired(TaskId(id)).await?`.
- `crates/ace-core/src/reads.md`: updated the 409 row to note that reads use `Worker::owned_unexpired` (`lease_expires_at > now()` in Postgres).
- `.sqlx/`: refreshed offline query metadata with `cargo sqlx prepare --workspace -- --all-targets`.
- `crates/ace-pool/tests/lease_api.rs`: added `a_read_checks_lease_expiry_against_postgres_now_under_clock_skew`, shadowing `now()` in the test's isolated database to cover Postgres leading and lagging the API host.
- `crates/ace-core/tests/leases.rs`: added `owned_unexpired_checks_lease_expiry_against_postgres_now`, covering active leases, expired leases (contrasted with `Worker::owned`), another worker, extended leases, and completed tasks.

## Testing

- Red-then-green proof with `cargo nextest run --locked -p ace-pool --test integration a_read_checks_lease_expiry_against_postgres_now_under_clock_skew`:
  - Before the fix: failed with `left: None, right: Some(409)` because `api::read` accepted a lease expired by Postgres `now()` while it remained ahead of host `Utc::now()`.
  - After the fix: passed (1 passed, 0.346s) for both clock-skew directions.
- Dev container checks on `ace-core` and `ace-pool`:
  - `cargo fmt --all --check`: passed.
  - `cargo clippy --locked --all-targets -p ace-core -p ace-pool -- -D warnings`: passed.
  - `cargo run --locked --quiet -p ace-wall-clock`: passed (893 files, no unguarded bound on a measured time).
  - `tools/sqlx-check`: passed.
  - `cargo test --doc --locked -p ace-core -p ace-pool`: passed (0 failed).
  - `cargo nextest run --locked -p ace-core -p ace-pool`: 781 passed, 18 skipped, including the existing 409 expired-lease refusal tests in `crates/ace-pool/tests/lease_api.rs`.
- `prepare.py --check` on the worktree: `nothing found`.
- `factory.py verify 127 --repo ace-rs` across `ace-core`, `ace-pool`, and their 7 dependent crates (`ace`, `ace-api`, `ace-app`, `ace-gui`, `ace-search`, `ace-service`, `ace-site-example`): `fmt`, `clippy`, `sqlx-check`, `ace-wall-clock` (893 files), doctests (4 passed, 0 failed), and `cargo nextest` (2072 passed, 28 skipped) all passed.
- Not run: `make e2e`, `make coverage`, and x86-64 builds.
