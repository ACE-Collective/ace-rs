# PR #120: Join ace serve background workers concurrently and align container stop timeouts

URL: https://github.com/ACE-Collective/ace-rs/pull/120
Branch: factory/116-serve-with-joins-13-workers-sequentially -> main
Labels: bug, tests, two-way door

Fixes #116

## Site operators

1. In your site workspace's `compose.yaml`, add `stop_grace_period: 60s` to `core` and `stop_grace_period: 30s` to `ace` to match ace-rs's `compose.yaml`. Skipping this fails stack-parity checks and leaves Docker's 10 s default grace period shorter than `ace serve`'s worst-case shutdown.
   ```yaml
   services:
     core:
       stop_grace_period: 60s
     ace:
       stop_grace_period: 30s
   ```
2. Run `terraform apply` in your Terraform environment after updating to the ace-rs tag that carries this change (automatic zero-downtime rolling deploy). `deploy/aws/ecs.tf` sets `stopTimeout = 60` on the `core` container and `stopTimeout = 30` on the `web` container, registering new ECS task definition revisions and rolling both services without replacing any stateful resource. Skipping this keeps ECS's 30 s default on `core`, which can send `SIGKILL` before `core`'s 45 s worst-case shutdown finishes.

## Merge danger

- **Door:** two-way (revert restores the previous sequential worker joins, ECS task definition revisions, and Compose stop grace periods; no migration, persisted format, stateful Terraform replacement, or outbound action)
- **Blast radius:** `ace serve` shutdown in `all`, `core`, and `web` modes (ECS Fargate `core` and `web` services and local Compose `core` and `ace` services). A bug in concurrent worker polling could stall shutdown until the container stop timeout or skip a worker's timeout or panic log.

## What changed

- `crates/ace-app/src/serve.rs`: replaced the 13 sequential `join_worker` awaits in `serve_with` with `join_workers`, which polls all present worker join futures concurrently on the current task. Because all 13 workers already share one `CancellationToken` and begin shutting down together, the worker shutdown phase now finishes within `max(timeouts)` (15 s) instead of `sum(timeouts)` (80 s), cutting worst-case `core` shutdown from 105 s to 45 s (25 s lease API drain, 15 s concurrent worker join, 5 s Tokio runtime shutdown).
- `deploy/aws/ecs.tf` and `deploy/aws/tests/module.tftest.hcl`: moved ECS container definitions into locals so `terraform test` can inspect them at plan time, set `stopTimeout = 60` on `core` and `stopTimeout = 30` on `web` (covering shutdown budgets plus OTLP flush headroom), and added a plan assertion covering both values.
- `compose.yaml`: set `stop_grace_period: 60s` on `core` and `stop_grace_period: 30s` on `ace`.

## Testing

Red before green:
- `cargo nextest run --locked -p ace-app join_workers_waits_concurrently_up_to_longest_timeout`: failed against sequential `join_workers` under paused Tokio time (timed out at 16 s while sequential joins needed 80 s), then passed in 0.046 s after polling worker futures concurrently.
- `terraform test` in `deploy/aws`: failed on the new `stopTimeout` assertion (1 passed, 1 failed) before editing `ecs.tf`, then passed (2 passed, 0 failed) after adding `stopTimeout = 60` on `core` and `stopTimeout = 30` on `web`.

Verification on final commit (`3f9165d3`):
- `cargo fmt --all --check`: passed
- `cargo clippy --locked --all-targets -p ace -p ace-app -p ace-site-example -- -D warnings`: passed
- `cargo nextest run --locked --no-fail-fast -p ace -p ace-app -p ace-site-example`: 277 passed, 0 failed, 0 skipped (including the two new `join_workers` tests)
- `cargo test --doc --locked -p ace -p ace-app -p ace-site-example`: 0 passed, 0 failed
- `cargo run --locked --quiet -p ace-wall-clock`: 886 files, no unguarded bound on a measured time
- `terraform fmt -check && terraform validate && terraform test` in `deploy/aws`: 2 passed, 0 failed
- `bin/check-coexistence && tests/coexistence/run`: passed (17 coexistence test cases)
- `python3 .agents/skills/ace-review/scripts/prepare.py --check`: nothing found

Not run:
- `make e2e`
- Live ECS Fargate deploy
- x86-64 build
