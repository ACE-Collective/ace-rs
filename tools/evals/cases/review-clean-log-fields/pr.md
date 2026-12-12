# PR #113: Alert stream session-ended debug log includes the root UUID

URL: https://github.com/ACE-Collective/ace-rs/pull/113
Base: main <- factory/111-alert-stream-session-ended-debug-log-omi
Labels: bug, logging, GUI, two-way door

Fixes #111

Include the alert's `root` UUID in the `DEBUG` log recorded when a live alert stream (`GET /alerts/{id}/live`) closes after its session expires or changes actors, so operators filtering debug logs by alert UUID see why the stream closed.

## Merge danger

- **Door:** two-way (revert restores the previous log format; no migration, persisted format, Terraform state, overlay key, or outbound action)
- **Blast radius:** confined to the `DEBUG` log line emitted by `GET /alerts/{id}/live` in `ace-gui` when a stream's session ends; no effect on HTTP responses, SSE events, authentication checks, or stream teardown.

## What changed

- `crates/ace-gui/src/alert.rs`: add `root = %self.watch.root()` to the `tracing::debug!` call in `Streaming::next` when a heartbeat detects an ended session or changed actor, matching every sibling log call in `Streaming::next`.
- `crates/ace-gui/tests/gui.rs`: extend `a_stream_ends_with_its_session_and_checks_its_reader` with `LogCapture::this_thread()` to assert the session-ended `DEBUG` record is absent during healthy heartbeats before logout and includes both `actor={alice}` and `root={root}` after logout.

## Testing

- Red run before the fix: `cargo nextest run --locked -p ace-gui --test gui a_stream_ends_with_its_session_and_checks_its_reader` (0 passed, 1 failed at `crates/ace-gui/tests/gui.rs:2930` because the captured `DEBUG` line logged `actor=...` without `root=`).
- Green run after the fix: `cargo nextest run --locked -p ace-gui --test gui a_stream_ends_with_its_session_and_checks_its_reader` (1 passed, 0 failed).
- `cargo fmt --all --check`: passed.
- `cargo clippy --locked --all-targets -p ace -p ace-app -p ace-gui -p ace-pool -p ace-site-example -- -D warnings`: passed.
- `cargo nextest run --locked --no-fail-fast -p ace -p ace-app -p ace-gui -p ace-pool -p ace-site-example` (via `factory.py verify`): 725 passed, 0 failed, 14 skipped (169 passed, 0 failed, 0 skipped in `ace-gui`).
- `cargo test --doc --locked -p ace -p ace-app -p ace-gui -p ace-pool -p ace-site-example`: 4 passed, 0 failed.
- `cargo run --locked --quiet -p ace-wall-clock`: 886 files, no unguarded bound on a measured time.
- `python3 .agents/skills/ace-review/scripts/prepare.py --check`: nothing found.
- Not run: full-workspace `make test` outside `ace-gui` and its four dependent crates, `make e2e`, and x86-64 builds.
