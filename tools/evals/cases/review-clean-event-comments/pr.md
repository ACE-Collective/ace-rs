# PR #136: Read event page alert comments only when allowed and alerts exist

URL: https://github.com/ACE-Collective/ace-rs/pull/136
Branch: factory/130-event-page-reads-alert-comments-uncondit -> main
Labels: bug, logging, GUI, tests, two-way door

Fixes #130

## Merge danger

- **Door:** two-way (revert restores the previous behavior; no migration, persisted format, Terraform state, or outbound action)
- **Blast radius:** `GET /events/{event}` alert comments rendering and warning logs. A mistake in the permission gate could either show alert comments to viewers holding `event:read` without `alert:read` or hide them from authorized viewers on the event page.

## What changed

- Added `Service::alert_comments_if_allowed` in `crates/ace-service/src/alert_comments.rs` backed by `Gate::read_if_allowed` under `ALERT_READ`. It enforces the `MAX_COMMENTED_ALERTS` bound check, shares `comments_of(tx.conn(), roots)` with `Service::alert_comments`, and leaves `Service::alert_comments` strict (`PermissionDenied` with its `WARN` log).
- Updated `events::event_page` in `crates/ace-gui/src/events.rs` to guard the read with `if !view.alerts.is_empty()`, call `gui.service.alert_comments_if_allowed(&viewer.actor, &alerts).await`, ignore `Ok(None)`, and log `Err(error)` at `WARN` with `actor = %viewer.actor`, `event = event.id`, and `error = &error as &dyn std::error::Error`.
- Extended `crates/ace-service/tests/service.rs` (`require_tests::read_if_allowed_returns_none_without_logging_and_reads_when_allowed` and `read_if_allowed_skips_body_when_denied_and_propagates_errors_when_allowed`) and `crates/ace-gui/tests/gui.rs` (`optional_panels_check_permission_once_and_log_no_denial` and `event_page_alert_comments_failure_logs_actor_event_and_error_chain`) to verify quiet `Ok(None)` when unauthorized, authorized reads with no extra `service.permissions` scan, empty-event scan skipping, `MAX_COMMENTED_ALERTS` validation, database error propagation, and structured `WARN` logging with `actor`, `event`, and `error.sources=`.

## Testing

- Red run before the fix (`cargo nextest run --locked -p ace-gui --test gui -E 'test(=optional_panels_check_permission_once_and_log_no_denial) | test(=event_page_alert_comments_failure_logs_actor_event_and_error_chain)'`): 0 passed, 2 failed. `optional_panels_check_permission_once_and_log_no_denial` failed on the two `WARN` lines logged for a viewer holding `event:read` without `alert:read`, and `event_page_alert_comments_failure_logs_actor_event_and_error_chain` failed because the warning omitted `event` and `error.sources=`.
- Green targeted run after the fix (`cargo nextest run --locked -p ace-service -p ace-gui -E 'test(=optional_panels_check_permission_once_and_log_no_denial) | test(=event_page_alert_comments_failure_logs_actor_event_and_error_chain) | test(read_if_allowed_)'`): 4 passed, 0 failed.
- Scoped crate checks (`cargo fmt --all --check`, `cargo clippy --locked --all-targets -p ace-service -p ace-gui -- -D warnings`, `cargo nextest run --locked -p ace-service -p ace-gui`, `cargo test --doc --locked -p ace-service -p ace-gui`, `cargo run --locked --quiet -p ace-wall-clock`): 977 nextest passed, 4 doctests passed (2 ok, 2 compile_fail), 893 files checked by `ace-wall-clock`.
- `factory.py verify 130 --repo ace-rs` (`ace`, `ace-api`, `ace-app`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, `ace-site-example`): `fmt`, `clippy`, `doctests`, and `ace-wall-clock` passed; `nextest` passed 1601 tests (24 skipped).
- `python3 .agents/skills/ace-review/scripts/prepare.py --check`: `nothing found`.
- Not run: `make e2e`, crates outside the 8 changed and dependent packages, and x86-64 builds.
