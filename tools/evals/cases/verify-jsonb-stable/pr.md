# PR #117: Share alert-list filter predicates through analysis.filtered_alerts

URL: https://github.com/ACE-Collective/ace-rs/pull/117
Branch: factory/98-alert-list-filter-predicates-live-only-a -> main
Labels: performance, refactoring, tests, two-way door

Fixes #98

## Merge danger

- **Door:** two-way (revert restores the previous behavior; migration `0110_alert_list_filter.sql` only adds the SQL functions `analysis.jsonb_texts`, `analysis.jsonb_timestamptzs`, and `analysis.filtered_alerts` and changes no table, persisted format, wire contract, Terraform state, or outbound action)
- **Blast radius:** `ace-service` alert list reads (`Service::alerts`, `Service::alert_counts`, search alert filtering, and `ace serve-ai` alert queries). A wrong predicate in `analysis.filtered_alerts` would hide or miscount alerts for analysts and the AI API until reverted.

## What changed

- Added migration `crates/ace-core/migrations/0110_alert_list_filter.sql` defining `analysis.filtered_alerts(f jsonb) RETURNS SETOF analysis.roots` along with `analysis.jsonb_texts` and `analysis.jsonb_timestamptzs`, analogous to `svs.run_matches` (migration 0054). Passing all resolved filter inputs in one `jsonb` object keeps future filter additions from changing the function signature.
- Omitted `SET search_path` on `analysis.filtered_alerts` so PostgreSQL inlines it into calling queries and pushes outer predicates (such as search `Scope::only` on `analysis.roots.id`) and indexes onto `analysis.roots` and `analysis.observables`. `analysis.remediation_matches` keeps its own `STRICT` and `SET search_path` (migration 0100), so `ace_rs_ai` still plans and runs queries without a remediation filter under `force_generic_plan` while still being refused access to `queue` when a remediation filter is supplied.
- Updated `AlertFilterParams`, `Service::alert_counts_in`, and `Service::alert_page` in `crates/ace-service/src/alerts.rs` to build one JSONB filter object and query `analysis.filtered_alerts($1)`. Removed `bind_alert_filters!`, the duplicated 174-line `WHERE` clause, the redundant self-join on `analysis.roots` in `alert_page`, and the source-parsing test `alert_count_and_alert_page_share_identical_filter_where_clause`.
- Refreshed `.sqlx/` offline metadata for the updated `alert_page` and `alert_counts_in` queries.
- Added `filtered_alerts_function_handles_null_non_array_and_ai_role` and expanded `alert_counts_matches_alert_list_and_isolates_failures_and_permissions` (with Alert Date, Event Date, Disposition Date, inverted Disposition By / Owner `None`, and empty Observable Pattern cases) and `ai_tests::the_ai_role_holds_what_its_migration_grants_and_no_more` in `crates/ace-service/tests/service.rs`.

## Query plan comparison

Measured with `EXPLAIN (ANALYZE, BUFFERS)` on PostgreSQL 18.7 against a 25,000-alert table (25,000 observables, 25,000 results, 12,500 detections):

| Query | Baseline inline SQL | `analysis.filtered_alerts($1)` | Notes |
|---|---|---|---|
| `alert_counts` unfiltered | 5.0 ms (1,544 buffers) | 4.1 ms (1,544 buffers) | Both remediation CTEs never executed |
| `alert_counts` observable (`fqdn`) | 22.8 ms (1,602 buffers) | 27.7 ms (1,602 buffers) | Same `Index Scan` on `observables_by_value` (58 buffers) |
| `alert_counts` detection point | 18.7 ms (1,749 buffers) | 16.7 ms (1,749 buffers) | Same `Hash Join` on `analysis.detections` |
| `alert_counts` alert date (1 day) | 4.0 ms (1,544 buffers) | 7.9 ms (1,544 buffers) | `STABLE` `jsonb_timestamptzs` over RFC 3339 windows |
| `alert_page` unfiltered (`LIMIT 101`) | 22.8 ms (3,094 buffers) | 12.1 ms (1,550 buffers) | Dropping self-join halves buffer reads and avoids generic-plan nested loop |
| `alert_page` `scope.only` (3 ids) | `roots_pkey` index scan | 0.082 ms (12 buffers) | Inlining pushes `id = ANY(...)` onto `roots_pkey` |

## Testing

- **Red run before migration:** `cargo nextest run --locked -p ace-service --test service filtered_alerts_function_handles_null_non_array_and_ai_role` failed with `function analysis.filtered_alerts(unknown) does not exist`.
- **Green run after migration:** `cargo nextest run --locked -p ace-service` passed all 796/796 tests, including `filtered_alerts_function_handles_null_non_array_and_ai_role`, `alert_counts_matches_alert_list_and_isolates_failures_and_permissions`, `observable_pattern_tests::the_list_after_a_pattern_lookup_keeps_its_transactions_plan_cache_mode`, and `ai_tests::the_ai_role_holds_what_its_migration_grants_and_no_more`.
- **Factory verify (`factory.py verify 98 --repo ace-rs`):** passed across all 9 affected packages (`ace`, `ace-api`, `ace-app`, `ace-core`, `ace-gui`, `ace-pool`, `ace-search`, `ace-service`, `ace-site-example`):
  - `cargo fmt --all --check`: passed
  - `cargo clippy --locked --all-targets ... -- -D warnings`: passed
  - `cargo nextest run --locked ...`: 1,983 passed, 28 skipped, 0 failed
  - `cargo test --doc --locked ...`: 4 passed, 0 failed
  - `cargo run --locked --quiet -p ace-wall-clock`: passed
  - `tools/sqlx-check`: passed
- **Static check (`prepare.py --check`):** only one pre-existing `offset-paging` lead on `LIMIT $6 OFFSET $8` in `alert_page`, which carries an explicit justification comment (`Scope::offset` for search only; alert paging uses the keyset cursor).
- **Not run:** `make e2e`, tests for unrelated analysis module crates, and an x86-64 build.
