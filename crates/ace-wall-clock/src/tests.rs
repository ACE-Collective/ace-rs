//! The check's cases: each form of a cap on an elapsed time or a floor on a time remaining is
//! caught, and a hang guard with its comment, the other side of each, a poll's own deadline, a
//! bound that allows for a measured time and library code pass. The first fifty are those of the
//! Python check this replaced (tools/wall-clock/self-test); the rest are the forms ace-review's
//! rounds 28 and 29 found it missed or misread, each with its passing counterpart.

use std::collections::BTreeSet;

use crate::analysis::Bound;
use crate::{Input, check_all, check_input, check_source, test_path};

fn dedent(text: &str) -> String {
    let lines: Vec<&str> = text.trim_matches('\n').lines().collect();
    let margin = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    lines
        .iter()
        .map(|l| if l.len() >= margin { &l[margin..] } else { "" })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The first lines of the unguarded assertions the check flags in a whole source of test code.
fn flagged_in(source: &str, whole: bool) -> Vec<usize> {
    check_source(&dedent(source), whole)
        .expect("parses")
        .into_iter()
        .filter(|(_, guarded)| !guarded)
        .map(|(found, _)| found.first)
        .collect()
}

/// The first lines of the assertions flagged in a test function with this body: line 3 is the
/// body's first.
fn flagged(body: &str) -> Vec<usize> {
    let body: String = dedent(body).lines().map(|l| format!("    {l}\n")).collect();
    let source = format!("#[tokio::test]\nasync fn a_test() {{\n{body}}}\n");
    check_source(&source, false)
        .expect("parses")
        .into_iter()
        .filter(|(_, guarded)| !guarded)
        .map(|(found, _)| found.first)
        .collect()
}

fn bounds(body: &str) -> Vec<Bound> {
    let body: String = dedent(body).lines().map(|l| format!("    {l}\n")).collect();
    let source = format!("#[test]\nfn a_test() {{\n{body}}}\n");
    check_source(&source, false)
        .expect("parses")
        .into_iter()
        .map(|(found, _)| found.bound)
        .collect()
}

// --- caught, from the Python check -------------------------------------------------------

#[test]
fn elapsed_compared_in_the_assertion() {
    assert_eq!(
        flagged(
            r#"
            let started = Instant::now();
            work().await;
            assert!(started.elapsed() < Duration::from_secs(1));
            "#
        ),
        [5]
    );
}

#[test]
fn elapsed_converted_then_compared() {
    assert_eq!(
        flagged(r#"assert!(t.elapsed().as_secs_f64() < 2.0, "{:?}", t.elapsed());"#),
        [3]
    );
}

#[test]
fn the_constant_on_the_left() {
    assert_eq!(
        flagged("assert!(Duration::from_secs(1) > started.elapsed());"),
        [3]
    );
}

#[test]
fn a_variable_assigned_from_elapsed() {
    assert_eq!(
        flagged(
            r#"
            let to_token = started.elapsed();
            assert!(to_token < Duration::from_millis(100), "{to_token:?}");
            "#
        ),
        [4]
    );
}

#[test]
fn a_variable_assigned_from_duration_since() {
    assert_eq!(
        flagged(
            "
            let waited = seen.saturating_duration_since(kept);
            assert!(waited >= renewal && waited < renewal * 2);
            "
        ),
        [4]
    );
}

#[test]
fn one_instant_less_another() {
    assert_eq!(
        flagged(
            "
            let before = Instant::now();
            work().await;
            let after = Instant::now();
            assert!(after - before <= Duration::from_secs(1));
            "
        ),
        [6]
    );
}

#[test]
fn one_row_timestamp_less_another() {
    assert_eq!(
        flagged(
            r#"
            let finished = ended.finished_at.expect("finished");
            let deadline = running.deadline_at.expect("a deadline");
            let late = finished - deadline;
            assert!(late < chrono::Duration::milliseconds(1500), "{late}");
            "#
        ),
        [6]
    );
}

#[test]
fn a_range_over_a_seconds_value() {
    assert_eq!(
        flagged(r#"assert!((0.25..0.55).contains(&delayed_seconds), "{delayed_seconds}");"#),
        [3]
    );
}

#[test]
fn a_range_over_a_value_named_for_its_key() {
    assert_eq!(
        flagged(
            r#"
            let waited = file_type["oldest_waiting_seconds"].as_i64().unwrap();
            assert!((600..660).contains(&waited), "{waited}");
            "#
        ),
        [4]
    );
}

#[test]
fn a_seconds_value_from_the_database() {
    assert_eq!(
        flagged(
            r#"
            let seconds: f64 = sqlx::query_scalar("SELECT extract(epoch FROM ended_at - started_at)")
                .fetch_one(db.pool())
                .await
                .expect("reads");
            assert!(seconds < 15.0, "{seconds}");
            "#
        ),
        [7]
    );
}

#[test]
fn a_value_the_database_works_out_from_its_clock() {
    assert_eq!(
        flagged(
            r#"
            let wait: f64 = sqlx::query_scalar(
                "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads");
            assert!((55.0..=60.0).contains(&wait), "{wait}");
            "#
        ),
        [9]
    );
}

#[test]
fn a_field_named_for_a_measured_time_read_back() {
    assert_eq!(
        flagged(
            r#"
            let row = client.lease(&thread).await.expect("leases");
            assert!(row.run_ms <= 30_000);
            "#
        ),
        [4]
    );
}

#[test]
fn a_bare_secs_value() {
    assert_eq!(flagged("assert!(wait_secs < 5);"), [3]);
}

#[test]
fn a_cap_from_settings() {
    assert_eq!(
        flagged("assert!(started.elapsed() < Duration::from_millis(settings.timeout_ms * 2));"),
        [3]
    );
}

#[test]
fn a_block_that_gives_a_duration() {
    assert_eq!(
        flagged(
            "
            let took = {
                let started = Instant::now();
                work();
                started.elapsed()
            };
            assert!(took < Duration::from_millis(100));
            "
        ),
        [8]
    );
}

#[test]
fn a_spawned_tasks_duration() {
    assert_eq!(
        flagged(
            "
            let took = tokio::spawn(async move {
                let started = Instant::now();
                work().await;
                started.elapsed()
            })
            .await
            .unwrap();
            assert!(took < Duration::from_millis(100));
            "
        ),
        [10]
    );
}

#[test]
fn an_accumulated_duration() {
    assert_eq!(
        flagged(
            "
            let mut total = Duration::ZERO;
            let started = Instant::now();
            work();
            total += started.elapsed();
            assert!(total < Duration::from_millis(100));
            "
        ),
        [7]
    );
}

#[test]
fn a_clock_started_in_each_for_case() {
    assert_eq!(
        flagged(
            r#"
            for case in CASES {
                let started = Instant::now();
                run(case);
                assert!(started.elapsed() < Duration::from_millis(100), "{case}");
            }
            "#
        ),
        [6]
    );
}

#[test]
fn a_clock_started_in_each_pass_of_a_loop() {
    assert_eq!(
        flagged(
            "
            loop {
                let started = Instant::now();
                if run().await {
                    break;
                }
                assert!(started.elapsed() < Duration::from_millis(100));
            }
            "
        ),
        [8]
    );
}

#[test]
fn a_seconds_value_bound_to_each_row() {
    assert_eq!(
        flagged(
            r#"
            let rows = runs(db).await;
            for (module, run_seconds) in rows {
                assert!(run_seconds < 15.0, "{module}");
            }
            "#
        ),
        [5]
    );
}

#[test]
fn the_floor_of_a_time_remaining() {
    assert_eq!(
        flagged(
            r#"
            let wait: f64 = sqlx::query_scalar(
                "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads");
            assert!(wait >= 59.9, "{wait}");
            let scan = client.lease_scan(Duration::from_secs(5)).await.expect("leases");
            assert!(scan.deadline_seconds > 29.9);
            assert!(29.9 < scan.deadline_seconds);
            let left = ctx.time_left();
            assert!(left > Duration::from_secs(295));
            "#
        ),
        [9, 11, 12, 14]
    );
}

#[test]
fn the_cap_of_an_elapsed_time_from_the_databases_clock() {
    assert_eq!(
        flagged(
            r#"
            let age: f64 = sqlx::query_scalar(
                "SELECT extract(epoch FROM now() - created_at)::float8 FROM queue.tasks",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads");
            assert!(age < 5.0, "{age}");
            "#
        ),
        [9]
    );
}

#[test]
fn an_assertion_over_several_lines() {
    assert_eq!(
        flagged(
            r#"
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "{:?}",
                started.elapsed()
            );
            "#
        ),
        [3]
    );
}

#[test]
fn a_difference_within_a_wide_tolerance() {
    assert_eq!(flagged("assert!((wait_seconds - 60.0).abs() < 5.0);"), [3]);
}

#[test]
fn a_comment_that_isnt_a_hang_guard() {
    assert_eq!(
        flagged(
            "
            // the lifetime bounds every try
            assert!(started.elapsed() < Duration::from_secs(3));
            "
        ),
        [4]
    );
}

// --- passes, from the Python check -------------------------------------------------------

#[test]
fn a_hang_guard_above() {
    assert_eq!(
        flagged(
            "
            // hang guard: the timeout is 300 ms; 5 s catches a request without one
            assert!(started.elapsed() < Duration::from_secs(5));
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn a_hang_guard_over_several_comment_lines() {
    assert_eq!(
        flagged(
            "
            // hang guard: the notification, not a renewal: the first renewal comes a third of the
            // lease after the claim, so this bound is half that
            assert!(to_token < lease / 3 / 2);
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn a_hang_guard_inside_the_assertion() {
    assert_eq!(
        flagged(
            r#"
            assert!(
                // hang guard: a hang, not how soon the tool starts
                started.elapsed() < Duration::from_secs(30),
                "no tool running"
            );
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn a_hang_guard_at_the_end_of_the_line() {
    assert_eq!(
        flagged(
            "assert!(started.elapsed() < Duration::from_secs(30)); // hang guard: a 1 s timeout"
        ),
        [0usize; 0]
    );
}

#[test]
fn a_lower_bound() {
    assert_eq!(
        flagged(
            "
            let waited = started.elapsed();
            assert!(waited >= Duration::from_secs(1));
            assert!(started.elapsed() > Duration::from_millis(900));
            assert!(Duration::from_secs(1) <= waited);
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn an_open_range() {
    assert_eq!(
        flagged("assert!((5.0..).contains(&delayed_seconds));"),
        [0usize; 0]
    );
}

#[test]
fn a_polls_own_deadline() {
    assert_eq!(
        flagged(
            r#"
            let started = Instant::now();
            while !done().await {
                assert!(started.elapsed() < Duration::from_secs(30), "never done");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let process = loop {
                if let Some(process) = child() {
                    break process;
                }
                assert!(started.elapsed() < limit, "no child");
            };
            while !std::fs::read_dir("/proc")
                .expect("lists")
                .any(|entry| entry.is_ok())
            {
                assert!(started.elapsed() < Duration::from_secs(30), "no tool running");
            }
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn a_bound_that_allows_for_the_measured_time() {
    assert_eq!(
        flagged(
            r#"
            let real = written.elapsed().as_secs_f64() + 1.0;
            assert!(running as f64 <= 40.0 + real, "{running}");
            assert!(seconds >= moved - CLOCKS && seconds <= moved + real + CLOCKS);
            assert!(seconds <= (chrono::Utc::now() - before).as_seconds_f64() + 60.0);
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn a_collection_of_measured_times() {
    assert_eq!(
        flagged(
            r#"
            let mut real = BTreeMap::new();
            real.insert("held", run.elapsed().as_secs_f64());
            let real = real[module];
            assert!(seconds <= moved + real + CLOCKS);
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn two_measured_times_compared() {
    assert_eq!(
        flagged(
            "
            assert!((seconds - total_seconds).abs() < 1e-9);
            assert!(first.elapsed() < second.elapsed());
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn the_cap_of_a_time_remaining() {
    assert_eq!(
        flagged(
            r#"
            let wait: f64 = sqlx::query_scalar(
                "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads");
            assert!(wait <= 60.0, "{wait}");
            let scan = client.lease_scan(Duration::from_secs(5)).await.expect("leases");
            assert!(scan.deadline_seconds <= 30.0);
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn a_floor_that_allows_for_the_measured_time() {
    assert_eq!(
        flagged(
            r#"
            let asked = Instant::now();
            let scan = client.lease_scan(Duration::from_secs(5)).await.expect("leases");
            let leasing = asked.elapsed().as_secs_f64();
            assert!(scan.deadline_seconds >= 30.0 - leasing - 1.0);
            let made = Instant::now();
            let left = ctx.time_left();
            assert!(left >= Duration::from_secs(300).saturating_sub(made.elapsed()));
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn a_query_that_only_filters_or_moves_times() {
    assert_eq!(
        flagged(
            r#"
            let recent: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM queue.tasks WHERE created_at > now() - interval '1 hour'",
            )
            .fetch_one(db.pool())
            .await
            .expect("counts");
            assert!(recent <= 2);
            let moved = sqlx::query("UPDATE queue.tasks SET claimed_at = now() - interval '150 seconds'")
                .execute(db.pool())
                .await
                .expect("moves")
                .rows_affected();
            assert!(moved <= 1);
            "#
        ),
        [0usize; 0]
    );
}

#[test]
fn names_that_arent_a_measured_time() {
    assert_eq!(
        flagged(
            "
            assert!(settings.retry_seconds < 3600);
            assert!(ms.len() < 3);
            let delay_secs = backoff(attempt);
            assert!(delay_secs <= 300);
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn an_equality_to_a_floats_precision() {
    assert_eq!(
        flagged(
            "
            assert!((settings.retry_backoff_seconds - 2.0).abs() < f64::EPSILON);
            assert!((share_seconds - 100.0).abs() < 1e-9);
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn the_elapsed_time_only_in_the_message() {
    assert_eq!(
        flagged(r#"assert!(count < 5, "took {:?}", started.elapsed());"#),
        [0usize; 0]
    );
}

#[test]
fn a_timestamp_compared_with_another() {
    assert_eq!(
        flagged(
            "
            let first = rows[0].created_at;
            assert!(first < rows[1].created_at);
            assert_eq!(row.deadline_at - row.started_at, chrono::Duration::seconds(30));
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn a_method_named_like_a_unit() {
    assert_eq!(
        flagged(
            "
            assert!(TIMEOUT.as_secs() < 60);
            assert!(limit.as_millis() <= 500);
            "
        ),
        [0usize; 0]
    );
}

#[test]
fn a_name_measured_in_another_function() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn one() {
                let took = started.elapsed();
                println!("{took:?}");
            }

            #[test]
            fn two() {
                let took = Duration::from_secs(1);
                assert!(took < Duration::from_secs(5));
            }
            "#,
            false
        ),
        [0usize; 0]
    );
}

#[test]
fn a_comparison_in_a_string() {
    assert_eq!(flagged(r#"assert!(ok, "elapsed() < 5 s");"#), [0usize; 0]);
}

// --- the review's restriction to added lines, from the Python check --------------------

const QUICK: &str = r#"#[test]
fn quick() {
    let started = Instant::now();
    work();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}
"#;

fn hits_on(lines: &[usize], test: bool, path: &str) -> Vec<usize> {
    let input = Input {
        path: path.to_owned(),
        source: QUICK.to_owned(),
        test,
        lines: Some(lines.iter().copied().collect::<BTreeSet<_>>()),
    };
    check_input(&input)
        .expect("parses")
        .into_iter()
        .map(|hit| hit.first)
        .collect()
}

#[test]
fn a_hit_when_the_change_adds_a_line_of_it() {
    assert_eq!(hits_on(&[6], true, "crates/x/tests/a.rs"), [5]);
}

#[test]
fn no_hit_for_a_line_it_didnt_add() {
    assert_eq!(hits_on(&[2], true, "crates/x/tests/a.rs"), [0usize; 0]);
}

// --- round 28 ----------------------------------------------------------------------------

/// R28-1: a time remaining's floor is the flaky side, and its cap an invariant.
#[test]
fn r28_1_a_time_remainings_floor_not_its_cap() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn remaining_lower_bound() {
                let wait: f64 = sqlx::query_scalar(
                    "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions",
                )
                .fetch_one(db.pool())
                .await
                .expect("reads");
                assert!(wait >= 59.9, "{wait}");
            }

            #[tokio::test]
            async fn remaining_upper_invariant() {
                let wait: f64 = sqlx::query_scalar(
                    "SELECT extract(epoch FROM run_after - now())::float8 FROM queue.actions",
                )
                .fetch_one(db.pool())
                .await
                .expect("reads");
                assert!(wait <= 60.0, "{wait}");
            }

            #[tokio::test]
            async fn deadline_left() {
                let scan = lease().await;
                assert!(scan.deadline_seconds > 29.9);
                assert!(scan.deadline_seconds <= 30.0);
            }
            "#,
            true
        ),
        [9, 26]
    );
}

/// R28-2: only a poll's deadline passes in a loop, not a per-case cap.
#[test]
fn r28_2_a_for_loop_isnt_a_poll() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn each_case_is_quick() {
                for case in CASES {
                    let started = Instant::now();
                    run(case);
                    assert!(started.elapsed() < Duration::from_millis(100), "{case}");
                }
            }

            #[tokio::test]
            async fn rows_ran_quickly() {
                for (module, seconds) in rows {
                    assert!(seconds < 15.0, "{module}");
                }
            }
            "#,
            true
        ),
        [6, 13]
    );
}

/// R28-3: a block's, a spawned task's and an accumulated duration; a helper's is not followed.
#[test]
fn r28_3_blocks_spawned_tasks_and_sums() {
    assert_eq!(
        flagged_in(
            "
            #[test]
            fn block_let() {
                let took = {
                    let started = Instant::now();
                    work();
                    started.elapsed()
                };
                assert!(took < Duration::from_millis(100));
            }

            #[tokio::test]
            async fn spawned() {
                let took = tokio::spawn(async move {
                    let started = Instant::now();
                    work().await;
                    started.elapsed()
                })
                .await
                .unwrap();
                assert!(took < Duration::from_millis(100));
            }

            #[test]
            fn accumulated() {
                let mut total = Duration::ZERO;
                let started = Instant::now();
                work();
                total += started.elapsed();
                assert!(total < Duration::from_millis(100));
            }

            #[test]
            fn helper() {
                let took = timed(|| work());
                assert!(took < Duration::from_millis(100));
            }

            #[test]
            fn nested_fn() {
                let started = Instant::now();
                fn inner() -> u32 { 1 }
                work(inner());
                let took = started.elapsed();
                assert!(took < Duration::from_millis(100));
            }
            ",
            true
        ),
        [8, 20, 29, 44]
    );
}

/// R28-4: a bound from a name doesn't allow for a measured time, and a settings value or a
/// computed local named like a time isn't one.
#[test]
fn r28_4_names_on_either_side() {
    assert_eq!(
        flagged_in(
            "
            #[test]
            fn bound_named_ms() {
                let started = Instant::now();
                work();
                assert!(started.elapsed() < Duration::from_millis(settings.timeout_ms * 2));
            }

            #[test]
            fn bound_named_secs_var() {
                let limit_secs = 1;
                let took = started.elapsed();
                assert!(took.as_secs() < limit_secs);
            }

            #[test]
            fn backoff_is_capped() {
                for attempt in 0..5 {}
                let delay_secs = backoff(10);
                assert!(delay_secs <= 300);
            }

            #[test]
            fn settings_parse() {
                let settings = parse(YAML);
                assert!(settings.retry_seconds < 3600);
            }

            #[test]
            fn office_parts() {
                let ms = parse_msoffice(&bytes);
                assert!(ms.len() < 3);
            }
            ",
            true
        ),
        [5, 12]
    );
}

/// R28-5 and R28-6 are about comments in the tree; R28-7 and R28-8 about the docs. R28-9: a
/// `*_secs` name is read like `*_seconds`.
#[test]
fn r28_9_a_secs_name() {
    assert_eq!(flagged("assert!(wait_secs < 5);"), [3]);
    assert_eq!(
        flagged(
            r#"
            let row = client.task(id).await.expect("reads");
            assert!(row.run_secs < 5);
            assert!(row.run_millis < 5_000);
            "#
        ),
        [4, 5]
    );
}

/// R28-10: a now() in a WHERE or an UPDATE's SET returns no time.
#[test]
fn r28_10_a_query_that_filters_on_the_clock() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn recent_rows() {
                let recent: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM queue.tasks WHERE created_at > now() - interval '1 hour'",
                )
                .fetch_one(db.pool())
                .await
                .expect("counts");
                assert!(recent <= 2, "{recent}");
            }

            #[tokio::test]
            async fn moved_back() {
                let moved = sqlx::query("UPDATE queue.tasks SET claimed_at = now() - interval '150 seconds'")
                    .execute(db.pool())
                    .await
                    .expect("moves")
                    .rows_affected();
                assert!(moved <= 1);
            }
            "#,
            true
        ),
        [0usize; 0]
    );
}

/// R28-11: library code isn't read, its test module is.
#[test]
fn r28_11_library_code_isnt_read() {
    assert_eq!(
        flagged_in(
            r#"
            pub fn schedule(retry_seconds: u64) -> u64 {
                debug_assert!(retry_seconds <= 86_400, "a day at most");
                retry_seconds
            }

            #[cfg(test)]
            mod tests {
                #[test]
                fn quick() {
                    assert!(started.elapsed() < Duration::from_secs(1));
                }
            }
            "#,
            false
        ),
        [10]
    );
}

/// The forms around the marker: a string, a comment cut off by code or a blank line, and one
/// assertion's comment over the next.
#[test]
fn the_marker_belongs_to_its_own_assertion() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn t() {
                assert!(started.elapsed() < Duration::from_secs(1), "hang guard: no");
                // hang guard: about something else
                let x = 1;
                assert!(started.elapsed() < Duration::from_secs(1));
                // hang guard: about something else

                assert!(started.elapsed() < Duration::from_secs(1));
                let y = 1; // hang guard: about the let
                assert!(started.elapsed() < Duration::from_secs(1));
                // hang guard: the first one
                assert!(a.elapsed() < Duration::from_secs(1));
                assert!(b.elapsed() < Duration::from_secs(1));
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "{:?}", // hang guard: on a line of the assertion
                    started.elapsed()
                );
                /* hang guard: a block comment */
                assert!(c.elapsed() < Duration::from_secs(1));
            }
            "#,
            true
        ),
        [3, 6, 9, 11, 14]
    );
}

// --- round 29 ----------------------------------------------------------------------------

/// R29-1: an Instant deadline less now is remaining, whichever way it's written.
#[test]
fn r29_1_a_deadline_less_now_is_remaining() {
    assert_eq!(
        flagged_in(
            "
            #[tokio::test]
            async fn deadline_less_now_floor_flaky() {
                let deadline = Instant::now() + Duration::from_secs(30);
                work().await;
                let now = Instant::now();
                assert!(deadline - now > Duration::from_secs(29));
            }

            #[tokio::test]
            async fn deadline_less_now_cap_safe() {
                let deadline = Instant::now() + Duration::from_secs(30);
                work().await;
                let now = Instant::now();
                assert!(deadline - now <= Duration::from_secs(30));
            }

            #[tokio::test]
            async fn deadline_row_less_now_floor() {
                let row = fetch(&db).await;
                let expires = row.expires_at;
                let now = chrono::Utc::now();
                let left = expires - now;
                assert!(left > chrono::Duration::seconds(29));
            }

            #[tokio::test]
            async fn saturating_sub_remaining() {
                let deadline = Instant::now() + Duration::from_secs(30);
                work().await;
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(left > Duration::from_secs(29));
            }

            #[tokio::test]
            async fn neg_elapsed() {
                let started = Instant::now();
                work().await;
                let budget = Duration::from_secs(1).checked_sub(started.elapsed()).unwrap();
                assert!(budget > Duration::from_millis(500));
            }

            #[test]
            fn t() {
                let deadline = Instant::now() + Duration::from_secs(30);
                work();
                assert!(deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(29));
                assert!(deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(30));
            }

            #[tokio::test]
            async fn budget_from_constant() {
                let started = Instant::now();
                work().await;
                let budget = Duration::from_secs(30).saturating_sub(started.elapsed());
                assert!(budget > Duration::from_secs(29));
            }

            #[tokio::test]
            async fn budget_from_constant_cap() {
                let started = Instant::now();
                work().await;
                let budget = Duration::from_secs(30) - started.elapsed();
                assert!(budget <= Duration::from_secs(30));
            }

            #[tokio::test]
            async fn lifetime_cap() {
                let fqdn = fetch(&db).await;
                let expires = fqdn.expires_at.expect(\"an expiry\");
                let created = fqdn.created_at;
                let lifetime = expires - created;
                assert!(lifetime <= chrono::Duration::days(90));
            }

            #[tokio::test]
            async fn neg_form() {
                let row = fetch(&db).await;
                let left = -(chrono::Utc::now() - row.expires_at);
                assert!(left > chrono::Duration::seconds(29));
            }
            ",
            true
        ),
        [6, 23, 31, 39, 46, 55, 79]
    );
}

/// R29-1: every direction of the forms the round's probes listed, by the bound found.
#[test]
fn r29_1_each_side_of_each_form() {
    assert_eq!(
        bounds(
            r#"
            let held = hold(db).await;
            let left = held.expires_at - Utc::now();
            assert!(left <= chrono::Duration::days(30));
            assert!(left > chrono::Duration::days(29));
            assert!((held.expires_at - chrono::Utc::now()).num_seconds() > 2_591_000);
            let age = Utc::now() - held.created_at;
            assert!(age < chrono::Duration::seconds(5));
            assert!(age >= chrono::Duration::zero());
            let row = client.lease(&thread).await.expect("leases");
            assert!(row.runs_in_seconds >= 59.0);
            assert!(row.runs_in_seconds <= 60.0);
            assert!(row.time_left_ms > 29_000);
            assert!((..=60.0).contains(&row.runs_in_seconds));
            assert!((59.0..=60.0).contains(&row.runs_in_seconds));
            "#
        ),
        [
            Bound::FloorsRemaining,
            Bound::FloorsRemaining,
            Bound::CapsElapsed,
            Bound::FloorsRemaining,
            Bound::FloorsRemaining,
            Bound::FloorsRemaining,
        ]
    );
}

/// R29-2: a stamp less a stamp in one let or inline, and a `Utc::now()` kept in a binding.
#[test]
fn r29_2_stamps_in_one_let_inline_and_against_a_kept_now() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn one_let_took() {
                let task = fetch(&db).await;
                let took = task.finished_at.expect("finished") - task.started_at;
                assert!(took < chrono::Duration::seconds(1), "{took}");
            }

            #[tokio::test]
            async fn inline_took() {
                let task = fetch(&db).await;
                assert!(task.finished_at.expect("finished") - task.started_at < chrono::Duration::seconds(1));
            }

            #[tokio::test]
            async fn utc_now_var_elapsed_cap() {
                let now = chrono::Utc::now();
                work().await;
                let row = fetch(&db).await;
                let took = row.finished_at - now;
                assert!(took < chrono::Duration::seconds(1));
            }

            #[tokio::test]
            async fn utc_now_var_floor() {
                let row = fetch(&db).await;
                let now = chrono::Utc::now();
                let left = row.expires_at - now;
                assert!(left > chrono::Duration::seconds(29));
            }

            #[tokio::test]
            async fn lifetime_within_a_minute() {
                let fqdn = fetch(&db).await;
                let lifetime = fqdn.expires_at.expect("an expiry") - fqdn.created_at;
                assert!((lifetime - chrono::Duration::days(90)).num_seconds().abs() < 60);
            }

            #[tokio::test]
            async fn finished_after_started() {
                let task = fetch(&db).await;
                let took = task.finished_at.expect("finished") - task.started_at;
                assert!(took >= chrono::Duration::zero());
            }
            "#,
            true
        ),
        [5, 11, 20, 28, 35]
    );
}

/// R29-3: a block's value is its tail, and a collection's length isn't a time.
#[test]
fn r29_3_a_blocks_tail_and_a_collections_length() {
    assert_eq!(
        flagged_in(
            "
            #[tokio::test]
            async fn block_count() {
                let polls = {
                    let started = Instant::now();
                    let mut n = 0;
                    while started.elapsed() < Duration::from_secs(1) {
                        n += 1;
                        tick().await;
                    }
                    n
                };
                assert!(polls < 100);
            }

            #[tokio::test]
            async fn collection_len() {
                let mut timings = Vec::new();
                for case in CASES {
                    let started = Instant::now();
                    run(case).await;
                    timings.push(started.elapsed());
                }
                assert!(timings.len() <= CASES.len());
                assert!(*timings.iter().max().unwrap() < Duration::from_millis(100));
            }

            #[tokio::test]
            async fn timeout_result() {
                let started = Instant::now();
                let seen = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut n = 0;
                    while started.elapsed() < Duration::from_secs(1) {
                        n += 1;
                    }
                    n
                })
                .await
                .expect(\"in time\");
                assert!(seen < 1000);
            }

            #[tokio::test]
            async fn timeout_result_elapsed() {
                let took = tokio::time::timeout(Duration::from_secs(5), async {
                    let started = Instant::now();
                    work().await;
                    started.elapsed()
                })
                .await
                .expect(\"in time\");
                assert!(took < Duration::from_millis(100));
            }

            #[tokio::test]
            async fn async_block_awaited() {
                let took = async {
                    let started = Instant::now();
                    work().await;
                    started.elapsed()
                }
                .await;
                assert!(took < Duration::from_millis(100));
            }

            #[tokio::test]
            async fn tuple_from_block() {
                let (out, took) = {
                    let started = Instant::now();
                    let out = work().await;
                    (out, started.elapsed())
                };
                assert!(out < 100);
                assert!(took < Duration::from_millis(100));
            }

            #[test]
            fn reassigned_in_block() {
                let mut took = Duration::ZERO;
                {
                    let started = Instant::now();
                    work();
                    took = started.elapsed();
                }
                assert!(took < Duration::from_millis(100));
            }
            ",
            true
        ),
        [24, 51, 62, 73, 84]
    );
}

/// R29-4: each function of a test module has its own scope, after a library function too.
#[test]
fn r29_4_each_function_has_its_own_scope() {
    let module = r#"
        mod tests {
            #[test]
            fn first() {
                let limit = std::time::Instant::now().elapsed();
                let _ = limit;
            }

            #[test]
            fn second() {
                let started = std::time::Instant::now();
                work();
                assert!(started.elapsed() < limit);
            }
        }
    "#;
    let after_a_library_function = format!(
        "pub fn helper() -> u64 {{\n    1\n}}\n\n#[cfg(test)]\n{}",
        dedent(module)
    );
    assert_eq!(flagged_in(&after_a_library_function, false), [17]);
    assert_eq!(
        flagged_in(&format!("#[cfg(test)]\n{}", dedent(module)), false),
        [13]
    );
}

/// R29-5: a clock started before a `for` over cases, or a `while let` over a stream that doesn't
/// wait, isn't a poll's deadline; one before a poll around a `for` is.
#[test]
fn r29_5_only_a_poll_lets_its_deadline_stand() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn per_case_for() {
                for case in CASES {
                    let started = Instant::now();
                    run(case);
                    assert!(started.elapsed() < Duration::from_millis(100));
                }
            }

            #[tokio::test]
            async fn per_iteration_loop() {
                loop {
                    let started = Instant::now();
                    if run().await {
                        break;
                    }
                    assert!(started.elapsed() < Duration::from_millis(100));
                }
            }

            #[tokio::test]
            async fn poll_while() {
                let started = Instant::now();
                while !done(&db).await {
                    assert!(started.elapsed() < Duration::from_secs(30));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            #[tokio::test]
            async fn poll_loop() {
                let deadline = Instant::now();
                loop {
                    if done(&db).await {
                        break;
                    }
                    assert!(deadline.elapsed() < Duration::from_secs(30));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            #[tokio::test]
            async fn reset_inside_loop() {
                let mut started = Instant::now();
                loop {
                    started = Instant::now();
                    if run().await {
                        break;
                    }
                    assert!(started.elapsed() < Duration::from_millis(100));
                }
            }

            #[tokio::test]
            async fn clock_before_for_over_cases() {
                let started = Instant::now();
                for case in CASES {
                    run(case).await;
                    assert!(started.elapsed() < Duration::from_millis(100));
                }
            }

            #[tokio::test]
            async fn clock_before_while_let_stream() {
                let started = Instant::now();
                while let Some(event) = events.next().await {
                    assert!(started.elapsed() < Duration::from_millis(500));
                    handle(event);
                }
            }

            #[tokio::test]
            async fn clock_before_while_let_that_sleeps() {
                let started = Instant::now();
                while let Err(error) = connect().await {
                    assert!(started.elapsed() < Duration::from_secs(30), "{error}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            #[tokio::test]
            async fn clock_before_nested_for_in_poll() {
                let started = Instant::now();
                loop {
                    for case in CASES {
                        assert!(started.elapsed() < Duration::from_secs(30));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            "#,
            true
        ),
        [6, 17, 50, 59, 67]
    );
}

/// R29-6: a poll's deadline read through a binding in the loop passes; a clock reset in the loop
/// after the assertion makes it the loop's own.
#[test]
fn r29_6_a_polls_clock_through_a_binding_and_a_reset() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn poll_with_inner_let() {
                let started = Instant::now();
                loop {
                    if done().await {
                        break;
                    }
                    let waited = started.elapsed();
                    assert!(waited < Duration::from_secs(10), "{waited:?}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            #[tokio::test]
            async fn per_case_start_before_loop_reset() {
                let mut started = Instant::now();
                for case in CASES {
                    run(case).await;
                    assert!(started.elapsed() < Duration::from_millis(100), "{case}");
                    started = Instant::now();
                }
            }

            #[tokio::test]
            async fn poll_reset_after_the_assertion() {
                let mut started = Instant::now();
                loop {
                    if run().await {
                        break;
                    }
                    assert!(started.elapsed() < Duration::from_millis(100));
                    started = Instant::now();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }

            #[tokio::test]
            async fn timed_per_case_from_outer_clock() {
                let deadline = Instant::now() + Duration::from_secs(10);
                for case in CASES {
                    let left = deadline - Instant::now();
                    assert!(left > Duration::from_secs(9), "{case}");
                    run(case).await;
                }
            }

            #[tokio::test]
            async fn a_polls_deadline_as_time_left() {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !done().await {
                    assert!(deadline.saturating_duration_since(Instant::now()) > Duration::ZERO);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            "#,
            true
        ),
        [19, 31, 42]
    );
}

/// R29-7: only the outermost SELECT list, or RETURNING, is what a query returns.
#[test]
fn r29_7_the_outermost_select_list_or_returning() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn cte_count() {
                let n: i64 = sqlx::query_scalar(
                    "WITH recent AS (SELECT id, now() - created_at AS age FROM queue.tasks) SELECT count(*) FROM recent WHERE age < interval '1 hour'",
                )
                .fetch_one(db.pool())
                .await
                .expect("counts");
                assert!(n <= 2);
            }

            #[tokio::test]
            async fn where_subquery_count() {
                let n: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM queue.tasks WHERE created_at > (SELECT now() - interval '1 hour')",
                )
                .fetch_one(db.pool())
                .await
                .expect("counts");
                assert!(n <= 2);
            }

            #[tokio::test]
            async fn returning_elapsed() {
                let took: f64 = sqlx::query_scalar(
                    "UPDATE queue.tasks SET finished_at = now() WHERE id = $1 RETURNING extract(epoch FROM now() - started_at)::float8",
                )
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("ends");
                assert!(took < 1.0);
            }

            #[tokio::test]
            async fn a_column_by_its_alias() {
                let row = sqlx::query("SELECT id, extract(epoch FROM now() - claimed_at)::float8 AS waited FROM queue.tasks")
                    .fetch_one(db.pool())
                    .await
                    .expect("reads");
                let waited: f64 = row.get("waited");
                let id: i64 = row.get("id");
                assert!(waited < 5.0);
                assert!(id < 5);
            }
            "#,
            true
        ),
        [32, 43]
    );
}

/// A query's rows from fetch_all, by index and by tuple field, as yara_qa.rs reads a hold's days.
#[test]
fn a_column_of_fetch_alls_rows() {
    assert_eq!(
        flagged(
            r#"
            let held: Vec<(String, f64)> = sqlx::query_as(
                "SELECT h.pool, extract(epoch FROM h.expires_at - now())::float8 / 86400 FROM store.holds h",
            )
            .fetch_all(db.pool())
            .await
            .unwrap();
            assert!((29.9..=30.0).contains(&held[0].1), "{held:?}");
            assert!(held[0].1 <= 30.0);
            for (pool, days) in &held {
                assert!(*days > 29.9, "{pool}");
            }
            "#
        ),
        [9, 12]
    );
}

/// R29-9: a library file with no test module is never read, whatever it asserts.
#[test]
fn r29_9_a_library_file_without_tests() {
    let input = Input {
        path: "crates/x/src/lib.rs".to_owned(),
        source:
            "pub fn retry(retry_seconds: u64) {\n    debug_assert!(retry_seconds <= 86_400);\n}\n"
                .to_owned(),
        test: false,
        lines: Some([2].into_iter().collect()),
    };
    assert!(check_input(&input).expect("parses").is_empty());
    assert!(!test_path("crates/x/src/lib.rs"));
    assert!(test_path("crates/x/tests/a.rs"));
    assert!(test_path("crates/x/src/tests.rs"));
    assert!(test_path("crates/ace-testkit/src/lib.rs"));
}

/// R29-10: a row bound by a `for` over rows read back is read back too.
#[test]
fn r29_10_a_row_bound_by_a_for() {
    assert_eq!(
        flagged(
            r#"
            let rows = client.runs().await.expect("runs");
            for row in rows {
                assert!(row.run_ms <= 30_000);
            }
            let rows = parse(TEXT);
            for row in rows {
                assert!(row.run_ms <= 30_000);
            }
            "#
        ),
        [5]
    );
}

/// R29-11: a cap taken from a read-back value named like a time allows for nothing measured.
#[test]
fn r29_11_a_cap_from_a_read_back_name() {
    assert_eq!(
        flagged(
            r#"
            let row = client.lease(&thread).await.expect("leases");
            let lease_ms = row.lease_ms;
            let started = Instant::now();
            work().await;
            assert!(started.elapsed() < Duration::from_millis(lease_ms));
            assert!(started.elapsed() < Duration::from_millis(lease_ms) + started.elapsed());
            "#
        ),
        [7]
    );
}

/// What the rounds left open: a for over a settings value, a negation, `std::assert!`, a range
/// in a binding, and a loop's value.
#[test]
fn other_forms() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn config_values() {
                for (module, timeout_seconds) in settings.timeouts.iter() {
                    assert!(*timeout_seconds <= 600);
                }
                let overlay = load_overlay("x.yaml");
                for (name, block) in overlay.modules {
                    assert!(block.timeout_seconds <= 600);
                }
            }

            #[test]
            fn forms() {
                std::assert!(started.elapsed() < Duration::from_millis(100));
                let window = 0.25..0.55;
                assert!(window.contains(&delayed_seconds));
                assert!(!(started.elapsed() >= Duration::from_secs(1)));
                let x = 'outer: loop {
                    break 'outer 1;
                };
                assert!(started.elapsed() < Duration::from_millis(100));
                prop_assert!(started.elapsed() < Duration::from_millis(100));
                debug_assert!(started.elapsed() < Duration::from_millis(100));
            }
            "#,
            true
        ),
        [14, 16, 17, 21, 22, 23]
    );
}

/// The forms the check deliberately doesn't follow, documented in main.rs: they pass.
#[test]
fn forms_not_followed_pass() {
    assert_eq!(
        flagged(
            "
            let took = timed(|| work());
            assert!(took < Duration::from_millis(100));
            assert!(report.duration() < Duration::from_millis(100));
            assert_matches!(started.elapsed(), d if d < Duration::from_millis(100));
            if started.elapsed() > Duration::from_millis(100) {
                panic!(\"slow\");
            }
            "
        ),
        [0usize; 0]
    );
}

// --- round 30 ----------------------------------------------------------------------------

/// R30-4: a deadline less a point read before the deadline's value was set is elapsed, so a
/// bracket's floor (`expires_at - before >= lifetime`) passes and its cap is flagged; less a point
/// read after, it is remaining (service.rs's login bracket, written as differences).
#[test]
fn r30_4_a_deadline_less_a_point_read_before_it_was_set() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn a_session_expires_as_subtraction() {
                let before = chrono::Utc::now();
                let session = service.login("alice", Password::new(PASSWORD), None).await.expect("logs in");
                let after = chrono::Utc::now();
                let lifetime = chrono::Duration::seconds(i64::from(SESSION_LIFETIME_SECONDS));
                let clocks = chrono::Duration::seconds(1);
                // service.rs:5710-5711's bracket, each side written as a difference
                assert!(session.expires_at - before >= lifetime - clocks, "robust: grows with the login's time");
                assert!(session.expires_at - after <= lifetime + clocks, "robust: shrinks");
                // the flaky forms: what a slow login breaks
                assert!(session.expires_at - before <= lifetime + clocks, "flaky: a slow login breaks it");
                assert!(session.expires_at - after >= lifetime - clocks, "flaky: a slow login breaks it");
            }
            "#,
            true
        ),
        [12, 13]
    );
    assert_eq!(
        bounds(
            "
            let before = chrono::Utc::now();
            let session = service.login().await.expect(\"logs in\");
            let after = chrono::Utc::now();
            assert!(session.expires_at - before <= lifetime);
            assert!(session.expires_at - after >= lifetime);
            "
        ),
        [Bound::CapsElapsed, Bound::FloorsRemaining]
    );
}

/// R30-4: the same with an Instant deadline, set after one clock read and before another.
#[test]
fn r30_4_an_instant_deadline_and_the_reads_around_it() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn deadline_set_after_start() {
                let started = std::time::Instant::now();
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                let finished = std::time::Instant::now();
                assert!(deadline - started >= Duration::from_secs(30));
                assert!(deadline - started <= Duration::from_secs(31));
            }

            #[tokio::test]
            async fn deadline_then_now() {
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                work().await;
                let now = std::time::Instant::now();
                assert!(deadline - now >= Duration::from_secs(29));
                assert!(deadline - now <= Duration::from_secs(30));
            }
            "#,
            true
        ),
        [7, 15]
    );
}

/// R30-5: date arithmetic on values the test made from no clock (parsed fixtures, a FILETIME, a
/// certificate's validity, a struct literal's stamps) measures nothing (lines 5, 12, 18 and 25),
/// and lines 53 to 56 pass as before. The values compared by their names alone (31 to 47) are
/// still flagged: a read-back name is taken for a measured time, as main.rs's *Deliberately not
/// followed* says.
#[test]
fn r30_5_date_arithmetic_on_fixed_data() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn parsed_dates() {
                let a = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z").unwrap();
                let b = chrono::DateTime::parse_from_rfc3339("2024-01-01T01:00:00Z").unwrap();
                assert!(b.signed_duration_since(a) < chrono::Duration::hours(2), "fixed data SHOULD PASS L5");
            }

            #[test]
            fn filetime_conversion() {
                let t = from_filetime(132_000_000_000_000_000);
                let since = t.duration_since(std::time::UNIX_EPOCH).unwrap();
                assert!(since < Duration::from_secs(2_000_000_000), "fixed data SHOULD PASS L12");
            }

            #[test]
            fn cert_validity() {
                let cert = parse_cert(include_bytes!("cert.der"));
                assert!(cert.not_after.duration_since(cert.not_before) <= Duration::from_secs(398 * 86_400), "fixed SHOULD PASS L18");
            }

            #[test]
            fn struct_fixture_stamps() {
                let t0 = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z").unwrap();
                let task = Task { started_at: t0, finished_at: t0 + chrono::Duration::seconds(5) };
                assert!(task.finished_at - task.started_at < chrono::Duration::seconds(10), "fixed SHOULD PASS L25");
            }

            #[tokio::test]
            async fn cpu_within_wall() {
                let row = fetch(&db).await;
                assert!(row.cpu_seconds <= row.analyze_seconds, "invariant SHOULD PASS L31");
                assert!(row.queued_ms <= row.total_ms, "invariant SHOULD PASS L32");
            }

            #[tokio::test]
            async fn costs_sum() {
                let rows = fetch_all(&db).await;
                let total_seconds: f64 = rows.iter().map(|r| r.analyze_seconds).sum();
                assert!(total_seconds <= rows.len() as f64 * 600.0, "? L39");
            }

            #[tokio::test]
            async fn backoff_from_service() {
                let plan = service.retry_plan(3).await;
                assert!(plan.delay_secs <= 300, "computed backoff read back L45");
                let resp = client.get("/settings").await.json::<Value>().await.unwrap();
                assert!(resp["timeout_ms"].as_u64().unwrap() <= 30_000, "setting from json L47");
            }

            #[test]
            fn exact_via_abs() {
                let took = started.elapsed();
                assert!((took.as_secs_f64() - took.as_secs_f64()).abs() < 1e-9, "L53");
                let d = Duration::from_secs(5);
                assert!(d * 2 < Duration::from_secs(11), "const L55");
                assert!(started.elapsed() >= Duration::from_millis(100), "lower bound L56");
            }
            "#,
            true
        ),
        [31, 32, 39, 45, 47]
    );
}

/// R30-5 and R31-4: a stamp on a struct the test builds from fixed data isn't a clock point; the
/// same field on a struct of values the test didn't fix, on a row read back, or on a value of
/// unknown origin, is.
#[test]
fn r30_5_a_stamp_is_a_clock_point_unless_its_value_is_fixed() {
    assert_eq!(
        flagged(
            r#"
            let t0 = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z").unwrap();
            let task = Task { started_at: t0, finished_at: t0 + chrono::Duration::seconds(5) };
            assert!(task.finished_at - task.started_at < chrono::Duration::seconds(10));
            let task = Task { started_at: t0, finished_at: t1 };
            assert!(task.finished_at - task.started_at < chrono::Duration::seconds(10));
            let task = fetch(&db).await;
            assert!(task.finished_at - task.started_at < chrono::Duration::seconds(10));
            assert!(running.finished_at - running.started_at < chrono::Duration::seconds(10));
            "#
        ),
        [7, 9, 10]
    );
}

/// R30-6: a duration a closure returns through `map`, `unwrap_or_else` or `join_all` is followed
/// (lines 11, 18, 30 and 37); a bound written as `.all(|d| ..)`'s predicate (29 and 43) is not,
/// as main.rs says.
#[test]
fn r30_6_a_duration_a_closure_returns() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn worst_of_runs_via_map() {
                let worst = (0..10)
                    .map(|_| {
                        let s = Instant::now();
                        run();
                        s.elapsed()
                    })
                    .max()
                    .unwrap();
                assert!(worst < Duration::from_millis(50), "L12 SHOULD FLAG");
            }

            #[tokio::test]
            async fn option_map() {
                let started = Instant::now();
                let took = rx.recv().await.map(|_| started.elapsed()).expect("a message");
                assert!(took < Duration::from_millis(100), "L18 SHOULD FLAG");
            }

            #[tokio::test]
            async fn join_all_durations() {
                let took = futures::future::join_all((0..4).map(|_| async {
                    let s = Instant::now();
                    work().await;
                    s.elapsed()
                }))
                .await;
                assert!(took.iter().all(|d| *d < Duration::from_millis(100)), "L29 SHOULD FLAG");
                assert!(took[0] < Duration::from_millis(100), "L30 SHOULD FLAG");
            }

            #[tokio::test]
            async fn unwrap_or_else() {
                let started = Instant::now();
                let took = maybe().unwrap_or_else(|| started.elapsed());
                assert!(took < Duration::from_millis(100), "L37");
            }

            #[tokio::test]
            async fn iter_all_with_closure() {
                let durations: Vec<Duration> = vec![a.elapsed(), b.elapsed()];
                assert!(durations.iter().all(|d| *d < Duration::from_millis(100)), "L43 SHOULD FLAG");
                assert!(durations.iter().max().unwrap() < &Duration::from_millis(100), "L44");
            }
            "#,
            true
        ),
        [11, 18, 30, 37, 44]
    );
}

/// R30-8: a count or a flag that compares the database's clock in its SELECT item (a FILTER, a
/// CASE, a scalar subquery), or a clock in a block comment, isn't a time.
#[test]
fn r30_8_a_count_that_compares_the_clock() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn counts() {
                let stale: i64 = sqlx::query_scalar("SELECT count(*) FILTER (WHERE now() - claimed_at > interval '1 minute') FROM t").fetch_one(&pool).await.unwrap();
                assert!(stale < 3);
                let n: i64 = sqlx::query_scalar("SELECT sum(CASE WHEN now() - claimed_at > interval '1 minute' THEN 1 ELSE 0 END) FROM t").fetch_one(&pool).await.unwrap();
                assert!(n < 5);
                let n: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM t WHERE now() - claimed_at < interval '1 hour')").fetch_one(&pool).await.unwrap();
                assert!(n < 5);
                let n: i64 = sqlx::query_scalar("SELECT count(*) /* now() - x */ FROM t").fetch_one(&pool).await.unwrap();
                assert!(n < 5);
                let age: f64 = sqlx::query_scalar("SELECT /* the age */ extract(epoch FROM now() - (data->>'t')::timestamptz)::float8 FROM t").fetch_one(&pool).await.unwrap();
                assert!(age < 5.0);
            }
            "#,
            true
        ),
        [12]
    );
}

/// R30-13: a panic in the check names the file it was checking, and the other files are still
/// checked.
#[test]
fn r30_13_a_panic_names_its_file() {
    let inputs = ["crates/x/tests/a.rs", "crates/x/tests/b.rs"]
        .into_iter()
        .map(|path| Input {
            path: path.to_owned(),
            source:
                "#[test]\nfn t() {\n    assert!(started.elapsed() < Duration::from_secs(1));\n}\n"
                    .to_owned(),
            test: true,
            lines: None,
        })
        .collect();
    let (hits, errors) = check_all(inputs, |input| {
        assert!(!input.path.ends_with("a.rs"), "a planted failure");
        check_input(input)
    });
    assert_eq!(
        errors,
        ["crates/x/tests/a.rs: the check panicked: a planted failure"]
    );
    assert_eq!(
        hits.iter()
            .map(|h| (h.file.as_str(), h.first))
            .collect::<Vec<_>>(),
        [("crates/x/tests/b.rs", 3)]
    );
}

// --- round 31 ----------------------------------------------------------------------------

/// R30-4 again: an `.await` is a read where it runs, whatever its receiver was read from, so a
/// service bound before `before` (service.rs's `a_session_expires`, its bracket written as
/// differences) still puts the session's stamp after `before`: the flaky cap and floor (18, 19)
/// flag, the safe ones (16, 17) pass.
#[test]
fn r31_r30_4_a_session_from_a_service_bound_first() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn a_session_expires() {
                let test_db = TestDb::new().await;
                let db = test_db.db();
                let service = service(db);
                let boss = admin(db).await;
                let alice = new_user(&service, &boss, "alice").await;
                let before = chrono::Utc::now();
                let session = service
                    .login("alice", Password::new(PASSWORD), None)
                    .await
                    .expect("logs in");
                let after = chrono::Utc::now();
                let lifetime = chrono::Duration::seconds(i64::from(SESSION_LIFETIME_SECONDS));
                let clocks = chrono::Duration::seconds(1);
                assert!(session.expires_at - before >= lifetime - clocks, "L16 safe floor: PASS");
                assert!(session.expires_at - after <= lifetime + clocks, "L17 safe cap: PASS");
                assert!(session.expires_at - before <= lifetime + clocks, "L18 flaky cap: FLAG");
                assert!(session.expires_at - after >= lifetime - clocks, "L19 flaky floor: FLAG");
            }
            "#,
            true
        ),
        [18, 19]
    );
}

/// R30-4 again: the same with the service bound and unbound, a client from an `.await`, and a
/// stamp read back through a pool's query.
#[test]
fn r31_r30_4_receivers_read_before_the_bracket() {
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn unbound_service() {
                let before = chrono::Utc::now();
                let session = service.login("alice", Password::new(PASSWORD), None).await.expect("logs in");
                let after = chrono::Utc::now();
                assert!(session.expires_at - before >= lifetime - clocks, "L6 safe floor: PASS");
                assert!(session.expires_at - after <= lifetime + clocks, "L7 safe cap: PASS");
                assert!(session.expires_at - before <= lifetime + clocks, "L8 flaky cap: FLAG");
                assert!(session.expires_at - after >= lifetime - clocks, "L9 flaky floor: FLAG");
            }

            #[tokio::test]
            async fn bound_service() {
                let service = service(db);
                let before = chrono::Utc::now();
                let session = service.login("alice", Password::new(PASSWORD), None).await.expect("logs in");
                let after = chrono::Utc::now();
                assert!(session.expires_at - before >= lifetime - clocks, "L18 safe floor: PASS");
                assert!(session.expires_at - after <= lifetime + clocks, "L19 safe cap: PASS");
                assert!(session.expires_at - before <= lifetime + clocks, "L20 flaky cap: FLAG");
                assert!(session.expires_at - after >= lifetime - clocks, "L21 flaky floor: FLAG");
            }
            "#,
            true
        ),
        [8, 9, 20, 21]
    );
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn service_made_first() {
                let db = TestDb::new().await;
                let service = Service::new(db.pool());
                let before = chrono::Utc::now();
                let session = service.login("alice", Password::new(PASSWORD), None).await.expect("logs in");
                let after = chrono::Utc::now();
                assert!(session.expires_at - before >= lifetime - clocks, "L8 safe floor: PASS");
                assert!(session.expires_at - after <= lifetime + clocks, "L9 safe cap: PASS");
                assert!(session.expires_at - before <= lifetime + clocks, "L10 flaky cap: FLAG");
                assert!(session.expires_at - after >= lifetime - clocks, "L11 flaky floor: FLAG");
            }

            #[tokio::test]
            async fn client_from_await() {
                let client = app().await;
                let before = chrono::Utc::now();
                let row = client.get("/lease").await.json::<Lease>().await.unwrap();
                assert!(row.expires_at - before >= lifetime, "L19 safe floor: PASS");
                assert!(row.expires_at - before <= lifetime, "L20 flaky cap: FLAG");
            }

            #[tokio::test]
            async fn pool_query() {
                let db = TestDb::new().await;
                let before = chrono::Utc::now();
                submit(&db.pool).await;
                let due: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT run_after FROM queue.tasks").fetch_one(&db.pool).await.unwrap();
                let row = db.fetch_task().await;
                assert!(row.due_at - before >= delay, "L30 safe floor: PASS");
            }
            "#,
            true
        ),
        [10, 11, 20]
    );
}

/// R31-4: a helper with no arguments may read a clock (6), a struct built from clock reads holds
/// stamps (14), and `block_on`'s row is read back (20), while fixed data still passes (28, 38, 39,
/// 60, 70). An unknown argument (63) and a sync call's stamp (22) are of unknown origin, so flag.
/// (The probe's `query!` is `query` here, so ace-review's sqlx-data lead doesn't read it as a query.)
#[test]
fn r31_4_fixed_data_only_from_literals() {
    assert_eq!(
        flagged_in(
            r#"
            #[test]
            fn helper_clock_no_args() {
                let a = clock();
                work();
                let b = clock();
                assert!(b.duration_since(a).unwrap() < Duration::from_millis(100), "L6 helper clock: FLAG?");
            }

            #[tokio::test]
            async fn struct_from_clock_reads() {
                let started = chrono::Utc::now();
                run().await;
                let task = Task { started_at: started, finished_at: chrono::Utc::now() };
                assert!(task.finished_at - task.started_at < chrono::Duration::seconds(1), "L14 real clock stamps: FLAG");
            }

            #[test]
            fn sync_call_row() {
                let row = rt.block_on(fetch(&db)).unwrap();
                assert!(chrono::Utc::now() - row.claimed_at < chrono::Duration::seconds(1), "L20 block_on row: FLAG");
                let lease = queue.claim_sync(&conn).unwrap();
                assert!(lease.expires_at - chrono::Utc::now() >= chrono::Duration::seconds(29), "L22 sync claim: FLAG?");
            }

            #[test]
            fn epoch_now() {
                let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
                assert!(ts.as_secs() > 1_700_000_000, "L28 a timestamp: PASS");
            }

            #[tokio::test]
            async fn r28_4_config() {
                let started = std::time::Instant::now();
                work().await;
                let config = load_config().await;
                assert!(started.elapsed().as_millis() < config.timeout_ms as u128, "L35 cap vs config ms: FLAG");
                let settings = Settings { lease_ms: 500 };
                assert!(settings.lease_ms <= 1000, "L37 config literal: PASS");
                assert!(TIMEOUT_MS < 1000, "L38 const: PASS");
                let took = started.elapsed();
                assert!(took < Duration::from_millis(settings.lease_ms), "L40 cap vs literal-config: FLAG");
            }

            #[tokio::test]
            async fn r29_2_rows() {
                let row = sqlx::query("SELECT started_at, finished_at FROM t").fetch_one(&db).await.unwrap();
                assert!(row.finished_at - row.started_at < chrono::Duration::seconds(1), "L46 FLAG");
                let task = fetch(&db).await;
                let took = task.finished_at.unwrap() - task.started_at;
                assert!(took < chrono::Duration::seconds(1), "L49 FLAG");
                let now = chrono::Utc::now();
                let row2 = fetch(&db).await;
                assert!(row2.started_at - now < chrono::Duration::seconds(1), "L52 FLAG");
            }

            #[test]
            fn fixed_parse_two_calls_with_var_arg() {
                let s = "2024-01-01T00:00:00Z";
                let a = chrono::DateTime::parse_from_rfc3339(s).unwrap();
                let b = chrono::DateTime::parse_from_rfc3339(TEXT).unwrap();
                assert!(b.signed_duration_since(a) < chrono::Duration::hours(2), "L60 fixed: PASS");
                let c = chrono::DateTime::parse_from_rfc3339(&line).unwrap();
                assert!(c.signed_duration_since(a) < chrono::Duration::hours(2), "L62 unknown arg: ?");
            }

            #[test]
            fn method_on_fixed() {
                let d = NaiveDate::from_ymd_opt(2024, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
                let e = d + chrono::Duration::hours(1);
                assert!(e.signed_duration_since(d) < chrono::Duration::hours(2), "L69 fixed: PASS");
            }

            #[test]
            fn system_time_fixture_vs_now() {
                let fixed = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
                let now = std::time::SystemTime::now();
                assert!(now.duration_since(fixed).unwrap() > Duration::from_secs(0), "L76 ?");
            }
            "#,
            true
        ),
        [6, 14, 20, 22, 36, 41, 47, 50, 53, 63]
    );
}

/// R31-3: an age that a CASE picks (16), a FILTERed aggregate of ages (18) and a scalar subquery's
/// age (20) are times; a count or a flag whose clock is compared, or sits in a FILTER's WHERE, isn't
/// (8, 10, 12, 14).
#[test]
fn r31_3_an_age_picked_by_case_filter_or_subquery() {
    assert_eq!(
        flagged_in(
            r##"
            #[tokio::test]
            async fn sql() {
                let a: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(a < 5.0, "L4 elapsed: FLAG");
                let b: f64 = sqlx::query_scalar("SELECT extract(epoch FROM run_after - now())::float8 FROM queue.tasks").fetch_one(&p).await.unwrap();
                assert!(b > 29.0, "L6 remaining floor: FLAG");
                let c: f64 = sqlx::query_scalar("SELECT -- now() - x\n count(*) FROM t").fetch_one(&p).await.unwrap();
                assert!(c < 5.0, "L8 line comment: PASS");
                let d: i64 = sqlx::query_scalar("SELECT count(*) /* a /* nested */ now() - x */ FROM t").fetch_one(&p).await.unwrap();
                assert!(d < 5, "L10 nested block comment: PASS");
                let e: bool = sqlx::query_scalar("SELECT now() - claimed_at < interval '1 minute' FROM t").fetch_one(&p).await.unwrap();
                assert!(e, "L12 flag");
                let f: i64 = sqlx::query_scalar("SELECT count(*) FILTER (WHERE now() - claimed_at IS NOT NULL) FROM t").fetch_one(&p).await.unwrap();
                assert!(f < 5, "L14 FILTER no comparison: PASS");
                let g: f64 = sqlx::query_scalar("SELECT CASE WHEN finished_at IS NULL THEN extract(epoch FROM now() - started_at) ELSE 0 END::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(g < 5.0, "L16 CASE yielding an age: FLAG");
                let h: f64 = sqlx::query_scalar("SELECT extract(epoch FROM max(now() - claimed_at) FILTER (WHERE state = 'running'))::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(h < 5.0, "L18 max age FILTER: FLAG");
                let i: f64 = sqlx::query_scalar("SELECT (SELECT extract(epoch FROM now() - max(claimed_at)) FROM t)::float8").fetch_one(&p).await.unwrap();
                assert!(i < 5.0, "L20 scalar subquery age: FLAG");
                let row = sqlx::query(r#"SELECT extract(epoch FROM now() - claimed_at)::float8 AS "age: Option<f64>" FROM t"#).fetch_one(&p).await.unwrap();
                assert!(row.age.unwrap() < 5.0, "L22 type override: FLAG");
                let j: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - (data->>'t')::timestamptz)::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(j < 5.0, "L24 json: FLAG");
                let k: f64 = sqlx::query_scalar("SELECT extract(epoch FROM coalesce(finished_at, now()) - started_at)::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(k < 5.0, "L26 coalesce: ?");
                let l: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 FROM t WHERE id = $1 /* note */").fetch_one(&p).await.unwrap();
                assert!(l < 5.0, "L28 elapsed w/ trailing comment: FLAG");
                let m: f64 = sqlx::query_scalar("SELECT GREATEST(extract(epoch FROM now() - claimed_at), 0)::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(m < 5.0, "L30 greatest: FLAG");
                let n: f64 = sqlx::query_scalar("SELECT /* unterminated now() - x FROM t").fetch_one(&p).await.unwrap();
                assert!(n < 5.0, "L32 unterminated: ?");
                let o: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 AS waited_for FROM t").fetch_one(&p).await.unwrap();
                assert!(o < 5.0, "L34 FLAG");
                let q: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 AS \"when\" FROM t").fetch_one(&p).await.unwrap();
                assert!(q < 5.0, "L36 alias when: FLAG");
            }
            "##,
            true
        ),
        [4, 6, 16, 18, 20, 24, 28, 30, 34, 36]
    );
    assert_eq!(
        flagged_in(
            r#"
            #[tokio::test]
            async fn sql() {
                let g: f64 = sqlx::query_scalar("SELECT CASE WHEN finished_at IS NULL THEN extract(epoch FROM now() - started_at) ELSE 0 END::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(g < 5.0, "CASE age");
                let h: f64 = sqlx::query_scalar("SELECT extract(epoch FROM max(now() - claimed_at) FILTER (WHERE state = 'running'))::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(h < 5.0, "FILTER max age");
                let i: f64 = sqlx::query_scalar("SELECT (SELECT extract(epoch FROM now() - max(claimed_at)) FROM t)::float8").fetch_one(&p).await.unwrap();
                assert!(i < 5.0, "subquery age");
                let w: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 FROM t WHERE id = 1").fetch_one(&p).await.unwrap();
                assert!(w < 5.0, "control: plain age with WHERE");
                let x: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now() - claimed_at)::float8 FROM t").fetch_one(&p).await.unwrap();
                assert!(x < 5.0, "control: plain age");
                let f: i64 = sqlx::query_scalar("SELECT count(*) FILTER (WHERE now() - claimed_at IS NOT NULL) FROM t").fetch_one(&p).await.unwrap();
                assert!(f < 5, "filter count, no operator");
            }
            "#,
            true
        ),
        [4, 6, 8, 10, 12]
    );
}

/// R31-3: which clock reads a column keeps, by the operand that holds each: a `WHEN`'s or a
/// `WHERE`'s condition drops it with no comparison in sight, a comparison drops its operands, and
/// a `THEN`'s value, an aggregate's argument or a function's keeps it.
#[test]
fn r31_3_the_clocks_a_select_item_keeps() {
    let kept = |sql: &str| {
        crate::sql::result_columns(sql)
            .into_iter()
            .map(|c| (c.clock, c.dir))
            .collect::<Vec<_>>()
    };
    let none = (false, None);
    let elapsed = (true, Some(crate::analysis::Dir::Elapsed));
    for (sql, expected) in [
        (
            "SELECT count(*) FILTER (WHERE now() - t IS NOT NULL) FROM x",
            none,
        ),
        (
            "SELECT sum(CASE WHEN now() - t IS NULL THEN 1 ELSE 0 END) FROM x",
            none,
        ),
        (
            "SELECT (SELECT count(*) FROM x WHERE now() - t IS NOT NULL)",
            none,
        ),
        ("SELECT now() - t < interval '1 minute' FROM x", none),
        ("SELECT extract(epoch FROM now() - t) > 5 FROM x", none),
        (
            "SELECT CASE WHEN done THEN extract(epoch FROM now() - t) END FROM x",
            elapsed,
        ),
        (
            "SELECT max(now() - t) FILTER (WHERE state = 'running') FROM x",
            elapsed,
        ),
        (
            "SELECT extract(epoch FROM now() - (data->>'t')::timestamptz) FROM x",
            elapsed,
        ),
        ("SELECT now() - t AS \"a<b\" FROM x", elapsed),
        ("SELECT count(*) /* now() - t */ FROM x", none),
    ] {
        assert_eq!(kept(sql), [expected], "{sql}");
    }
}
