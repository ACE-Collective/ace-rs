//! The wall-clock check (issue #19): fails on an assertion in test code that caps an elapsed time
//! or floors a time remaining, unless a `// hang guard: <why>` comment says why the bound stands.
//! `make check` and ace-review's `checks.sh` run it over the tree (a site's `checks.sh` over the
//! changed files), `tools/quick` over the changed files, and ace-review's `prepare.py` over the lines a change adds. AGENTS.md (*Testing*, *Time*) says what a test
//! asserts instead. `ace-wall-clock --help` prints how to run it (`USAGE` below).
//!
//! # What it reads
//!
//! Test code is a file under a `tests/`, `benches/` or `examples/` directory, a `tests.rs` or
//! `testing.rs`, a file of `ace-testkit`, a module its parent declares under `#[cfg(test)]`, and
//! elsewhere an item under `#[cfg(test)]` or a function with a test attribute. Each function is
//! parsed with syn and walked in order, block by block, keeping for each binding what kind of time
//! it holds. A measured time is of two kinds. An **elapsed** time grows while the test runs, so its
//! cap (`<`, `<=`, a range's end, `x > measured`) is the bound a slow machine breaks; a time
//! **remaining** shrinks, so its floor (`>`, `>=`, a range's start) is. An assertion is `assert!`,
//! `debug_assert!` or `prop_assert!` (by the last segment of its path), over any number of lines;
//! its condition is read through `&&`, `||`, `!` and brackets.
//!
//! Elapsed: `elapsed()`; a point less an earlier one (`Instant::now() - t`, `after - before`, one
//! row stamp less another); `a.duration_since(b)` and its saturating and checked forms; a constant
//! less a time remaining. A `*_at` field is a stamp unless its value is fixed data: a literal, a
//! constant, a struct literal of such, or a call with arguments that are all such
//! (`parse_from_rfc3339("...")`); a call with none (`clock()`) may read a clock.
//! Remaining: a deadline less a point read after the deadline's value was set (`deadline - now`,
//! `deadline.saturating_duration_since(now)`), where a deadline is a clock read plus a duration
//! (`Instant::now() + d`) or a stamp named for one (`deadline_at`, `expires_at`, `due_at`), set
//! where its row or response came back (an `.await`, a fetch or `block_on`, placed where it runs,
//! not where its receiver was made); `time_left()`; a constant less an elapsed time
//! (`C - elapsed`, `C.saturating_sub(elapsed)`). A deadline less a point read before its value was
//! set (`session.expires_at - before`, `before` read ahead of the login that set it) grows with
//! the call's time, so it is elapsed. A negation flips the kind; `(x - c).abs()` bounds both
//! sides. The clocks are `Instant`, `Utc`, `Local`, `SystemTime`, `OffsetDateTime`, `Timestamp`
//! and `Zoned`'s `now()`. Of two values the syntax places nowhere, `a.duration_since(b)` takes `b`
//! for a clock read earlier, unless both are fixed data (`parse_from_rfc3339("...")`,
//! `UNIX_EPOCH`): that is date arithmetic on fixed data.
//!
//! The database's clock: a query's string (`sqlx::query*` calls and macros), its comments
//! removed, is read for its outermost SELECT list after any WITH, or its RETURNING list; there
//! `now() - t` is elapsed and `t - now()` remaining, and `now() - interval '…'` a time. A CTE's or
//! a subquery's list, a WHERE and an UPDATE's SET return nothing. In a column, a clock read that is
//! an operand of a comparison (`<`, `>`, `=`), or sits in a `WHEN`'s, a `FILTER`'s or a subquery's
//! `WHERE`, is a condition, not the column's value: `count(*) FILTER (WHERE now() - t > ...)` is a
//! count, while `CASE WHEN done THEN now() - t END` and `max(now() - t) FILTER (...)` are ages. A query's columns are kept by alias for `row.alias`, `row.get("alias")` and tuple
//! patterns.
//!
//! A name: `*_seconds`, `*_secs`, `seconds`, `secs`, `*_ms` or `*_millis` holds an elapsed time,
//! or a remaining one when it has `deadline`, `left`, `remaining`, `until`, `runs_in` or `due_in`
//! in it, but only where the value was read back: a binding or a field of a value from `.await`, a
//! fetch, a query, `.json()`; a JSON key or `.get` key so named; a `for` or `if let` binding over
//! such a value. A parameter, or a name the function binds nowhere, is read by its name as well. A
//! settings field, a local computed by a function or a method's result is not.
//!
//! Through bindings: `let` with any pattern (tuples, structs, `Some(x)`), a block's or an async
//! block's tail (not every line in it), `+=` and `-=`, an assignment in an inner block, a `for`
//! pattern over a collection, a spawned task's or a timeout's result (`tokio::spawn`,
//! `spawn_blocking`, `timeout`, `block_on`, `join_all`, then `.await`, `.unwrap()`, `?`), a
//! closure's value through `map`, `and_then`, `then`, `unwrap_or_else`, `map_or_else`, `or_else`,
//! `filter_map` and `flat_map` (`(0..n).map(|_| { ...; s.elapsed() }).max()`), and a collection a
//! measured time was pushed or inserted into, read back by index, `get`, `max` and the like but not
//! by `.len()`. Shadowing and nested blocks have their own scopes; a nested function or a closure
//! starts its own, a closure's parameters being of unknown origin.
//!
//! # What passes
//!
//! - A `// hang guard: <why>` comment on one of the assertion's lines or in the block of comment
//!   lines right above it. Comments are read from the source between tokens, so the words in a
//!   string don't count.
//! - A bound that includes a time the test measured from a clock: `moved + real + CLOCKS`, a
//!   comparison of two clock-measured times. A time known only by its name doesn't count, so a cap
//!   taken from a read-back `lease_ms` is still flagged.
//! - A poll's deadline: an assertion in a poll, where every clock the measured time started from was
//!   read before that loop and isn't assigned in it. A poll is a `loop`, a `while` whose condition
//!   isn't a `let`, or a `while let` whose body sleeps (`sleep`, `sleep_until`, `tick`). A `for`
//!   over cases isn't a poll.
//! - A float equality: `(x - c).abs() < f64::EPSILON`, or a literal tolerance of 1e-6 or less.
//!
//! # Deliberately not followed
//!
//! syn has no types, so where the syntax can't decide this misses rather than flags:
//!
//! - a duration from a function of the test's own (`let took = timed(|| work())`), a method
//!   returning one (`report.duration()`) or a field not named like a time;
//! - a value that crosses functions (a helper's parameter is read by its name only);
//! - `assert_matches!`, `matches!`, `if took > d { panic!() }`, and assertions inside a macro whose
//!   body isn't expressions or statements (`tokio::select!`, `json!`, `proptest!`);
//! - a bound written as a closure's predicate (`took.iter().all(|d| *d < limit)`, `any`,
//!   `position`), and a closure's value through an adapter not listed above (`fold`, `scan`,
//!   `map_or`);
//! - a query string held in a constant or built with `format!`, and `age(now(), t)`;
//! - a `while` whose condition reads a stream but doesn't sleep is still taken for a poll; a
//!   `while let` that waits without a sleep call is not;
//! - a read-back settings value named like a time (`settings.retry_seconds` from a service) is
//!   taken for a measured time;
//! - in SQL, a clock in a `WHERE` or `WHEN` condition after `AND` or `OR` with no comparison
//!   operator (`FILTER (WHERE active AND now() - t IS NOT NULL)`) is read as a measured value;
//! - a struct literal is fixed only as a whole, so one unfixed field (`..Default::default()`,
//!   `Uuid::new_v4()`) makes its fixed `*_at` stamps count as clock reads.

mod analysis;
mod comments;
mod sql;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::{Value, json};

use crate::analysis::Bound;
use crate::comments::Comments;

/// One file to check.
struct Input {
    path: String,
    source: String,
    /// Test code throughout.
    test: bool,
    /// The lines a hit must touch to count, when restricted.
    lines: Option<BTreeSet<usize>>,
}

/// An assertion that bounds a measured time.
#[derive(Debug, Clone, PartialEq)]
struct Hit {
    file: String,
    first: usize,
    last: usize,
    bound: Bound,
    guarded: bool,
    text: String,
}

/// What `--help` prints.
const USAGE: &str = "\
ace-wall-clock [--json] [--ignore-guards] [FILE...]
ace-wall-clock --stdin [--json] [--ignore-guards]

Fails on an assertion in test code that caps an elapsed time or floors a time remaining, unless a
`// hang guard: <why>` comment on it or right above it says why the bound stands (AGENTS.md,
Testing, Time).

With no FILE, reads the Rust files git tracks or would track under the current directory, outside
vendor/.

  --stdin          reads the files from stdin instead, as JSON:
                     {\"files\": [{\"path\": \"crates/x/tests/a.rs\", \"source\": \"...\",
                                \"test\": true, \"lines\": [12, 13]}]}
                   path and source are required; test (default false) says the file is test code
                   throughout, as a file under tests/ is anyway; lines, when given, keeps only the
                   hits that touch one of them
  --json           prints the hits as a JSON array of {file, line, end_line, bound, guarded, text}
  --ignore-guards  reports the guarded assertions too, marked so
  -h, --help       prints this

Prints file:line: what it bounds: the assertion, one line per hit.
Exits 0 when nothing is flagged, 1 on a hit, 2 when a file can't be read or parsed, git can't list
the files, stdin isn't the JSON above, or an option is unknown.
";

fn main() -> ExitCode {
    let mut json_out = false;
    let mut from_stdin = false;
    let mut ignore_guards = false;
    let mut paths = Vec::new();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json_out = true,
            "--stdin" => from_stdin = true,
            "--ignore-guards" => ignore_guards = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            flag if flag.starts_with("--") => {
                eprintln!("ace-wall-clock: unknown option {flag}");
                return ExitCode::from(2);
            }
            _ => paths.push(arg),
        }
    }
    let inputs = if from_stdin {
        read_stdin()
    } else {
        read_files(paths)
    };
    let inputs = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            eprintln!("ace-wall-clock: {error}");
            return ExitCode::from(2);
        }
    };
    let count = inputs.len();
    let (hits, errors) = check_all(inputs, check_input);
    let shown: Vec<&Hit> = hits
        .iter()
        .filter(|h| ignore_guards || !h.guarded)
        .collect();
    if json_out {
        let rows: Vec<Value> = shown
            .iter()
            .map(|h| {
                json!({
                    "file": h.file,
                    "line": h.first,
                    "end_line": h.last,
                    "bound": h.bound.describe(),
                    "guarded": h.guarded,
                    "text": h.text,
                })
            })
            .collect();
        println!("{}", Value::Array(rows));
    } else {
        for hit in &shown {
            let mark = if hit.guarded { " (hang guard)" } else { "" };
            println!(
                "{}:{}: {}{mark}: {}",
                hit.file,
                hit.first,
                hit.bound.describe(),
                hit.text
            );
        }
    }
    for error in &errors {
        eprintln!("ace-wall-clock: {error}");
    }
    if !errors.is_empty() {
        return ExitCode::from(2);
    }
    if !shown.is_empty() {
        if !json_out {
            eprintln!(
                "ace-wall-clock: {} assertion(s) cap an elapsed time or floor a time remaining. \
                 Assert on the state instead, or let the bound allow for the time the test \
                 measured (AGENTS.md, Testing, Time); a bound kept as a guard against a hang, or \
                 tied to a mechanism's interval, says why in a `// hang guard: <why>` comment on \
                 it or right above it.",
                shown.len()
            );
        }
        return ExitCode::FAILURE;
    }
    if !json_out {
        println!("ace-wall-clock: {count} files, no unguarded bound on a measured time");
    }
    ExitCode::SUCCESS
}

fn read_stdin() -> Result<Vec<Input>, String> {
    let request: Value = serde_json::from_reader(std::io::stdin().lock())
        .map_err(|e| format!("stdin isn't the JSON expected: {e}"))?;
    let files = request
        .get("files")
        .and_then(Value::as_array)
        .ok_or("stdin has no \"files\" array")?;
    files
        .iter()
        .map(|file| {
            let path = file
                .get("path")
                .and_then(Value::as_str)
                .ok_or("a file without a \"path\"")?;
            let source = file
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{path}: no \"source\""))?;
            let lines = file.get("lines").and_then(Value::as_array).map(|lines| {
                lines
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|l| usize::try_from(l).ok())
                    .collect()
            });
            Ok(Input {
                path: path.to_owned(),
                source: source.to_owned(),
                test: file.get("test").and_then(Value::as_bool).unwrap_or(false) || test_path(path),
                lines,
            })
        })
        .collect()
}

fn read_files(mut paths: Vec<String>) -> Result<Vec<Input>, String> {
    if paths.is_empty() {
        let listed = Command::new("git")
            .args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ])
            .output()
            .map_err(|e| format!("could not run git ls-files: {e}"))?;
        if !listed.status.success() {
            return Err(format!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&listed.stderr)
            ));
        }
        paths = String::from_utf8_lossy(&listed.stdout)
            .split('\0')
            .filter(|p| p.ends_with(".rs") && !p.starts_with("vendor/") && Path::new(p).is_file())
            .map(str::to_owned)
            .collect();
    }
    let mut declared = HashMap::new();
    paths
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            let test = test_path(&path) || declared_for_tests(Path::new(&path), &mut declared);
            Ok(Input {
                path,
                source,
                test,
                lines: None,
            })
        })
        .collect()
}

/// A file that is test code by where it is.
fn test_path(path: &str) -> bool {
    let wrapped = format!("/{path}");
    let name = wrapped.rsplit('/').next().unwrap_or("");
    ["/tests/", "/benches/", "/examples/", "/ace-testkit/"]
        .iter()
        .any(|dir| wrapped.contains(dir))
        || name == "tests.rs"
        || name == "testing.rs"
}

/// Whether the file's parent module declares it under `#[cfg(test)]` (`#[cfg(test)] mod name;`).
/// `declared` keeps what each parent declares so, so a parent is read and parsed once however many
/// children it has.
fn declared_for_tests(path: &Path, declared: &mut HashMap<PathBuf, HashSet<String>>) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let (module, parent_dir) = if stem == "mod" {
        match (dir.file_name().and_then(|s| s.to_str()), dir.parent()) {
            (Some(name), Some(parent)) => (name.to_owned(), parent.to_path_buf()),
            _ => return false,
        }
    } else {
        (stem.to_owned(), dir.to_path_buf())
    };
    let mut parents: Vec<PathBuf> = ["lib.rs", "main.rs", "mod.rs"]
        .iter()
        .map(|f| parent_dir.join(f))
        .collect();
    parents.push(parent_dir.with_extension("rs"));
    parents.into_iter().any(|parent| {
        declared
            .entry(parent)
            .or_insert_with_key(|parent| test_modules(parent))
            .contains(&module)
    })
}

/// The modules a file declares under `#[cfg(test)]` from files of their own; none when it can't
/// be read or parsed.
fn test_modules(parent: &Path) -> HashSet<String> {
    let Ok(text) = std::fs::read_to_string(parent) else {
        return HashSet::new();
    };
    if !text.contains("cfg(test)") {
        return HashSet::new();
    }
    let Ok(file) = syn::parse_file(&text) else {
        return HashSet::new();
    };
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(declared)
                if declared.content.is_none()
                    && declared.attrs.iter().any(|attr| {
                        attr.path().is_ident("cfg")
                            && attr
                                .meta
                                .require_list()
                                .is_ok_and(|l| l.tokens.to_string().trim() == "test")
                    }) =>
            {
                Some(declared.ident.to_string())
            }
            _ => None,
        })
        .collect()
}

/// Checks the files with `check` (`check_input`) on threads of their own; the hits in file and
/// line order, and the errors.
fn check_all(
    inputs: Vec<Input>,
    check: impl Fn(&Input) -> Result<Vec<Hit>, syn::Error> + Sync,
) -> (Vec<Hit>, Vec<String>) {
    let check = &check;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let chunk = inputs.len().div_ceil(threads).max(1);
    let mut hits = Vec::new();
    let mut errors = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = inputs
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|input| {
                            // a panic in the analysis names its file, and the other files are still
                            // checked
                            let result = catch_unwind(AssertUnwindSafe(|| check(input))).map_err(
                                |payload| {
                                    let message = payload
                                        .downcast_ref::<&str>()
                                        .map(|s| (*s).to_owned())
                                        .or_else(|| payload.downcast_ref::<String>().cloned())
                                        .unwrap_or_else(|| "no message".to_owned());
                                    format!("{}: the check panicked: {message}", input.path)
                                },
                            );
                            (input.path.clone(), result)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(results) => {
                    for (path, result) in results {
                        match result {
                            Ok(Ok(found)) => hits.extend(found),
                            Ok(Err(error)) => errors.push(format!("{path}: can't parse: {error}")),
                            Err(panicked) => errors.push(panicked),
                        }
                    }
                }
                Err(_) => errors.push("a checking thread panicked".to_owned()),
            }
        }
    });
    hits.sort_by(|a, b| (&a.file, a.first).cmp(&(&b.file, b.first)));
    (hits, errors)
}

fn check_input(input: &Input) -> Result<Vec<Hit>, syn::Error> {
    // a file that is no test's and names no test can hold no test code
    if !input.test && !input.source.contains("test") {
        return Ok(Vec::new());
    }
    let lines: Vec<&str> = input.source.lines().collect();
    let found = check_source(&input.source, input.test)?;
    Ok(found
        .into_iter()
        .filter(|(found, _)| {
            input
                .lines
                .as_ref()
                .is_none_or(|lines| lines.range(found.first..=found.last).next().is_some())
        })
        .map(|(found, guarded)| Hit {
            file: input.path.clone(),
            first: found.first,
            last: found.last,
            bound: found.bound,
            guarded,
            text: excerpt(&lines, found.first, found.last),
        })
        .collect())
}

/// The assertion's lines joined on one, cut at 200 characters.
fn excerpt(lines: &[&str], first: usize, last: usize) -> String {
    let joined = lines
        .get(first - 1..last.min(lines.len()))
        .unwrap_or_default()
        .iter()
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ")
        .replace("( ", "(")
        .replace(" )", ")");
    match joined.char_indices().nth(200) {
        Some((at, _)) => format!("{}...", &joined[..at]),
        None => joined,
    }
}

/// The bounds on measured times in a source's test code, each with whether a hang guard covers it.
fn check_source(source: &str, whole: bool) -> Result<Vec<(analysis::Found, bool)>, syn::Error> {
    let file = syn::parse_file(source)?;
    let found = analysis::assertions(&file, whole);
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let comments = Comments::new(source);
    Ok(found
        .into_iter()
        .map(|f| (f, comments.guarded(f.first, f.last)))
        .collect())
}
