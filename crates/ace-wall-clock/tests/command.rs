//! The command's exit code and what it prints, on files given to it and on stdin.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_ace-wall-clock");

/// A directory of its own for one test, removed when dropped.
struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Work {
        let dir =
            std::env::temp_dir().join(format!("ace-wall-clock-{}-{name}", std::process::id()));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("clears the old directory");
        }
        std::fs::create_dir_all(&dir).expect("makes the directory");
        Work(dir)
    }

    fn write(&self, path: &str, text: &str) -> String {
        let full = self.0.join(path);
        std::fs::create_dir_all(full.parent().expect("has a parent")).expect("makes the parent");
        std::fs::write(&full, text).expect("writes");
        path.to_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("runs")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command.args(args).current_dir(&self.0);
        command
    }

    /// Runs git in the directory, which must succeed.
    fn git(&self, args: &[&str]) {
        let done = Command::new("git")
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("runs git");
        assert!(done.status.success(), "git {args:?}: {done:?}");
    }
}

/// Runs the binary with `--stdin` and these args, writing `body` to its stdin.
fn with_stdin(args: &[&str], body: &str) -> Output {
    let mut child = Command::new(BINARY)
        .arg("--stdin")
        .args(args)
        .current_dir(Path::new("/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starts");
    child
        .stdin
        .take()
        .expect("has stdin")
        .write_all(body.as_bytes())
        .expect("writes the request");
    child.wait_with_output().expect("ends")
}

impl Drop for Work {
    fn drop(&mut self) {
        // a directory left behind in the temp dir harms nothing, and a panic in drop would hide
        // the test's own failure
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("left {}: {error}", self.0.display());
        }
    }
}

const QUICK: &str = "#[test]
fn quick() {
    assert!(started.elapsed() < Duration::from_secs(1));
}
";

#[test]
fn a_bound_fails_with_its_place() {
    let work = Work::new("place");
    let path = work.write("tests/a.rs", QUICK);
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&done.stdout);
    assert_eq!(
        stdout.trim(),
        "tests/a.rs:3: caps an elapsed time: assert!(started.elapsed() < Duration::from_secs(1));"
    );
    assert!(String::from_utf8_lossy(&done.stderr).contains("hang guard"));
}

#[test]
fn library_code_isnt_checked_but_its_test_module_is() {
    let work = Work::new("library");
    let path = work.write(
        "src/lib.rs",
        "pub fn retry(retry_seconds: u64) {
    debug_assert!(retry_seconds <= 86_400);
}

#[cfg(test)]
mod tests {
    #[test]
    fn quick() {
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
",
    );
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(1));
    let lines: Vec<String> = String::from_utf8_lossy(&done.stdout)
        .lines()
        .map(|l| l.split(':').nth(1).unwrap_or("").to_owned())
        .collect();
    assert_eq!(lines, ["9"]);
}

#[test]
fn a_library_file_alone_passes() {
    let work = Work::new("library-alone");
    let path = work.write(
        "src/lib.rs",
        "pub fn retry(retry_seconds: u64) {\n    debug_assert!(retry_seconds <= 86_400);\n}\n",
    );
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(0), "{done:?}");
}

#[test]
fn a_module_declared_for_tests_is_test_code() {
    let work = Work::new("declared");
    work.write("src/lib.rs", "#[cfg(test)]\nmod checks;\n");
    let path = work.write(
        "src/checks.rs",
        "fn quick() {\n    assert!(started.elapsed() < Duration::from_secs(1));\n}\n",
    );
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(1), "{done:?}");
}

#[test]
fn a_guarded_bound_passes_and_is_listed_when_guards_are_ignored() {
    let work = Work::new("guarded");
    let path = work.write(
        "tests/a.rs",
        "#[test]
fn quick() {
    // hang guard: the timeout is 100 ms
    assert!(started.elapsed() < Duration::from_secs(1));
}
",
    );
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(0), "{done:?}");
    let ignored = work.run(&["--ignore-guards", &path]);
    assert_eq!(ignored.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ignored.stdout)
            .contains("tests/a.rs:4: caps an elapsed time (hang guard)")
    );
}

#[test]
fn a_file_that_doesnt_parse_is_an_error() {
    let work = Work::new("unparsed");
    let path = work.write("tests/a.rs", "fn quick( {\n");
    let done = work.run(&[&path]);
    assert_eq!(done.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&done.stderr).contains("tests/a.rs: can't parse"));
}

/// prepare.py's form: sources on stdin, test code throughout or not, restricted to lines.
#[test]
fn stdin_with_lines_answers_in_json() {
    let request = serde_json::json!({
        "files": [
            {"path": "crates/x/src/lib.rs", "source": QUICK, "test": true, "lines": [3]},
            {"path": "crates/x/src/other.rs", "source": QUICK, "test": true, "lines": [1]},
            {"path": "crates/x/src/plain.rs", "source": "fn quick() {\n    assert!(started.elapsed() < Duration::from_secs(1));\n}\n", "test": false},
        ]
    });
    let done = with_stdin(&["--json"], &request.to_string());
    assert_eq!(done.status.code(), Some(1), "{done:?}");
    let hits: serde_json::Value = serde_json::from_slice(&done.stdout).expect("prints JSON");
    assert_eq!(
        hits,
        serde_json::json!([{
            "file": "crates/x/src/lib.rs",
            "line": 3,
            "end_line": 3,
            "bound": "caps an elapsed time",
            "guarded": false,
            "text": "assert!(started.elapsed() < Duration::from_secs(1));",
        }])
    );
}

/// What `make check` runs: no FILE, so the files git lists, tracked (`--cached`) and untracked
/// (`--others`), with `vendor/` left out.
#[test]
fn with_no_file_it_checks_what_git_lists_outside_vendor() {
    let work = Work::new("listed");
    work.git(&["init", "--quiet"]);
    work.write("tests/a.rs", QUICK);
    work.git(&["add", "tests/a.rs"]);
    work.write("tests/b.rs", QUICK);
    work.write("vendor/x/tests/a.rs", QUICK);
    work.write(
        "tests/notes.txt",
        "assert!(started.elapsed() < Duration::from_secs(1));\n",
    );
    let done = work.run(&[]);
    assert_eq!(done.status.code(), Some(1), "{done:?}");
    let places: Vec<String> = String::from_utf8_lossy(&done.stdout)
        .lines()
        .map(|l| l.split(": ").next().unwrap_or("").to_owned())
        .collect();
    assert_eq!(places, ["tests/a.rs:3", "tests/b.rs:3"]);
}

/// Outside a repository git lists nothing, and the check says so rather than passing over no files.
#[test]
fn with_no_file_outside_a_repository_it_fails() {
    let work = Work::new("no-repo");
    work.write("tests/a.rs", QUICK);
    let ceiling = work.0.parent().expect("has a parent").to_owned();
    let done = work
        .command(&[])
        .env("GIT_CEILING_DIRECTORIES", &ceiling)
        .output()
        .expect("runs");
    assert_eq!(done.status.code(), Some(2), "{done:?}");
    assert!(
        String::from_utf8_lossy(&done.stderr).contains("git ls-files failed"),
        "{done:?}"
    );
    assert!(done.stdout.is_empty(), "{done:?}");
}

/// prepare.py reads exit 2 as the check not having run: each malformed request gets it, with why.
#[test]
fn stdin_that_isnt_the_request_fails_with_why() {
    for (body, why) in [
        ("{\"files\": [", "stdin isn't the JSON expected"),
        ("{\"sources\": []}", "stdin has no \"files\" array"),
        (
            "{\"files\": [{\"source\": \"fn a() {}\"}]}",
            "a file without a \"path\"",
        ),
        (
            "{\"files\": [{\"path\": \"tests/a.rs\"}]}",
            "tests/a.rs: no \"source\"",
        ),
    ] {
        let done = with_stdin(&["--json"], body);
        assert_eq!(done.status.code(), Some(2), "{body}: {done:?}");
        let stderr = String::from_utf8_lossy(&done.stderr);
        assert!(stderr.contains(why), "{body}: {stderr}");
        assert!(done.stdout.is_empty(), "{body}: {done:?}");
    }
}

#[test]
fn an_unknown_option_fails_and_help_describes_the_interface() {
    let work = Work::new("options");
    let done = work.run(&["--quiet"]);
    assert_eq!(done.status.code(), Some(2), "{done:?}");
    assert!(String::from_utf8_lossy(&done.stderr).contains("unknown option --quiet"));
    let help = work.run(&["--help"]);
    assert_eq!(help.status.code(), Some(0), "{help:?}");
    let text = String::from_utf8_lossy(&help.stdout);
    for part in [
        "--stdin",
        "--json",
        "--ignore-guards",
        "\"lines\"",
        "Exits 0",
        "1 on a hit",
        "2 when",
    ] {
        assert!(text.contains(part), "--help lacks {part}: {text}");
    }
}
