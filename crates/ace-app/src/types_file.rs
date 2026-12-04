//! The observable types a site's file adds (PLAN.md decision 66): ace3's `observable_types.yaml`,
//! its `observable_types.config_path`, in ace3's own format (`types:`, each with `extends`,
//! `default_display_type`, `description` and `deprecated`), named by `ACE_RS_OBSERVABLE_TYPES`.
//!
//! Every process reads it when it installs its types, so the core, the pools, the collectors and the
//! hunter know the same types, and a long-running one reads it again every `POLL`, as ace3's type
//! hierarchy reloads it every 60 seconds, taking a change when the file's contents changed
//! (`ace_results::merge_file_types`). A contained pool reads it again too, as its containment lets
//! it read the file's directory (`dir`). A parser pool's task process gets its supervisor's types
//! with its task, since its environment is cleared and its user may not open the file
//! (`ace_pool::supervisor::TaskRequest::observable_types`). A command process needs none: it runs
//! no command that reads a type. A file that can't be read or doesn't parse keeps the types the
//! process has, logged at ERROR, as ace3 keeps its prior state; an entry that can't be a type is
//! logged and left out.

use std::time::Duration;

/// The variable that names the types file.
pub const TYPES_FILE: &str = "ACE_RS_OBSERVABLE_TYPES";
/// How often a long-running process reads the file again, ace3's `_reload_check_interval`.
pub const POLL: Duration = Duration::from_secs(60);
/// The most bytes the file may hold.
pub const MAX_BYTES: u64 = 4 << 20;

/// The file's bytes, at most `MAX_BYTES`.
fn read(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("can't be read: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("can't be read: {e}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("is over {MAX_BYTES} bytes"));
    }
    Ok(bytes)
}

/// Merges the file's types into this process's, logging what changed and what was left out.
pub fn merge(path: &str, bytes: &[u8]) -> Result<ace_results::FileTypesMerged, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("isn't UTF-8: {e}"))?;
    let entries = ace_sdk::overlay::parse_types_file(text)?;
    let merged = ace_results::merge_file_types(&entries);
    for (name, why) in &merged.refused {
        tracing::error!(path, r#type = %name, "an observable type of the types file is left out: {why}");
    }
    if !merged.added.is_empty() || !merged.changed.is_empty() {
        tracing::info!(
            path,
            added = ?merged.added,
            changed = ?merged.changed,
            "observable types from the types file"
        );
    }
    Ok(merged)
}

/// The file's path and the bytes last merged from it, which `watch` compares the file with.
static SEEN: std::sync::Mutex<Option<(String, Option<Vec<u8>>)>> = std::sync::Mutex::new(None);

/// Reads the types file `ACE_RS_OBSERVABLE_TYPES` names, if any, once. A process that isn't to be
/// contained then calls `watch`; one that is calls it after its containment, which needs a
/// single-threaded process.
pub fn start() {
    let Some(path) = std::env::var(TYPES_FILE)
        .ok()
        .filter(|p| !p.trim().is_empty())
    else {
        return;
    };
    // the process's logging isn't set up yet: this first read reports on stderr
    let seen = match read(&path).and_then(|bytes| merge(&path, &bytes).map(|m| (bytes, m))) {
        Ok((bytes, merged)) => {
            eprintln!(
                "observable types from {path}: {} added, {} left out",
                merged.added.len(),
                merged.refused.len()
            );
            for (name, why) in &merged.refused {
                eprintln!("observable type {name} of {path} is left out: {why}");
            }
            Some(bytes)
        }
        Err(why) => {
            eprintln!(
                "the observable types file {path} {why}; this process has the binary's types"
            );
            None
        }
    };
    *SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((path, seen));
}

/// The directory of the file `start` read, which a process that contains itself must still read
/// to watch the file: a directory, as for a settings file, since Landlock holds to a file's inode
/// and a checkout replaces a file it updates.
pub fn dir() -> Option<std::path::PathBuf> {
    let seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (path, _) = seen.as_ref()?;
    std::path::Path::new(path)
        .parent()
        .map(std::path::Path::to_path_buf)
}

/// Reads the file `start` read again every `POLL`, on a thread of its own for as long as the
/// process runs, taking a change when its contents changed (`poll`).
pub fn watch() {
    let Some((path, mut seen)) = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("observable-types".to_owned())
        .spawn({
            let path = path.clone();
            move || {
                let mut failing = None;
                loop {
                    std::thread::sleep(POLL);
                    poll(&path, &mut seen, &mut failing);
                }
            }
        });
    if let Err(e) = spawned {
        tracing::error!(path, "the types file won't be read again: {e}");
    }
}

/// One of `watch`'s reads: merges the file when its contents aren't `seen`, the bytes last merged,
/// and keeps them there. A file that can't be read or doesn't parse keeps the types the process
/// has, logged at ERROR when it first fails for a reason (`failing`), not at every poll it stays
/// so, and at INFO when it reads and merges again.
fn poll(path: &str, seen: &mut Option<Vec<u8>>, failing: &mut Option<String>) {
    let outcome = read(path).and_then(|bytes| {
        if seen.as_ref() != Some(&bytes) {
            merge(path, &bytes)?;
            *seen = Some(bytes);
        }
        Ok(())
    });
    match outcome {
        Ok(()) => {
            if let Some(was) = failing.take() {
                tracing::info!(path, was, "the observable types file reads again");
            }
        }
        Err(why) => {
            if failing.as_ref() != Some(&why) {
                tracing::error!(
                    path,
                    "the observable types file {why}; the types this process has stay"
                );
                *failing = Some(why);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Held while a test has set the file `start` read, since the process has one.
    static HELD: Mutex<()> = Mutex::new(());

    /// The process as if `start` had read `path`, until the guard drops.
    pub(crate) struct ReadFrom {
        before: Option<(String, Option<Vec<u8>>)>,
        _held: MutexGuard<'static, ()>,
    }

    pub(crate) fn read_from(path: &Path) -> ReadFrom {
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let mut seen = super::SEEN.lock().unwrap_or_else(PoisonError::into_inner);
        let before = seen.replace((path.display().to_string(), None));
        ReadFrom {
            before,
            _held: held,
        }
    }

    impl Drop for ReadFrom {
        fn drop(&mut self) {
            *super::SEEN.lock().unwrap_or_else(PoisonError::into_inner) = self.before.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #26: the directory a contained process must read to watch the file is the file's own.
    #[test]
    fn the_watched_directory_is_the_types_file_s() {
        let file = std::path::Path::new("/opt/site/types/observable_types.yaml");
        let _seen = testing::read_from(file);
        assert_eq!(dir(), Some(std::path::PathBuf::from("/opt/site/types")));
    }

    /// The ERROR lines of `logs`, and its INFO lines about the file reading again.
    fn lines<'a>(logs: &'a str, level: &str) -> Vec<&'a str> {
        logs.lines().filter(|l| l.contains(level)).collect()
    }

    /// #26 review: a re-read that fails is logged at ERROR once for its reason, not at every poll;
    /// a file that reads and merges again is logged at INFO and merged; one that fails again, for
    /// the same reason or another, is logged again. A file that doesn't parse is the same.
    #[test]
    fn a_re_read_s_failure_is_logged_once_for_each_reason_and_its_end_at_info() {
        // installed first, so another test's install can't wipe what this one merges
        ace_results::install_types(&[]).expect("the binary's types");
        let dir = tempfile::tempdir().expect("a directory");
        let file = dir.path().join("observable_types.yaml");
        let path = file.display().to_string();
        let (mut seen, mut failing) = (None, None);
        let mut poll_logs = || capture_logs_of(|| poll(&path, &mut seen, &mut failing));

        let logs = poll_logs();
        assert_eq!(lines(&logs, "ERROR").len(), 1, "a missing file: {logs}");
        assert!(logs.contains("can't be read"), "{logs}");
        let logs = poll_logs();
        assert!(lines(&logs, "ERROR").is_empty(), "missing still: {logs}");

        std::fs::write(&file, "types:\n  zz_poll_restored:\n    extends: fqdn\n").expect("written");
        let logs = poll_logs();
        assert!(lines(&logs, "ERROR").is_empty(), "{logs}");
        assert_eq!(lines(&logs, "reads again").len(), 1, "{logs}");
        assert!(
            "zz_poll_restored"
                .parse::<ace_results::ObservableKind>()
                .is_ok(),
            "merged: {logs}"
        );

        std::fs::remove_file(&file).expect("removed");
        let logs = poll_logs();
        assert_eq!(lines(&logs, "ERROR").len(), 1, "removed again: {logs}");

        std::fs::write(&file, "types: [not a map").expect("written");
        let logs = poll_logs();
        assert_eq!(
            lines(&logs, "ERROR").len(),
            1,
            "a file that doesn't parse: {logs}"
        );
        let logs = poll_logs();
        assert!(
            lines(&logs, "ERROR").is_empty(),
            "doesn't parse still: {logs}"
        );
        std::fs::write(&file, "types:\n  zz_poll_fixed: {}\n").expect("written");
        let logs = poll_logs();
        assert_eq!(lines(&logs, "reads again").len(), 1, "{logs}");
        assert!(
            "zz_poll_fixed"
                .parse::<ace_results::ObservableKind>()
                .is_ok()
        );
    }

    fn capture_logs_of(f: impl FnOnce()) -> String {
        ace_testkit::capture_logs(f).1
    }
}
