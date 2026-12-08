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

/// What `read` remembers between polls: local files compare bytes; S3 URIs compare `VersionId` /
/// `ETag` first (`HeadObject`) and fetch bytes only when the version changes.
#[derive(Debug, Clone)]
enum Seen {
    Local(Option<Vec<u8>>),
    S3 {
        uri: ace_store::s3_config::S3Uri,
        settings: ace_store::s3_config::S3ConfigSettings,
        version: Option<ace_store::s3_config::ObjectVersion>,
        bytes: Option<Vec<u8>>,
    },
}

/// The file's bytes, at most `MAX_BYTES`.
fn read_local(path: &str) -> Result<Vec<u8>, String> {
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

/// The file's path and last-merged state, which `watch` compares against on each poll.
static SEEN: std::sync::Mutex<Option<(String, Seen)>> = std::sync::Mutex::new(None);

/// Reads the types file `ACE_RS_OBSERVABLE_TYPES` names (local path or `s3://` URI), if any, once.
/// A process that isn't to be contained then calls `watch`; one that is calls it after its
/// containment, which needs a single-threaded process.
pub fn start() {
    let Some(path) = std::env::var(TYPES_FILE)
        .ok()
        .filter(|p| !p.trim().is_empty())
    else {
        return;
    };
    let seen = if ace_store::s3_config::is_s3_uri(&path) {
        let initial = ace_store::s3_config::S3Uri::parse_object(&path)
            .map_err(|e| e.to_string())
            .and_then(|uri| {
                let settings = ace_store::s3_config::S3ConfigSettings::from_env()
                    .map_err(|e| e.to_string())?;
                Ok((uri, settings))
            });
        match initial {
            Ok((uri, settings)) => {
                match ace_store::s3_config::fetch_object_blocking(
                    settings.clone(),
                    uri.clone(),
                    MAX_BYTES,
                )
                .map_err(|e| e.to_string())
                .and_then(|fetched| merge(&path, &fetched.bytes).map(|m| (fetched, m)))
                {
                    Ok((fetched, merged)) => {
                        eprintln!(
                            "observable types from {path}: {} added, {} left out",
                            merged.added.len(),
                            merged.refused.len()
                        );
                        for (name, why) in &merged.refused {
                            eprintln!("observable type {name} of {path} is left out: {why}");
                        }
                        Seen::S3 {
                            uri,
                            settings,
                            version: Some(fetched.version),
                            bytes: Some(fetched.bytes),
                        }
                    }
                    Err(why) => {
                        eprintln!(
                            "the observable types file {path} {why}; this process has the binary's types"
                        );
                        Seen::S3 {
                            uri,
                            settings,
                            version: None,
                            bytes: None,
                        }
                    }
                }
            }
            Err(why) => {
                eprintln!(
                    "the observable types file {path} {why}; this process has the binary's types"
                );
                return;
            }
        }
    } else {
        // the process's logging isn't set up yet: this first read reports on stderr
        let bytes = match read_local(&path)
            .and_then(|bytes| merge(&path, &bytes).map(|m| (bytes, m)))
        {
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
        Seen::Local(bytes)
    };
    *SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((path, seen));
}

/// The directory of the file `start` read, which a process that contains itself must still read
/// to watch the file: a directory, as for a settings file, since Landlock holds to a file's inode
/// and a checkout replaces a file it updates. Returns `None` for an `s3://` URI.
pub fn dir() -> Option<std::path::PathBuf> {
    let seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (path, state) = seen.as_ref()?;
    match state {
        Seen::Local(_) => std::path::Path::new(path)
            .parent()
            .map(std::path::Path::to_path_buf),
        Seen::S3 { .. } => None,
    }
}

/// Whether `ACE_RS_OBSERVABLE_TYPES` is backed by S3.
pub fn is_s3() -> bool {
    let seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    matches!(seen.as_ref(), Some((_, Seen::S3 { .. })))
}

/// Reads the file `start` read again every `POLL`, on a thread of its own for as long as the
/// process runs, taking a change when its contents or S3 version changed (`poll`).
pub fn watch() {
    let Some((path, mut seen)) = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    else {
        return;
    };
    let interval = match &seen {
        Seen::S3 { .. } => crate::s3_config::poll_interval(),
        Seen::Local(_) => POLL,
    };
    let spawned = std::thread::Builder::new()
        .name("observable-types".to_owned())
        .spawn({
            let path = path.clone();
            move || {
                let mut failing = None;
                loop {
                    std::thread::sleep(interval);
                    poll(&path, &mut seen, &mut failing);
                }
            }
        });
    if let Err(e) = spawned {
        tracing::error!(path, "the types file won't be read again: {e}");
    }
}

/// One of `watch`'s reads: merges the file when its contents or S3 version moved past `seen`,
/// and keeps them there. A file that can't be read or doesn't parse keeps the types the process
/// has, logged at ERROR when it first fails for a reason (`failing`), not at every poll it stays
/// so, and at INFO when it reads and merges again.
fn poll(path: &str, seen: &mut Seen, failing: &mut Option<String>) {
    // `(dedup_key, full_detail)` so S3 request IDs/timestamps don't defeat deduplication while
    // keeping the full AWS error chain on the first ERROR log.
    let outcome: Result<(), (String, String)> = match seen {
        Seen::Local(prev) => read_local(path)
            .and_then(|bytes| {
                if prev.as_ref() != Some(&bytes) {
                    merge(path, &bytes)?;
                    *prev = Some(bytes);
                }
                Ok(())
            })
            .map_err(|why| (why.clone(), why)),
        Seen::S3 {
            uri,
            settings,
            version,
            bytes,
        } => ace_store::s3_config::fetch_if_changed_blocking(
            settings.clone(),
            uri.clone(),
            version.clone(),
            MAX_BYTES,
        )
        .map_err(|e| (e.stable_reason(), e.to_string()))
        .and_then(|changed| {
            if let Some(fetched) = changed {
                if bytes.as_ref() != Some(&fetched.bytes) {
                    merge(path, &fetched.bytes).map_err(|why| (why.clone(), why))?;
                    *bytes = Some(fetched.bytes);
                }
                *version = Some(fetched.version);
            }
            Ok(())
        }),
    };
    match outcome {
        Ok(()) => {
            if let Some(was) = failing.take() {
                tracing::info!(path, was, "the observable types file reads again");
            }
        }
        Err((key, detail)) => {
            if failing.as_ref() != Some(&key) {
                tracing::error!(
                    path,
                    "the observable types file {detail}; the types this process has stay"
                );
                *failing = Some(key);
            }
        }
    }
}

/// Polls an S3 observable types URI once against explicit [`ace_store::s3_config::S3ConfigSettings`],
/// for tests.
#[cfg(test)]
pub(crate) fn poll_s3_once(
    uri: &ace_store::s3_config::S3Uri,
    settings: &ace_store::s3_config::S3ConfigSettings,
    version: &mut Option<ace_store::s3_config::ObjectVersion>,
    bytes: &mut Option<Vec<u8>>,
    failing: &mut Option<String>,
) {
    let path = uri.to_string();
    let mut seen = Seen::S3 {
        uri: uri.clone(),
        settings: settings.clone(),
        version: version.clone(),
        bytes: bytes.clone(),
    };
    poll(&path, &mut seen, failing);
    if let Seen::S3 {
        version: next_v,
        bytes: next_b,
        ..
    } = seen
    {
        *version = next_v;
        *bytes = next_b;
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
        before: Option<(String, super::Seen)>,
        _held: MutexGuard<'static, ()>,
    }

    pub(crate) fn read_from(path: &Path) -> ReadFrom {
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let mut seen = super::SEEN.lock().unwrap_or_else(PoisonError::into_inner);
        let before = seen.replace((path.display().to_string(), super::Seen::Local(None)));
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
        let (mut seen, mut failing) = (Seen::Local(None), None);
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
