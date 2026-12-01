//! ace3's modules for encrypted email attachments other than Office's (PLAN.md 7.5 batch 7):
//! `zip_encryption_analyzer`, `rar_encryption_analyzer` and `pdf_encryption_analyzer`
//! (`saq/modules/email/encryption/{zip,rar,pdf}.py`).
//!
//! ace3 cuts candidate passwords from the body of the email that carried the file, hands them to John
//! the Ripper as a wordlist with no rules, then opens the file with the one John found: 7z for a zip,
//! unrar for a RAR, pikepdf for a PDF. A task process starts no process, and 7.3 dropped John, so each
//! module here tries the same candidates itself, as `msoffice_encryption_analyzer` does (4.11), with
//! the format's own library: the zip crate, libunrar and libqpdf. The candidates are those of
//! `ace_mod_msoffice::words_from_parts`, from every body part of the email since ace3's `1998ca56`,
//! in ace3's order.
//!
//! What John accepts is what's kept, not what the library would: John checks a PDF's user password
//! and never its owner's, and ace3 reads a zip's or a RAR's password from John's answer up to its first
//! `:`. Each module says where its check follows John's (`zip::crack`, `rar::crack`, `pdf::crack`).
//!
//! Bounds: at most `list_limit` candidates (5,000), each costing what the format's key derivation
//! costs, which the file fixes or caps (`docs/measurements/encrypted.md`). The candidates stop when
//! what's left of the task is what extracting needs, and the result is ace3's when John is stopped:
//! no password. ace3 logs a warning when it stops John, and each module logs one too
//! (`ace_mod_msoffice::Cracked::password`), so the deadline doesn't read as no candidate matching.

pub mod pdf;
pub mod rar;
pub mod zip;

use std::time::{Duration, Instant};

use ace_mod_msoffice::{PyErr, WordlistLimits};
use ace_results::Detection;
use ace_sdk::{CarryingEmail, ModuleError, TaskContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use ace_mod_msoffice::Cracked;
pub use pdf::PdfEncryptionAnalyzer;
pub use rar::RarEncryptionAnalyzer;
pub use zip::ZipEncryptionAnalyzer;

/// ace3's built-in `EMAIL_ENCRYPTED_DECRYPTED` signature.
pub const SIGNATURE_UUID: &str = "ef715326-081e-4ece-97ba-02817b5a28cd";
const DETECTION: &str = "Was able to decrypt based on contents of email.";
const DIRECTIVE_EXTRACT_URLS: &str = "extract_urls";
/// What's kept for the rest of a task when it stops trying passwords: extracting or decrypting the
/// file and writing it.
/// tool_sandbox.max_output_bytes: ace3 stops a tool that writes more to its stdout, and the module
/// then says the tool didn't finish.
pub(crate) const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

const AFTER_CRACKING: Duration = Duration::from_secs(10);

macro_rules! wordlist_settings {
    ($(#[$doc:meta])* $name:ident, $range_high:expr) => {
        $(#[$doc])*
        ///
        /// ace3's section of the module, but for `john_bin_path`, which names a program a task can't
        /// start, and the zip's `extract_timeout`, 7z's.
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields, default)]
        pub struct $name {
            /// The shortest password to try.
            pub range_low: usize,
            /// The longest password to try.
            pub range_high: usize,
            /// How much of each of the email's body parts to look at, in characters, an HTML part's
            /// after html2text.
            pub byte_limit: usize,
            /// The most passwords to try from the email.
            pub list_limit: usize,
        }

        impl Default for $name {
            /// ace3's `saq.default.yaml`.
            fn default() -> Self {
                $name {
                    range_low: 4,
                    range_high: $range_high,
                    byte_limit: 1024,
                    list_limit: 5000,
                }
            }
        }

        impl Wordlist for $name {
            fn limits(&self) -> WordlistLimits {
                WordlistLimits {
                    range_low: self.range_low,
                    range_high: self.range_high,
                    byte_limit: self.byte_limit,
                    list_limit: self.list_limit,
                }
            }
        }
    };
}

/// Settings that say how to cut candidates from a body.
pub trait Wordlist {
    fn limits(&self) -> WordlistLimits;
}

wordlist_settings!(
    /// The zip and RAR modules' settings.
    ArchiveSettings,
    10
);
wordlist_settings!(
    /// The PDF module's settings.
    PdfSettings,
    11
);

/// What the carrying email gave a module: ace3's `wordlist_from_email`.
#[derive(Debug)]
pub(crate) enum Carried {
    /// No email carried the file.
    Absent,
    /// An email did, with no text in its body parts.
    NoBody,
    /// The text of its body parts, and the candidates in it in ace3's order.
    Body { text: String, words: Vec<String> },
    /// html2text raised on an HTML part.
    Raised(PyErr),
}

/// The carrying email's body parts and the candidates in them. Call it once the email isn't
/// pending.
pub(crate) fn carried<S: Wordlist>(ctx: &TaskContext<S>) -> Result<Carried, ModuleError> {
    Ok(match ctx.carrying_email() {
        CarryingEmail::Pending | CarryingEmail::Absent => Carried::Absent,
        CarryingEmail::NoBody => Carried::NoBody,
        CarryingEmail::Parts(parts) => {
            match ace_mod_msoffice::words_from_parts(parts, ctx.settings().limits())? {
                Ok(Some((text, words))) => Carried::Body { text, words },
                Ok(None) => Carried::NoBody,
                Err(error) => {
                    // ace3's `except Exception` logs it; an AssertionError has no text, so the
                    // kind is a field of its own
                    tracing::warn!(
                        path = ctx.input_file()?.path.as_str(),
                        error_kind = error.kind.as_str(),
                        error_message = error.message.as_str(),
                        "building the wordlist raised: {}",
                        error.str_or_name()
                    );
                    Carried::Raised(error)
                }
            }
        }
    })
}

/// When a task stops trying candidates.
pub(crate) fn cracking_deadline<S>(ctx: &TaskContext<S>) -> Instant {
    Instant::now() + ctx.time_left().saturating_sub(AFTER_CRACKING)
}

/// The first candidate `opens` takes, in order, until `deadline`: the cracking of one hash.
pub(crate) fn first_that_opens(
    candidates: &[String],
    deadline: Instant,
    opens: impl FnMut(&str) -> bool,
) -> Cracked {
    first_that_opens_until(candidates, || Instant::now() >= deadline, opens)
}

/// `first_that_opens` with the deadline a question, so a test can say when it comes.
pub(crate) fn first_that_opens_until(
    candidates: &[String],
    mut past_deadline: impl FnMut() -> bool,
    mut opens: impl FnMut(&str) -> bool,
) -> Cracked {
    for (tried, candidate) in candidates.iter().enumerate() {
        if past_deadline() {
            return Cracked::DeadlineReached { hashes: 1, tried };
        }
        if opens(candidate) {
            return Cracked::Matched(candidate.clone());
        }
    }
    Cracked::Exhausted
}

/// What ace3 reads as the password from John's `--show` line for a zip or a RAR, whose fields are
/// split at `:`: the password up to its first `:`.
pub(crate) fn as_john_shows(password: &str) -> &str {
    password.split(':').next().unwrap_or_default()
}

pub(crate) fn decrypted_detection() -> Detection {
    Detection {
        signature_uuid: Some(SIGNATURE_UUID.to_owned()),
        ..Detection::new(DETECTION)
    }
}

/// ace3's `generate_summary` for the three, which differ only in their name.
pub(crate) fn summarize(
    name: &str,
    error: Option<&str>,
    password: Option<&str>,
    email: bool,
    email_body: Option<&str>,
    word_list: &[String],
) -> String {
    if let Some(error) = error.filter(|e| !e.is_empty()) {
        return format!("{name}: {error}");
    }
    if let Some(password) = password.filter(|p| !p.is_empty()) {
        return format!("{name}: password {password}");
    }
    if !email {
        return format!("{name}: no associated email detected");
    }
    if email_body.is_none_or(str::is_empty) {
        return format!("{name}: email body cannot be determined");
    }
    if word_list.is_empty() {
        return format!("{name}: word list could not be created from email");
    }
    format!("{name}: password not available")
}

/// What the modules' tests share.
#[cfg(test)]
pub(crate) mod testing {
    use std::time::{Duration, Instant};

    use ace_sdk::Parser;
    use ace_testkit::Harness;

    /// Candidates from string literals.
    pub(crate) fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    /// A deadline no test reaches.
    pub(crate) fn later() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// A harness whose file came in an email with `body` as its one text part. The directory holds
    /// the part, and goes when it drops.
    pub(crate) fn emailed<M: Parser>(body: &str) -> (Harness<M>, tempfile::TempDir) {
        emailed_parts(&[(body.as_bytes(), false)])
    }

    /// A harness whose file came in an email with these body parts, each its text and whether it
    /// is HTML.
    pub(crate) fn emailed_parts<M: Parser>(
        parts: &[(&[u8], bool)],
    ) -> (Harness<M>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("a directory");
        let harness = Harness::<M>::new()
            .expect("a harness")
            .carrying_email(ace_mod_msoffice::testing::email_with(dir.path(), parts));
        (harness, dir)
    }

    /// Checks that `logs` has one WARN that the wordlist raised on the file at `path`, naming an
    /// `AssertionError`, which has no text, by its kind.
    pub(crate) fn assert_wordlist_assertion_logged(logs: &str, path: &str) {
        let records: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("building the wordlist raised"))
            .collect();
        assert_eq!(records.len(), 1, "{logs}");
        assert!(records[0].contains(" WARN "), "{logs}");
        for field in [
            &format!("path=\"{path}\""),
            "error_kind=\"AssertionError\"",
            "error_message=\"\"",
        ] {
            assert!(records[0].contains(field), "no {field} in {}", records[0]);
        }
    }

    /// The lines of `logs` that say the candidates stopped at the deadline.
    pub(crate) fn deadline_records(logs: &str) -> Vec<&str> {
        logs.lines()
            .filter(|line| line.contains("reached the task's deadline"))
            .collect()
    }

    /// Checks that `logs` has one record of the deadline reached, a WARN with these fields.
    pub(crate) fn assert_one_deadline_warning(logs: &str, fields: &[&str]) {
        let records = deadline_records(logs);
        assert_eq!(records.len(), 1, "{logs}");
        assert!(records[0].contains(" WARN "), "{logs}");
        for field in fields {
            assert!(records[0].contains(field), "no {field} in {}", records[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{later, words};

    /// The candidates are checked in order, and the first that opens is the answer.
    #[test]
    fn the_first_candidate_that_opens_is_the_password() {
        let mut checked = Vec::new();
        let cracked = first_that_opens(&words(&["one", "two", "three"]), later(), |candidate| {
            checked.push(candidate.to_owned());
            candidate == "two"
        });
        assert_eq!(cracked, Cracked::Matched("two".to_owned()));
        assert_eq!(checked, ["one", "two"]);
    }

    #[test]
    fn a_list_none_of_opens_is_exhausted() {
        let mut checked = 0;
        let cracked = first_that_opens(&words(&["one", "two", "three"]), later(), |_| {
            checked += 1;
            false
        });
        assert_eq!(cracked, Cracked::Exhausted);
        assert_eq!(checked, 3);
    }

    #[test]
    fn nothing_is_checked_past_the_deadline() {
        let mut checked = 0;
        let cracked = first_that_opens(&words(&["one", "two"]), Instant::now(), |_| {
            checked += 1;
            true
        });
        assert_eq!(
            cracked,
            Cracked::DeadlineReached {
                hashes: 1,
                tried: 0
            }
        );
        assert_eq!(checked, 0);
    }

    /// The deadline is looked at before each candidate, and `tried` counts those checked before
    /// it: here the clock passes the deadline after two looks.
    #[test]
    fn a_deadline_between_candidates_counts_those_tried() {
        let mut looks = 0;
        let mut checked = Vec::new();
        let cracked = first_that_opens_until(
            &words(&["one", "two", "three", "four"]),
            || {
                looks += 1;
                looks > 2
            },
            |candidate| {
                checked.push(candidate.to_owned());
                false
            },
        );
        assert_eq!(
            cracked,
            Cracked::DeadlineReached {
                hashes: 1,
                tried: 2
            }
        );
        assert_eq!(checked, ["one", "two"]);
    }

    #[test]
    fn john_shows_a_password_up_to_its_colon() {
        assert_eq!(as_john_shows("ab:cd1234"), "ab");
        assert_eq!(as_john_shows("Secr3tPw"), "Secr3tPw");
        assert_eq!(as_john_shows(":x"), "");
    }

    #[test]
    fn the_summary_says_what_stopped_it_first() {
        let words = ["pass".to_owned()];
        assert_eq!(
            summarize("Z", Some("e"), Some("p"), true, Some("b"), &words),
            "Z: e"
        );
        assert_eq!(
            summarize("Z", None, Some("p"), true, Some("b"), &words),
            "Z: password p"
        );
        assert_eq!(
            summarize("Z", None, None, false, None, &[]),
            "Z: no associated email detected"
        );
        assert_eq!(
            summarize("Z", None, None, true, Some(""), &[]),
            "Z: email body cannot be determined"
        );
        assert_eq!(
            summarize("Z", None, None, true, Some("b"), &[]),
            "Z: word list could not be created from email"
        );
        assert_eq!(
            summarize("Z", None, None, true, Some("b"), &words),
            "Z: password not available"
        );
    }
}
