//! Python behaviour that ported code needs, as ace3's image runs it: Python 3.14.10 with
//! unicodedata 16.0.0, idna 3.20, validators 0.36.0 and tld 0.13.2.
//!
//! Each module ports one Python module or package, line by line, quirks and error paths included,
//! because a port's output is compared with ace3's byte for byte:
//!
//! - [`pystr`] is `str` methods (`isspace`, `strip`, `splitlines`, `lower`, ...) and `bytes.decode`.
//! - [`unicodedata`] is `category`, `bidirectional`, `combining` and `normalize`, for Unicode 16.0
//!   and for `ucd_3_2_0`.
//! - [`parse`] is `urllib.parse`.
//! - [`email_utils`] is `email.utils.parseaddr` and `getaddresses`.
//! - [`html`] is `html.escape` and `html.unescape`, with `html.entities`.
//! - [`base64`] is `b64decode` and `urlsafe_b64decode`.
//! - [`ipaddress`] is `ip_address`, `IPv4Address` and `IPv6Address`.
//! - [`json`] is `json.loads`.
//! - [`escape`] is `bytes.decode('unicode_escape', 'replace')`.
//! - [`csv`] is `csv.reader` over `io.StringIO`.
//! - [`codecs_idna`] is the `idna` codec (IDNA 2003, nameprep, punycode).
//! - [`idna`] is the idna package's `encode` and `decode` (IDNA 2008).
//! - [`validators`] is `url`, `email` and `domain`.
//! - [`tld`] is `get_tld`, with the list the package bundles.
//! - [`re`] is `re`'s pattern syntax where Rust's `regex` reads it differently.
//!
//! Where Python raises, a function returns a [`PyErr`] naming the exception's class, so a caller can
//! catch what Python's caller catches and let the rest propagate.
//!
//! The Unicode tables in `src/tables` are generated from that Python by the scripts in `tables/`,
//! run in ace3's dev container (`tables/run`). The tests compare each function with Python on case
//! files the scripts in `tables/` also write (`tables/cases`). The committed ones in `tests/data`
//! are samples: every hand-written case, the generated cases that cover each outcome and exception,
//! and some random ones. `ACE_PYCOMPAT_FULL=1 tables/cases` writes the full sets, thousands of
//! cases each, to `tests/full` (git-ignored), and `ACE_PYCOMPAT_CASES=tests/full`
//! in the dev container makes `cargo test -p ace-pycompat` use them. `src/tld/effective_tld_names.dat.txt` is the
//! Public Suffix List as tld 0.13.2 bundles it, byte for byte; it is under the Mozilla Public
//! License 2.0 (<https://mozilla.org/MPL/2.0/>).

pub mod base64;
pub mod codecs_idna;
pub mod csv;
pub mod email_utils;
pub mod escape;
pub mod fnmatch;
pub mod html;
pub mod idna;
pub mod ipaddress;
pub mod json;
pub mod parse;
pub mod pystr;
pub mod re;
pub mod repr;
pub mod tld;
pub mod unicodedata;
pub mod validators;

mod tables;

#[cfg(test)]
mod testdata;

use std::fmt;

/// A Python exception: its class, as `type(e).__module__` and `type(e).__name__`, and `str(e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyErr {
    /// The class's module, such as `builtins`, `binascii` or `idna.core`.
    pub module: &'static str,
    /// The class's name, such as `ValueError`.
    pub kind: &'static str,
    /// `str(e)`.
    pub message: String,
}

impl PyErr {
    /// An exception of class `module.kind`.
    pub fn new(module: &'static str, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            module,
            kind,
            message: message.into(),
        }
    }

    /// A built-in exception, such as `ValueError`.
    pub fn builtin(kind: &'static str, message: impl Into<String>) -> Self {
        Self::new("builtins", kind, message)
    }

    /// `ValueError(message)`.
    pub fn value_error(message: impl Into<String>) -> Self {
        Self::builtin("ValueError", message)
    }

    /// Whether `except module.kind` catches this exception, by the classes' hierarchy in Python.
    /// `is_instance("builtins", "ValueError")` holds for a `UnicodeError` or a `binascii.Error`.
    pub fn is_instance(&self, module: &str, kind: &str) -> bool {
        let mut class = Some((self.module, self.kind));
        while let Some((m, k)) = class {
            if m == module && k == kind {
                return true;
            }
            class = parent(m, k);
        }
        false
    }

    /// Python's `str(e) or type(e).__name__`, which ace3's modules write as the reason of a failed
    /// analysis (`Analysis.error`), since an exception's text can be empty and a reason can't.
    pub fn str_or_name(&self) -> String {
        if self.message.is_empty() {
            self.kind.to_owned()
        } else {
            self.message.clone()
        }
    }

    /// `f"{type(e).__name__}: {e}"`: what ace3's engine marks an analysis with when its module
    /// raised after creating it (`AnalysisExecutor._record_module_exception`). ace3 goes on with
    /// ` (crash_id <id>)`, its crash report's id, which is a fact about the run.
    pub fn as_engine_marks(&self) -> String {
        format!("{}: {}", self.kind, self.message)
    }

    /// The class's name as a traceback prints it: `ValueError`, or `binascii.Error`.
    pub fn qualified_name(&self) -> String {
        if self.module == "builtins" {
            self.kind.to_owned()
        } else {
            format!("{}.{}", self.module, self.kind)
        }
    }
}

impl fmt::Display for PyErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            f.write_str(&self.qualified_name())
        } else {
            write!(f, "{}: {}", self.qualified_name(), self.message)
        }
    }
}

impl std::error::Error for PyErr {}

/// The base class of each exception class ace-rs raises: Python's own, and those of the libraries
/// ace3's modules call (oletools, olefile, msoffcrypto, zipfile and others), each checked against
/// `type.__mro__` in ace3's image. A class not listed here derives from `Exception`.
fn parent(module: &str, kind: &str) -> Option<(&'static str, &'static str)> {
    Some(match (module, kind) {
        ("builtins", "BaseException") => return None,
        ("builtins", "Exception") => ("builtins", "BaseException"),
        (
            "builtins",
            "ValueError" | "ArithmeticError" | "RuntimeError" | "TypeError" | "OSError"
            | "LookupError" | "AttributeError" | "AssertionError" | "EOFError" | "MemoryError"
            | "SyntaxError",
        ) => ("builtins", "Exception"),
        ("builtins", "UnicodeError") => ("builtins", "ValueError"),
        ("builtins", "UnicodeEncodeError" | "UnicodeDecodeError") => ("builtins", "UnicodeError"),
        ("builtins", "OverflowError" | "ZeroDivisionError") => ("builtins", "ArithmeticError"),
        ("builtins", "RecursionError" | "NotImplementedError") => ("builtins", "RuntimeError"),
        ("builtins", "IndexError" | "KeyError") => ("builtins", "LookupError"),
        (
            "builtins",
            "FileNotFoundError" | "IsADirectoryError" | "PermissionError" | "BlockingIOError"
            | "TimeoutError",
        ) => ("builtins", "OSError"),
        ("binascii", "Error") => ("builtins", "ValueError"),
        ("_csv", "Error") => ("builtins", "Exception"),
        ("json.decoder", "JSONDecodeError") => ("builtins", "ValueError"),
        ("ipaddress", "AddressValueError" | "NetmaskValueError") => ("builtins", "ValueError"),
        ("idna.core", "IDNAError") => ("builtins", "UnicodeError"),
        ("idna.core", "IDNABidiError" | "InvalidCodepoint" | "InvalidCodepointContext") => {
            ("idna.core", "IDNAError")
        }
        ("tld.exceptions", "TldBadUrl" | "TldDomainNotFound") => ("builtins", "ValueError"),
        ("olefile.olefile", "OleFileError") => ("builtins", "OSError"),
        ("olefile.olefile", "NotOleFileError") => ("olefile.olefile", "OleFileError"),
        ("oletools.olevba", "FileOpenError" | "UnexpectedDataError") => {
            ("oletools.olevba", "OlevbaBaseException")
        }
        ("msoffcrypto.exceptions", "InvalidKeyError") => {
            ("msoffcrypto.exceptions", "DecryptionError")
        }
        ("defusedxml.common", "EntitiesForbidden") => ("defusedxml.common", "DefusedXmlException"),
        ("defusedxml.common", "DefusedXmlException") => ("builtins", "ValueError"),
        ("xml.etree.ElementTree", "ParseError") => ("builtins", "SyntaxError"),
        ("xml.sax._exceptions", "SAXParseException") => ("xml.sax._exceptions", "SAXException"),
        _ => ("builtins", "Exception"),
    })
}

#[cfg(test)]
mod tests {
    use super::PyErr;

    #[test]
    fn the_hierarchy_is_pythons() {
        let e = PyErr::new("idna.core", "InvalidCodepoint", "x");
        assert!(e.is_instance("idna.core", "IDNAError"));
        assert!(e.is_instance("builtins", "UnicodeError"));
        assert!(e.is_instance("builtins", "ValueError"));
        assert!(!e.is_instance("builtins", "UnicodeEncodeError"));
        let e = PyErr::builtin("OverflowError", "x");
        assert!(!e.is_instance("builtins", "ValueError"));
        assert!(e.is_instance("builtins", "Exception"));
        let e = PyErr::new("binascii", "Error", "Incorrect padding");
        assert!(e.is_instance("builtins", "ValueError"));
        assert_eq!(e.to_string(), "binascii.Error: Incorrect padding");
        assert!(!PyErr::new("_csv", "Error", "x").is_instance("builtins", "ValueError"));
    }

    #[test]
    fn an_exception_without_text_displays_as_its_class() {
        assert_eq!(
            PyErr::builtin("AssertionError", "").to_string(),
            "AssertionError"
        );
        assert_eq!(PyErr::builtin("MemoryError", "").to_string(), "MemoryError");
        assert_eq!(
            PyErr::new("zipfile", "BadZipFile", "x").to_string(),
            "zipfile.BadZipFile: x"
        );
    }

    /// Python's builtin hierarchy, as `type.__mro__` gives it in ace3's image.
    #[test]
    fn the_builtin_hierarchy_is_pythons() {
        let cases: &[(&str, &[&str])] = &[
            ("ValueError", &["Exception"]),
            (
                "UnicodeDecodeError",
                &["UnicodeError", "ValueError", "Exception"],
            ),
            (
                "UnicodeEncodeError",
                &["UnicodeError", "ValueError", "Exception"],
            ),
            ("OverflowError", &["ArithmeticError", "Exception"]),
            ("ZeroDivisionError", &["ArithmeticError", "Exception"]),
            ("RecursionError", &["RuntimeError", "Exception"]),
            ("NotImplementedError", &["RuntimeError", "Exception"]),
            ("IndexError", &["LookupError", "Exception"]),
            ("KeyError", &["LookupError", "Exception"]),
            ("FileNotFoundError", &["OSError", "Exception"]),
            ("IsADirectoryError", &["OSError", "Exception"]),
            ("PermissionError", &["OSError", "Exception"]),
            ("BlockingIOError", &["OSError", "Exception"]),
            ("TimeoutError", &["OSError", "Exception"]),
            ("TypeError", &["Exception"]),
            ("AttributeError", &["Exception"]),
            ("AssertionError", &["Exception"]),
            ("EOFError", &["Exception"]),
            ("MemoryError", &["Exception"]),
            ("SyntaxError", &["Exception"]),
            ("LookupError", &["Exception"]),
        ];
        let all = [
            "ValueError",
            "UnicodeError",
            "ArithmeticError",
            "RuntimeError",
            "LookupError",
            "OSError",
            "Exception",
            "BaseException",
        ];
        for (kind, ancestors) in cases {
            let e = PyErr::builtin(kind, "");
            for class in all {
                let expected =
                    class == *kind || class == "BaseException" || ancestors.contains(&class);
                assert_eq!(
                    e.is_instance("builtins", class),
                    expected,
                    "{kind} under {class}"
                );
            }
        }
    }
}
