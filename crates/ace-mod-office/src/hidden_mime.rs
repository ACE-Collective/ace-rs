//! `hidden_mime`: ace3's `HiddenMIMEAnalyzer` (`saq/modules/file_analysis/mime.py`), with
//! `parse_mime` of `saq/mime_extractor.py`.
//!
//! A file that isn't an email or a packet capture is searched for a `content-type: ... boundary=`
//! line, case-insensitively. From there to the first `--<boundary>--` in the file, or to its end,
//! the bytes are parsed with Python's `BytesParser`, and each message of `walk()` whose decoded
//! payload isn't empty is written to `<file>.mime/extracted-<n>`, `n` counting the files written,
//! `extracted_from` the file.
//!
//! The parser is `ace-mod-oletools`' port of Python's feed parser, with the stock header pattern,
//! raising `RecursionError` where ace3's does.
//!
//! Which files it takes is a type test, `has_mime_boundary`, which the type step makes on every
//! file: `RE_BOUNDARY`'s search of a file no larger than `TypeTest::BOUND`, and true, unread, on
//! any larger one (PLAN.md decision 76), so the core queues the module only on a file with a
//! boundary's header or one past the bound (or one it couldn't type), and the module's own search
//! decides. No mime type or description could stand in: the header is found in octet-stream `.doc`
//! files, PDFs, and text and HTML files. The search stays in `analyze`, which reads the whole file,
//! as ace3 does.
//!
//! Where ace-rs departs: ace3's root takes at most 500 files, the file itself one of them, so this
//! writes at most 499. ace3 names each part by its path on its node,
//! `<root>/files/<file>.mime/extracted-<n>`; this names it by its path in the alert.

use ace_mod_oletools::pyemail::{self, Setup};
use ace_results::types::file_type::FileTypeAnalysis;
use ace_results::types::office::HiddenMimeAnalysis;
use ace_results::{AnalysisType, ObservableKind, ResultEnvelope};
use ace_sdk::takes::{Condition, Takes, Text, TypeFact, TypeTest};
use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, TaskContext};
use regex::bytes::Regex;
use std::sync::LazyLock;

use crate::{DIRECTIVE_ORIGINAL_EMAIL, MAX_FILES, dir_name_fits, extracted_from, item_list};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::parser::<HiddenMimeAnalyzer>();

/// `RE_BOUNDARY`, a bytes pattern with `re.I`: ASCII case and ASCII whitespace.
static RE_BOUNDARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)content-type\s*:.*?boundary\s*?=(\S+)").expect("a valid pattern")
});

/// Python frames under the root `_parsegen` when `parse_mime` parses, as measured in ace3's dump
/// harness at `c55f15a2`: there a part nested 970 multiparts deep parses and one 971 deep raises
/// `RecursionError`, three short of `mhtml`'s, whose parse is three frames nearer the top
/// (`docs/measurements/office-containers.md`). ace3's `5ca91195` added a frame under every module,
/// `AnalysisModule.analyze` calling `_analyze`; before it 971 parsed.
const ROOT_DEPTH: usize = 23;

pub struct HiddenMimeAnalyzer;

/// Whether the module may find a boundary's header: false only for a file no larger than
/// `TypeTest::BOUND` that `RE_BOUNDARY` doesn't match, where `mime_bytes` finds none and the module
/// declines. A larger file is true unread, since its header may lie past the bound, where ace3's
/// search of the whole file reaches (PLAN.md decision 76).
pub fn has_mime_boundary(data: &[u8]) -> bool {
    data.len() > TypeTest::BOUND || RE_BOUNDARY.is_match(data)
}

/// `has_mime_boundary` as a type test, for `hidden_mime`.
pub static HAS_MIME_BOUNDARY: TypeTest = TypeTest {
    name: "has_mime_boundary",
    test: has_mime_boundary,
};

/// What `parse_mime` hands the parser: from the boundary's header to the end marker, or to the
/// end of the file. `None` when there is no such header.
pub fn mime_bytes(data: &[u8]) -> Option<&[u8]> {
    let found = RE_BOUNDARY.captures(data)?;
    let whole = found.get(0).expect("the match");
    let mut boundary = found.get(1).expect("a group").as_bytes();
    if boundary.starts_with(b"\"") && boundary.ends_with(b"\"") {
        boundary = if boundary.len() >= 2 {
            &boundary[1..boundary.len() - 1]
        } else {
            b""
        };
    }
    let mut end_marker = b"--".to_vec();
    end_marker.extend_from_slice(boundary);
    end_marker.extend_from_slice(b"--");
    Some(match memchr::memmem::find(data, &end_marker) {
        // a slice that ends before it starts is empty
        Some(at) => data
            .get(whole.start()..at + end_marker.len())
            .unwrap_or(&[]),
        None => &data[whole.start()..],
    })
}

/// The decoded payloads `parse_mime` writes, in order, or what Python raised parsing.
pub fn parts(data: &[u8]) -> Option<Result<Vec<Vec<u8>>, String>> {
    let mime = mime_bytes(data)?;
    Some(
        pyemail::walk_payloads(
            mime,
            Setup {
                strict_headers: true,
                root_depth: ROOT_DEPTH,
            },
        )
        .map(|parts| {
            parts
                .into_iter()
                .filter_map(|part| part.payload.filter(|p| !p.is_empty()))
                .collect()
        })
        .map_err(|e| e.to_string()),
    )
}

impl Module for HiddenMimeAnalyzer {
    const NAME: &'static str = HiddenMimeAnalysis::MODULE;
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const DEPENDS_ON: &'static [&'static str] = &[FileTypeAnalysis::MODULE];
    type Output = HiddenMimeAnalysis;
    type Settings = ();
    const TYPE_TESTS: &'static [&'static TypeTest] =
        &[&ace_mod_files::checks::IS_PCAP_FILE, &HAS_MIME_BOUNDARY];

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(HiddenMimeAnalyzer)
    }

    fn takes(_: &()) -> Takes {
        let file_type = FileTypeAnalysis::MODULE;
        Takes::everything()
            .and(Condition::not_empty(), "an empty file")
            .and(
                Condition::Any(vec![
                    Condition::directive(DIRECTIVE_ORIGINAL_EMAIL),
                    Condition::Name(Text::equals("email.rfc822")),
                ])
                .negated(),
                "an email",
            )
            // ace3 goes on without file_type's result
            .and(
                Condition::Any(vec![
                    Condition::result_text(file_type, "mime", Text::equals("message/rfc822")),
                    Condition::result_true(file_type, "is_email_file"),
                ])
                .negated(),
                "an email",
            )
            // ace3's `is_pcap_file`, from the file's type (PLAN.md decision 25)
            .and(
                Condition::type_fact(TypeFact::test(&ace_mod_files::checks::IS_PCAP_FILE))
                    .negated(),
                "a packet capture",
            )
            // `RE_BOUNDARY`'s search of a file within the type test's bound (PLAN.md decision 76)
            .and(
                Condition::type_fact(TypeFact::test(&HAS_MIME_BOUNDARY)),
                "no MIME boundary header",
            )
    }
}

impl Parser for HiddenMimeAnalyzer {
    fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<HiddenMimeAnalysis>, ModuleError> {
        let file = ctx.input_file()?;
        let data = std::fs::read(&file.local_path)?;
        let payloads = match parts(&data) {
            None => return Ok(Outcome::Skipped("no MIME boundary".to_owned())),
            Some(Err(error)) => return Ok(Outcome::Skipped(format!("unable to parse: {error}"))),
            Some(Ok(payloads)) if payloads.is_empty() => {
                return Ok(Outcome::Skipped("no MIME parts".to_owned()));
            }
            Some(Ok(payloads)) => payloads,
        };
        // os.makedirs fails on a name the file system can't hold, which raises out of ace3's module
        if !dir_name_fits(file, ".mime") {
            return Ok(Outcome::Skipped(
                "the extraction directory's name is too long".to_owned(),
            ));
        }
        let mut analysis = HiddenMimeAnalysis::default();
        let mut files = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            if index >= MAX_FILES {
                break;
            }
            ctx.check_cancelled()?;
            let path = format!("{}.mime/extracted-{index}", file.path);
            let mut new_file = ctx.write_file(&path, payload, None)?;
            new_file.relationships.push(extracted_from(file));
            analysis.extracted_files.push(path);
            files.push(new_file);
        }
        let summary = format!(
            "Hidden MIME Analysis: extracted {}",
            item_list(&analysis.extracted_files)
        );
        let mut result = ResultEnvelope::new(analysis);
        result.summary = Some(summary);
        result.files = files;
        Ok(Outcome::Done(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mime_starts_at_the_boundary_header_and_ends_at_its_marker() {
        let data = b"junk\ncOnTeNt-TyPe : multipart/mixed; boundary=\"b\"\n\n--b\n\nx\n--b--\ntail";
        let mime = mime_bytes(data).unwrap();
        assert!(mime.starts_with(b"cOnTeNt-TyPe"));
        assert!(mime.ends_with(b"--b--"));
        assert_eq!(
            mime_bytes(b"content-type: a boundary=x\n").unwrap(),
            b"content-type: a boundary=x\n"
        );
        assert!(mime_bytes(b"content-type: a\nboundary=x").is_none());
        // the end marker before the header leaves nothing
        assert_eq!(
            mime_bytes(b"--x--\ncontent-type: a boundary=x").unwrap(),
            b""
        );
    }

    /// `nested_<n>.txt` of the dumps: multiparts nested `n` deep around one text part.
    fn nested(n: usize) -> Vec<u8> {
        let mut out = String::from("junk\nContent-Type: multipart/mixed; boundary=\"b0\"\n\n");
        for i in 0..n {
            out.push_str(&format!(
                "--b{i}\nContent-Type: multipart/mixed; boundary=\"b{}\"\n\n",
                i + 1
            ));
        }
        out.push_str(&format!("--b{n}\nContent-Type: text/plain\n\ndeep part\n"));
        for i in (0..=n).rev() {
            out.push_str(&format!("--b{i}--\n"));
        }
        out.into_bytes()
    }

    fn repo() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn sha256(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// `header` ending at byte `end` of the file, after zeros.
    fn ending_at(end: usize, header: &[u8]) -> Vec<u8> {
        let mut data = vec![0; end - header.len()];
        data.extend(header);
        data
    }

    /// True on every file ace3's trees give a hidden_mime result: an `application/octet-stream`
    /// `.doc`, a PDF, `text/plain` and `text/html` files and two emails' parts among them, found by
    /// their sha256 among the sample set's files and the parts of its emails.
    #[test]
    fn the_test_holds_on_every_file_with_a_result() {
        let trees = repo().join("tools/ace3/trees/reference");
        let mut wanted = std::collections::BTreeMap::new();
        for tree in ace_testkit::files_under(&trees)
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
        {
            let tree_json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&tree).unwrap()).unwrap();
            let Some(observables) = tree_json["observables"].as_object() else {
                continue;
            };
            for (key, observable) in observables {
                if !observable["results"]["hidden_mime"]["details"].is_null() {
                    let sha = key.strip_prefix("file:").expect("a file").to_owned();
                    wanted.insert(sha, tree.strip_prefix(&trees).unwrap().to_owned());
                }
            }
        }
        assert!(wanted.len() >= 9, "{wanted:?}");
        let mut found = std::collections::BTreeSet::new();
        for path in ace_testkit::sample_and_fixture_files() {
            let data = std::fs::read(&path).unwrap();
            let mut candidates = vec![data.clone()];
            let name = path.to_string_lossy();
            if name.ends_with(".rfc822") || name.ends_with(".eml") {
                let walked = pyemail::walk_payloads(
                    &data,
                    Setup {
                        strict_headers: true,
                        root_depth: ROOT_DEPTH,
                    },
                )
                .unwrap();
                candidates.extend(walked.into_iter().filter_map(|part| part.payload));
            }
            for bytes in candidates {
                let sha = sha256(&bytes);
                if wanted.contains_key(&sha) {
                    assert!(has_mime_boundary(&bytes), "{} ({sha})", path.display());
                    found.insert(sha);
                }
            }
        }
        for (sha, tree) in &wanted {
            // a local tree's sample is git-ignored, and another clone may lack it
            if !found.contains(sha) && tree.starts_with("local") {
                eprintln!(
                    "skipped {sha} of {}: its local sample is missing",
                    tree.display()
                );
                continue;
            }
            assert!(found.contains(sha), "{sha} of {} not found", tree.display());
        }
    }

    /// The issue's point: where the test is false, `analyze` finds no boundary and declines. Over
    /// every file of the sample set and the fixtures, none longer than the bound.
    #[test]
    fn the_module_declines_where_the_test_is_false() {
        let files = ace_testkit::sample_and_fixture_files();
        assert!(files.len() > 500, "{} files", files.len());
        let mut declined = 0;
        for path in &files {
            let data = std::fs::read(path).unwrap();
            assert!(data.len() <= TypeTest::BOUND, "{}", path.display());
            if !has_mime_boundary(&data) {
                declined += 1;
                assert!(parts(&data).is_none(), "{}", path.display());
            }
        }
        assert!(declined > 400, "{declined} files without a boundary");
    }

    /// The test searches a file of up to `TypeTest::BOUND` bytes and takes every larger one, so a
    /// header past the bound, which `analyze`'s search of the whole file finds, as ace3's does, is
    /// never declined.
    #[test]
    fn the_test_takes_every_file_past_the_bound() {
        let header = b"Content-Type: multipart/mixed; boundary=b";
        let inside = ending_at(TypeTest::BOUND, header);
        assert!(has_mime_boundary(&inside));
        assert!(!has_mime_boundary(&vec![0; TypeTest::BOUND]));
        // one byte more is past the bound: taken unread, and the module finds the header
        let past = ending_at(TypeTest::BOUND + 1, header);
        assert!(has_mime_boundary(&past));
        assert!(mime_bytes(&past).is_some());
        assert!(has_mime_boundary(&vec![0; TypeTest::BOUND + 1]));
        // the header holds wherever it starts, as `RE_BOUNDARY`'s search does
        assert!(has_mime_boundary(
            b"x\x00\xffCONTENT-TYPE\n :\tboundary \n=\"b\""
        ));
        assert!(!has_mime_boundary(b"content-type: a\nboundary=x"));
        assert!(!has_mime_boundary(b"content-type: a; boundary= "));
        assert!(!has_mime_boundary(b""));
    }

    /// With the type step's answer the core queues the module only on a file with a boundary's
    /// header; a file with no type, after a failed type step, gets `analyze`'s own search.
    #[test]
    fn only_a_file_with_a_boundary_header_is_taken() {
        let typed = ace_testkit::Harness::<HiddenMimeAnalyzer>::new()
            .unwrap()
            .with_typer(ace_mod_files::file_type::type_of);
        let untyped = ace_testkit::Harness::<HiddenMimeAnalyzer>::new().unwrap();
        let hidden =
            b"junk\nContent-Type: multipart/mixed; boundary=\"b\"\n\n--b\n\nhidden\n--b--\n";
        // its header starts past the bound, where ace3's search of the whole file finds it
        let late = ending_at(TypeTest::BOUND + hidden.len() + 100, hidden);
        for harness in [&typed, &untyped] {
            let run = harness
                .run_parser(harness.file_bytes("late.txt", &late, &[]).unwrap())
                .unwrap();
            assert!(matches!(run, Outcome::Done(_)), "{run:?}");
            for name in [
                "ace-rs/office/hidden_mime.bin",
                "ace3/pdf/718148a5712c1fec7b50acc89eee2aa0",
            ] {
                let run = harness.run_parser(harness.sample(name).unwrap()).unwrap();
                assert!(matches!(run, Outcome::Done(_)), "{name}: {run:?}");
            }
            let run = harness
                .run_parser(harness.file_bytes("hidden.txt", hidden, &[]).unwrap())
                .unwrap();
            assert!(matches!(run, Outcome::Done(_)), "{run:?}");
        }
        for (name, bytes) in [
            ("text.txt", b"hello\n".as_slice()),
            ("binary", b"MZ\x90\x00\x03\x00\xff\xfe".as_slice()),
            (
                "type.txt",
                b"Content-Type: text/plain\n\nno boundary\n".as_slice(),
            ),
        ] {
            let typed_run = typed
                .run_parser(typed.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(typed_run, Outcome::Skipped(ref why) if why == "no MIME boundary header"),
                "{name}: {typed_run:?}"
            );
            let untyped_run = untyped
                .run_parser(untyped.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(untyped_run, Outcome::Skipped(ref why) if why == "no MIME boundary"),
                "{name}: {untyped_run:?}"
            );
        }
    }

    /// The timing PLAN.md decisions 75 and 76 record, which only a release build measures fairly:
    /// `docker compose exec -T dev cargo test --release --locked -p ace-mod-office --lib
    /// hidden_mime::tests::time_the_type_test -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_the_type_test() {
        // a larger file is taken unread, so the most the test searches is a file of the bound
        ace_testkit::time_type_test(
            &HAS_MIME_BOUNDARY,
            ace_mod_files::file_type::type_of,
            TypeTest::BOUND,
        );
    }

    #[test]
    fn recursion_errors_come_where_ace3_s_do() {
        assert_eq!(parts(&nested(970)), Some(Ok(vec![b"deep part".to_vec()])));
        assert!(matches!(parts(&nested(971)), Some(Err(_))));
    }
}
