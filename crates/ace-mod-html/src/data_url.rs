//! `html_data_url_extraction`: ace3's `HTMLDataURLAnalyzer` (`saq/modules/file_analysis/html.py`).
//!
//! Any file, whatever its type: each `data:<type>;base64,<data>` in its first `max_bytes` that
//! decodes is written to `<file>_embed_<n>.<ext>`, the extension `etc/mime.types` gives the type
//! (`bin` when it gives none), `extracted_from` the file, kept from this module and OCR, and tagged
//! `type=document.html.embedded`. `n` counts the URLs that decoded.
//!
//! Which files it takes is a type test, `data_url_possible`, which the type step makes on every
//! file, so the core queues the module only where a data URL may be found: a file whose first
//! `TypeTest::BOUND` bytes match `RE_HTML_EMBED`, or a larger one, which the test doesn't search
//! (or one it couldn't type, which `analyze` searches as before). No mime type or description could
//! stand in, since ace3 searches a file of any type. `max_bytes` (100 MiB by default, as ace3's)
//! can't be part of a fact, and a test true on every file past the bound holds whatever it is set
//! to, so the module declines nothing ace3 would analyze (PLAN.md decision 76). The search and the
//! decode stay in `analyze`.
//!
//! Where ace-rs departs: ace3's root takes at most 500 files, which ace-rs's core doesn't, so this
//! writes at most 500 and stops there, as ace3 would when nothing else in the root had any.

use std::sync::LazyLock;

use ace_results::FileRole;
use ace_results::types::html::HtmlDataUrlAnalysis;
use ace_results::{
    AnalysisType, ObservableKind, ObservableRef, Relationship, RelationshipKind, ResultEnvelope,
};
use ace_sdk::takes::{Condition, Takes, TypeFact, TypeTest};
use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, TaskContext};
use regex::bytes::Regex;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::MAX_FILES;
use crate::py::{NAME_MAX_BYTES, mime_extension};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::parser::<HtmlDataUrlAnalyzer>();

/// `RE_HTML_EMBED`. Compiling it takes most of a task's time on a file with no data URL, and each
/// task is a process of its own, so it is compiled only for a file that `may_hold_a_data_url`.
static RE_HTML_EMBED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)data:([^/]+/[^;]+);base64,([-A-Za-z0-9+/=]+)").expect("the pattern compiles")
});

/// Whether `RE_HTML_EMBED` can match: every match starts with `data:`.
fn may_hold_a_data_url(data: &[u8]) -> bool {
    memchr::memmem::find(data, b"data:").is_some()
}

/// Whether the module may find a data URL in the file, whatever its `max_bytes`: false only for a
/// file no larger than `TypeTest::BOUND` that `RE_HTML_EMBED` doesn't match. A larger file is true
/// unread, since its data URL may lie past the bound, where ace3's search, to `max_bytes`, reaches.
pub fn data_url_possible(data: &[u8]) -> bool {
    if data.len() > TypeTest::BOUND {
        return true;
    }
    may_hold_a_data_url(data) && RE_HTML_EMBED.is_match(data)
}

/// `data_url_possible` as a type test, for `html_data_url_extraction`.
pub static DATA_URL_POSSIBLE: TypeTest = TypeTest {
    name: "data_url_possible",
    test: data_url_possible,
};

/// Why a file with no data URL that decodes is skipped.
const NONE_DECODED: &str = "no data URL decoded";

/// ace3's OCR module, which the extracted files are kept from.
const OCR: &str = "ocr";

/// ace3's `analysis_module_html_data_url_extraction` settings.
#[derive(Debug, Clone, PartialEq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DataUrlSettings {
    /// How much of the file is read, in bytes. The type test that decides which files the module
    /// gets (`data_url_possible`) doesn't read it: it searches a file of up to 2 MiB + 64 bytes
    /// whole and takes every larger one, so any value is honoured.
    pub max_bytes: u64,
}

impl Default for DataUrlSettings {
    fn default() -> Self {
        DataUrlSettings {
            max_bytes: 104_857_600,
        }
    }
}

pub struct HtmlDataUrlAnalyzer;

impl Module for HtmlDataUrlAnalyzer {
    const NAME: &'static str = HtmlDataUrlAnalysis::MODULE;
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    type Output = HtmlDataUrlAnalysis;
    type Settings = DataUrlSettings;
    const TYPE_TESTS: &'static [&'static TypeTest] = &[&DATA_URL_POSSIBLE];

    fn init(_: &DataUrlSettings) -> Result<Self, ModuleError> {
        Ok(HtmlDataUrlAnalyzer)
    }

    fn takes(_: &DataUrlSettings) -> Takes {
        Takes::everything()
            .and(Condition::not_empty(), "an empty file")
            // `RE_HTML_EMBED`'s search, to the type test's bound (PLAN.md decision 76)
            .and(
                Condition::type_fact(TypeFact::test(&DATA_URL_POSSIBLE)),
                "no data URL",
            )
    }
}

impl Parser for HtmlDataUrlAnalyzer {
    fn analyze(
        &self,
        ctx: &TaskContext<DataUrlSettings>,
    ) -> Result<Outcome<HtmlDataUrlAnalysis>, ModuleError> {
        let file = ctx.input_file()?;
        let limit = ctx.settings().max_bytes.min(file.size);
        let mut data = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(std::fs::File::open(&file.local_path)?, limit),
            &mut data,
        )?;
        if !may_hold_a_data_url(&data) {
            return Ok(Outcome::Skipped(NONE_DECODED.to_owned()));
        }
        let source = ObservableRef::new(ObservableKind::File, file.sha256.to_hex());
        let mut analysis: Option<HtmlDataUrlAnalysis> = None;
        let mut files = Vec::new();
        let mut count = 0usize;
        let mut raised = None;
        for found in RE_HTML_EMBED.captures_iter(&data) {
            ctx.check_cancelled()?;
            let (mime_type, encoded) = (&found[1], &found[2]);
            let Ok(decoded) = ace_pycompat::base64::b64decode_bytes(encoded) else {
                continue;
            };
            let ext = mime_extension(&String::from_utf8_lossy(mime_type));
            let name = format!("{}_embed_{count}.{ext}", file.name());
            // open() raises out of ace3's module on a name the file system can't hold, which
            // leaves the analysis as it was, and ace3's engine marks it failed with the exception
            if name.len() > NAME_MAX_BYTES {
                raised = Some(format!(
                    "OSError: [Errno 36] File name too long: '{}_embed_{count}.{ext}'",
                    file.path
                ));
                break;
            }
            // ace3's root takes no more files, and nothing more comes of this one
            if files.len() >= MAX_FILES {
                break;
            }
            let path = match file.path.as_str().rsplit_once('/') {
                Some((dir, _)) => format!("{dir}/{name}"),
                None => name,
            };
            let mut new_file = ctx.write_file(&path, &decoded, FileRole::DOCUMENT_HTML_EMBEDDED)?;
            new_file.relationships.push(Relationship::new(
                RelationshipKind::ExtractedFrom,
                source.clone(),
            ));
            new_file
                .exclude_modules
                .extend([HtmlDataUrlAnalyzer::NAME.to_owned(), OCR.to_owned()]);
            files.push(new_file);
            analysis.get_or_insert_default().count += 1;
            count += 1;
        }
        let Some(analysis) = analysis else {
            return Ok(Outcome::Skipped(NONE_DECODED.to_owned()));
        };
        let summary = (analysis.count > 0).then(|| {
            format!(
                "HTML Data URL Analysis: Extracted {} Data URLs",
                analysis.count
            )
        });
        let mut result = ResultEnvelope::new(analysis);
        result.summary = summary;
        // only an analysis that exists is marked: one that raised on its first file left none
        result.error = raised;
        result.files = files;
        Ok(Outcome::Done(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pattern_finds_what_python_s_does() {
        let found: Vec<(Vec<u8>, Vec<u8>)> = RE_HTML_EMBED
            .captures_iter(b"<img src=\"data:image/png;base64,iVBO=\"> data:a\nb/c d;base64,-x_y data:x;base64,y")
            .map(|c| (c[1].to_vec(), c[2].to_vec()))
            .collect();
        assert_eq!(
            found,
            vec![
                (b"image/png".to_vec(), b"iVBO=".to_vec()),
                (b"a\nb/c d".to_vec(), b"-x".to_vec()),
            ]
        );
    }

    /// Inputs made of the pattern's own pieces, so many come close to a data URL and some are one.
    fn generated(count: usize) -> Vec<Vec<u8>> {
        const PIECES: [&[u8]; 18] = [
            b"data:",
            b"dat",
            b"a:",
            b"image",
            b"/",
            b"png",
            b";",
            b"base64,",
            b"iVBO",
            b"=",
            b"+-",
            b"\n",
            b" ",
            b"\xff\xfe",
            b"DATA:",
            b"<img src=\"",
            b"data:image/png;base64,",
            b"data:a/b;base64,",
        ];
        let mut state = 0u64;
        // splitmix64
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        (0..count)
            .map(|_| {
                let mut input = Vec::new();
                for _ in 0..next() % 24 {
                    input.extend_from_slice(PIECES[(next() % PIECES.len() as u64) as usize]);
                }
                input
            })
            .collect()
    }

    fn sha256(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// `tail` ending at byte `end` of the file, after spaces.
    fn ending_at(end: usize, tail: &[u8]) -> Vec<u8> {
        let mut data = vec![b' '; end - tail.len()];
        data.extend(tail);
        data
    }

    const DATA_URL: &[u8] = b"<img src=\"data:image/png;base64,aGk=\">";

    /// The files the email module writes from `email`: its parts, its headers and the combined file.
    fn email_outputs(email: &[u8]) -> Vec<Vec<u8>> {
        let harness = ace_testkit::Harness::<ace_mod_email::EmailAnalyzer>::new()
            .unwrap()
            .dependency_result(
                "file_type",
                ace_testkit::file_type_details("RFC 822 mail, ASCII text", "message/rfc822"),
            );
        let observable = harness.file_bytes("email.rfc822", email, &[]).unwrap();
        match harness.run_parser(observable).unwrap() {
            Outcome::Done(result) => result
                .files
                .iter()
                .map(|file| harness.read_output(file).unwrap())
                .collect(),
            _ => Vec::new(),
        }
    }

    /// True on every file ace3's trees give an html_data_url_extraction result, found by its
    /// sha256 among the sample set's files and the files the email module writes from its emails:
    /// an HTML page, an email's HTML body, and the combined file the email module wrote.
    #[test]
    fn the_test_holds_on_every_file_with_a_result() {
        let trees = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/ace3/trees/reference");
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
                if !observable["results"]["html_data_url_extraction"]["details"].is_null() {
                    let sha = key.strip_prefix("file:").expect("a file").to_owned();
                    wanted.insert(sha, tree.strip_prefix(&trees).unwrap().to_owned());
                }
            }
        }
        assert!(wanted.len() >= 3, "{wanted:?}");
        let mut found = std::collections::BTreeSet::new();
        for path in ace_testkit::sample_and_fixture_files() {
            let data = std::fs::read(&path).unwrap();
            let mut candidates = vec![data.clone()];
            let name = path.to_string_lossy();
            if name.ends_with(".rfc822") || name.ends_with(".eml") {
                candidates.extend(email_outputs(&data));
            }
            for bytes in candidates {
                let sha = sha256(&bytes);
                if wanted.contains_key(&sha) {
                    assert!(data_url_possible(&bytes), "{} ({sha})", path.display());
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

    /// The issue's point: where the test is false, `RE_HTML_EMBED` finds nothing in the first
    /// `max_bytes` (ace3's default, 100 MiB), so `analyze` declines. Over every file of the sample
    /// set and the fixtures.
    #[test]
    fn the_module_declines_where_the_test_is_false() {
        let files = ace_testkit::sample_and_fixture_files();
        assert!(files.len() > 500, "{} files", files.len());
        let max_bytes = usize::try_from(DataUrlSettings::default().max_bytes).unwrap();
        let mut declined = 0;
        for path in &files {
            let data = std::fs::read(path).unwrap();
            if !data_url_possible(&data) {
                declined += 1;
                let read = &data[..data.len().min(max_bytes)];
                assert!(!RE_HTML_EMBED.is_match(read), "{}", path.display());
            }
        }
        assert!(declined > 400, "{declined} files without a data URL");
    }

    /// The test searches a file of up to `TypeTest::BOUND` bytes and takes every larger one, so a
    /// data URL past the bound, which ace3's search to `max_bytes` reaches, is never declined.
    #[test]
    fn the_test_takes_every_file_past_the_bound() {
        assert!(data_url_possible(&ending_at(TypeTest::BOUND, DATA_URL)));
        assert!(!data_url_possible(&vec![b' '; TypeTest::BOUND]));
        // one byte more is past the bound: taken unread
        assert!(data_url_possible(&vec![b' '; TypeTest::BOUND + 1]));
        let late = ending_at(TypeTest::BOUND + 100, DATA_URL);
        assert!(data_url_possible(&late));
        assert!(RE_HTML_EMBED.is_match(&late));
        assert!(!data_url_possible(b"data: {\"type\": \"text/plain\"};"));
        assert!(!data_url_possible(b""));
    }

    /// With the type step's answer the core queues the module only where the test holds; a file
    /// with no type, after a failed type step, gets `analyze`'s own search.
    #[test]
    fn only_a_file_where_a_data_url_is_possible_is_taken() {
        let typed = ace_testkit::Harness::<HtmlDataUrlAnalyzer>::new()
            .unwrap()
            .with_typer(ace_mod_files::file_type::type_of);
        let untyped = ace_testkit::Harness::<HtmlDataUrlAnalyzer>::new().unwrap();
        let late = ending_at(TypeTest::BOUND + 100, DATA_URL);
        for harness in [&typed, &untyped] {
            let run = harness
                .run_parser(harness.sample("ace-rs/web/data_urls.html").unwrap())
                .unwrap();
            assert!(matches!(run, Outcome::Done(_)), "{run:?}");
            for (name, bytes) in [("page.html", DATA_URL), ("late.html", late.as_slice())] {
                let run = harness
                    .run_parser(harness.file_bytes(name, bytes, &[]).unwrap())
                    .unwrap();
                assert!(matches!(run, Outcome::Done(_)), "{name}: {run:?}");
            }
        }
        for (name, bytes) in [
            ("text.txt", b"hello\n".as_slice()),
            ("binary", b"MZ\x90\x00\x03\x00\xff\xfe".as_slice()),
            (
                "fields.js",
                b"x = {data: {\"type\": \"text/plain\"}};".as_slice(),
            ),
        ] {
            let typed_run = typed
                .run_parser(typed.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(typed_run, Outcome::Skipped(ref why) if why == "no data URL"),
                "{name}: {typed_run:?}"
            );
            let untyped_run = untyped
                .run_parser(untyped.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(untyped_run, Outcome::Skipped(ref why) if why == NONE_DECODED),
                "{name}: {untyped_run:?}"
            );
        }
    }

    /// The timing PLAN.md decision 76 records, which only a release build measures fairly:
    /// `docker compose exec -T dev cargo test --release --locked -p ace-mod-html --lib
    /// data_url::tests::time_the_type_test -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_the_type_test() {
        // a larger file is taken unread, so the most the test searches is a file of the bound
        ace_testkit::time_type_test(
            &DATA_URL_POSSIBLE,
            ace_mod_files::file_type::type_of,
            TypeTest::BOUND,
        );
    }

    #[test]
    fn the_pattern_matches_only_where_the_cheap_check_says_it_may() {
        let inputs = generated(20_000);
        let mut matched = 0;
        for input in &inputs {
            let found = RE_HTML_EMBED.is_match(input);
            matched += usize::from(found);
            if !may_hold_a_data_url(input) {
                assert!(!found, "{:?}", String::from_utf8_lossy(input));
            }
        }
        // the inputs reach both sides of the check
        assert!(matched > 1_000, "{matched}");
        assert!(inputs.iter().any(|i| !may_hold_a_data_url(i)));
    }
}
