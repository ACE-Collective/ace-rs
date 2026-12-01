//! ace3's `PDFEncryptionAnalyzer` (`saq/modules/email/encryption/pdf.py`): a PDF pikepdf can't open
//! without a user password, the one John finds among the email's candidates, and a decrypted copy.
//!
//! John's PDF format checks a candidate as the user password only (`pdf_fmt_plug.c`), with the
//! standard security handler's algorithms for revisions 2 to 6, which `john_user_password` follows. So
//! a body that gives the owner password, which libqpdf would open the file with, cracks nothing in
//! ace3, and nothing here. The parameters are those pdf2john.pl hands John: the trailer's first `/ID`
//! and `/Encrypt`'s `/O`, `/U`, `/P`, `/R`, `/Length` (40 when it's missing) and `/EncryptMetadata`.
//!
//! The copy is pikepdf's `save()` with its defaults, through libqpdf, but for the second `/ID`, which
//! pikepdf makes from the clock and this from the content (`Document::save_as_pikepdf_saves`).

use std::ffi::CString;
use std::time::{Duration, Instant};

use ace_mod_pdf::qpdf::{Document, Locked, Raised};
use ace_results::FileRole;
use ace_results::types::encrypted::PdfEncryptionAnalysis;
use ace_results::{AnalysisType, NewFile, ObservableKind, ResultEnvelope};
use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, Resources, TaskContext};
use aes::Aes128;
use cipher::common::array::Array;
use cipher::{BlockModeEncrypt, KeyIvInit, StreamCipher};
use md5::{Digest, Md5};
use rc4::{KeyInit, Rc4};
use sha2::{Sha256, Sha384, Sha512};

use crate::{
    Carried, Cracked, PdfSettings, carried, cracking_deadline, decrypted_detection,
    first_that_opens, summarize,
};
use ace_sdk::takes::{Condition, Takes, TypeFact};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::parser::<PdfEncryptionAnalyzer>();

const DISPLAY_NAME: &str = "PDF Encryption Analysis";
/// The standard security handler's padding.
const PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];
/// John's `PLAINTEXT_LENGTH` for its PDF format: a longer candidate is cut to it.
const PLAINTEXT_LENGTH: usize = 32;

/// ace3's `PDFEncryptionAnalyzer`.
pub struct PdfEncryptionAnalyzer;

impl Module for PdfEncryptionAnalyzer {
    const NAME: &'static str = PdfEncryptionAnalysis::MODULE;
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const READS_CARRYING_EMAIL: bool = true;
    // ace3's global 60 s. 5,000 candidates against revision 6, the dearest, take a few seconds here
    // (docs/measurements/encrypted.md); writing the copy is libqpdf's work on the whole file.
    const RESOURCES: Resources = Resources {
        timeout: Duration::from_secs(120),
        cpu_seconds: 120,
        memory_mb: 2048,
    };
    type Output = PdfEncryptionAnalysis;
    type Settings = PdfSettings;

    fn init(_: &PdfSettings) -> Result<Self, ModuleError> {
        Ok(PdfEncryptionAnalyzer)
    }

    fn takes(_: &PdfSettings) -> Takes {
        // ace3's is_pdf_file, which the file's type and its path state (PLAN.md decision 25)
        Takes::everything().and(Condition::type_fact(TypeFact::IsPdfFile), "not a PDF")
    }
}

/// The parameters of John's hash, as pdf2john.pl writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hash {
    r: i64,
    /// The key's length in bits: `/Length`, or 40.
    length: i64,
    p: i64,
    o: Vec<u8>,
    u: Vec<u8>,
    encrypt_metadata: bool,
    id: Vec<u8>,
}

impl Hash {
    /// What pdf2john.pl makes of the parameters, or the complaint it prints instead.
    pub fn of(locked: &Locked) -> Result<Hash, String> {
        let Some(r) = locked.r else {
            return Err("Standard security handler missing revision".to_owned());
        };
        let (Some(o), Some(u), Some(p)) = (&locked.o, &locked.u, locked.p) else {
            return Err("Incomplete Encrypt specification".to_owned());
        };
        if p == 0 || o.is_empty() || u.is_empty() {
            return Err("Incomplete Encrypt specification".to_owned());
        }
        let v = locked.v.unwrap_or_default();
        if !matches!(v, 1 | 2 | 4 | 5) {
            return Err(format!("Encryption version {v} not currently supported"));
        }
        Ok(Hash {
            r,
            length: locked.length.filter(|l| *l != 0).unwrap_or(40),
            p,
            o: o.clone(),
            u: u.clone(),
            encrypt_metadata: v < 4 || locked.encrypt_metadata != Some(false),
            id: locked.id.clone(),
        })
    }
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn rc4(key: &[u8], data: &mut [u8]) {
    if let Ok(mut cipher) = Rc4::new_from_slice(key) {
        cipher.apply_keystream(data);
    }
}

/// `pdf_compute_encryption_key`: algorithm 2 for revisions 2 to 4.
fn rc4_key(hash: &Hash, password: &[u8]) -> Vec<u8> {
    let n = usize::try_from(hash.length / 8).unwrap_or(0).min(16);
    let password = &password[..password.len().min(32)];
    let mut o = hash.o.clone();
    o.resize(32, 0);
    let p = (hash.p as u32).to_le_bytes();
    let no_metadata: &[u8] = if hash.r >= 4 && !hash.encrypt_metadata {
        &[0xFF; 4]
    } else {
        &[]
    };
    let mut key = md5(&[
        password,
        &PADDING[..32 - password.len()],
        &o,
        &p,
        &hash.id,
        no_metadata,
    ]);
    if hash.r >= 3 {
        for _ in 0..50 {
            key = md5(&[&key[..n]]);
        }
    }
    key[..n].to_vec()
}

/// Algorithm 2.B, revision 6's hash, without the owner key, as John has it.
fn hardened_hash(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut block: Vec<u8> = Sha256::new()
        .chain_update(password)
        .chain_update(salt)
        .finalize()
        .to_vec();
    let mut round = 0usize;
    loop {
        let mut unit = Vec::with_capacity(password.len() + block.len());
        unit.extend_from_slice(password);
        unit.extend_from_slice(&block);
        let mut data = unit.repeat(64);
        let Ok(mut encryptor) =
            cbc::Encryptor::<Aes128>::new_from_slices(&block[..16], &block[16..32])
        else {
            return [0; 32];
        };
        let (blocks, _) = Array::slice_as_chunks_mut(&mut data);
        encryptor.encrypt_blocks(blocks);
        let sum: u32 = data[..16].iter().map(|b| u32::from(*b)).sum();
        block = match sum % 3 {
            0 => Sha256::digest(&data).to_vec(),
            1 => Sha384::digest(&data).to_vec(),
            _ => Sha512::digest(&data).to_vec(),
        };
        round += 1;
        let last = u32::from(*data.last().unwrap_or(&0));
        if round >= 64 && (round as u32) >= last + 32 {
            break;
        }
    }
    let mut out = [0; 32];
    out.copy_from_slice(&block[..32]);
    out
}

/// Whether John's PDF format takes `password` as the user password.
pub fn john_user_password(hash: &Hash, password: &[u8]) -> bool {
    let password = &password[..password.len().min(PLAINTEXT_LENGTH)];
    match hash.r {
        2 => {
            let mut out = PADDING;
            rc4(&rc4_key(hash, password), &mut out);
            hash.u.len() >= 32 && out[..] == hash.u[..32]
        }
        3 | 4 => {
            let key = rc4_key(hash, password);
            let mut out = md5(&[&PADDING, &hash.id]);
            rc4(&key, &mut out);
            for x in 1..=19u8 {
                let round: Vec<u8> = key.iter().map(|b| b ^ x).collect();
                rc4(&round, &mut out);
            }
            hash.u.len() >= 16 && out[..] == hash.u[..16]
        }
        5 => {
            let Some(salt) = hash.u.get(32..40) else {
                return false;
            };
            let out: [u8; 32] = Sha256::new()
                .chain_update(&password[..password.len().min(127)])
                .chain_update(salt)
                .finalize()
                .into();
            out[..] == hash.u[..32]
        }
        6 => {
            let Some(salt) = hash.u.get(32..40) else {
                return false;
            };
            hardened_hash(password, salt)[..] == hash.u[..32]
        }
        _ => false,
    }
}

/// The candidate John would find, in order, until `deadline`.
pub fn crack(hash: &Hash, candidates: &[String], deadline: Instant) -> Cracked {
    first_that_opens(candidates, deadline, |candidate| {
        john_user_password(hash, candidate.as_bytes())
    })
}

fn summary(details: &PdfEncryptionAnalysis, error: Option<&str>) -> String {
    summarize(
        DISPLAY_NAME,
        error,
        details.password.as_deref(),
        details.email,
        details.email_body.as_deref(),
        &details.word_list,
    )
}

impl PdfEncryptionAnalyzer {
    /// The decrypted copy, or the exception ace3 would raise, its kind and its message.
    fn decrypt(
        ctx: &TaskContext<PdfSettings>,
        password: &str,
    ) -> Result<Result<NewFile, Raised>, ModuleError> {
        let file = ctx.input_file()?;
        let Ok(password) = CString::new(password) else {
            return Ok(Err(Raised::new("ValueError", "embedded null byte")));
        };
        let copy = match Document::open_with_password(&file.local_path, &password)
            .and_then(|document| document.save_as_pikepdf_saves())
        {
            Ok(copy) => copy,
            Err(raised) => return Ok(Err(raised)),
        };
        // create_output_file: the file's name, at the top of the alert
        let mut record = ctx.write_file(
            &format!("{}.decrypted", file.name()),
            &copy,
            FileRole::DOCUMENT_PDF,
        )?;
        record.tags.push("decrypted_pdf".to_owned());
        record.detections.push(decrypted_detection());
        Ok(Ok(record))
    }
}

impl Parser for PdfEncryptionAnalyzer {
    fn analyze(
        &self,
        ctx: &TaskContext<PdfSettings>,
    ) -> Result<Outcome<PdfEncryptionAnalysis>, ModuleError> {
        let file = ctx.input_file()?;
        let locked = match Document::locked(&file.local_path) {
            Ok(Some(locked)) => locked,
            Ok(None) => return Ok(Outcome::Skipped("opens without a password".to_owned())),
            Err(raised) => return Ok(Outcome::Skipped(format!("pikepdf can't open it: {raised}"))),
        };
        if let Some(delay) = ace_mod_msoffice::wait_for_emails(ctx) {
            return Ok(Outcome::Delay(delay));
        }
        let mut details = PdfEncryptionAnalysis::default();
        // why no copy was written: ace3's `Analysis.error`
        let mut failure: Option<String> = None;
        let mut files = Vec::new();
        match carried(ctx)? {
            Carried::Absent => {}
            Carried::NoBody => details.email = true,
            Carried::Raised(raised) => {
                // pdf.py's except Exception: the error, `{e}`, and the engine logs the exception,
                // as `carried` does
                failure = Some(format!("decryption failed: {}", raised.message));
            }
            Carried::Body { text, words } => {
                details.email = true;
                details.email_body = Some(text);
                details.word_list = words.clone();
                if !words.is_empty() {
                    match Hash::of(&locked) {
                        Err(complaint) => {
                            failure = Some(format!("pdf2john.pl failed: {complaint}\n"));
                        }
                        Ok(hash) => {
                            details.password = crack(&hash, &words, cracking_deadline(ctx))
                                .password(Self::NAME, file.path.as_str(), words.len());
                            // none of the candidates was the password: the summary says so,
                            // and since ace3's 1998ca56 it isn't an error
                            if let Some(password) = &details.password {
                                match Self::decrypt(ctx, password)? {
                                    Ok(record) => files.push(record),
                                    Err(raised) => {
                                        // pdf.py's except Exception, which the engine logs
                                        tracing::warn!(
                                            path = file.path.as_str(),
                                            error_kind = raised.kind.as_str(),
                                            error_message = raised.message.as_str(),
                                            "decryption raised: {}",
                                            raised.message
                                        );
                                        failure =
                                            Some(format!("decryption failed: {}", raised.message));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut result = ResultEnvelope::new(details);
        result.summary = Some(summary(&result.details, failure.as_deref()));
        result.error = failure.filter(|e| !e.trim().is_empty());
        result.analyzed.tags.push("encrypted_pdf".to_owned());
        result.files = files;
        Ok(Outcome::Done(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/ace3/dumps/fixtures/encrypted/pdf")
            .join(name)
    }

    fn hash_of(name: &str) -> Hash {
        let locked = Document::locked(&fixture(name))
            .expect("reads")
            .expect("locked");
        Hash::of(&locked).expect("a hash")
    }

    #[test]
    fn only_the_user_password_is_johns() {
        for (name, user, owner, r) in [
            ("rc4_40.pdf", "Rc4Forty", "OwnerPw1", 2),
            ("rc4_128.pdf", "Rc4User1", "OwnerPw2", 3),
            ("aes_128.pdf", "AesUser1", "OwnerPw3", 4),
            ("aes_256.pdf", "Aes256Us", "OwnerPw4", 6),
        ] {
            let hash = hash_of(name);
            assert_eq!(hash.r, r, "{name}");
            assert!(john_user_password(&hash, user.as_bytes()), "{name}");
            assert!(!john_user_password(&hash, owner.as_bytes()), "{name}");
            assert!(!john_user_password(&hash, b"Wr0ngOne"), "{name}");
            // and libqpdf opens it with either
            for password in [user, owner] {
                let password = CString::new(password).expect("no NUL");
                assert!(Document::open_with_password(&fixture(name), &password).is_ok());
            }
        }
    }

    #[test]
    fn a_file_with_an_owner_password_only_isnt_locked() {
        assert!(
            Document::locked(&fixture("owner_only.pdf"))
                .expect("reads")
                .is_none()
        );
    }

    /// At the deadline the result is ace3's when John is stopped, no password and no error, and a
    /// WARN says why.
    #[test]
    fn the_deadline_reached_is_logged_and_the_result_has_no_password() {
        let (harness, _dir) = crate::testing::emailed::<PdfEncryptionAnalyzer>("Rc4Forty\n");
        let harness = harness.timeout(Duration::ZERO);
        let file = harness
            .file("invoice.pdf", fixture("rc4_40.pdf"), &[])
            .expect("a file");
        let (outcome, logs) = ace_testkit::capture_logs(|| harness.run_parser(file));
        let Outcome::Done(result) = outcome.expect("runs") else {
            panic!("not done");
        };
        assert_eq!(result.details.password, None);
        assert_eq!(result.error, None);
        assert!(result.files.is_empty());
        assert_eq!(
            result.summary.as_deref(),
            Some("PDF Encryption Analysis: password not available")
        );
        // the word and its 14 substrings of 4 to 7 characters
        crate::testing::assert_one_deadline_warning(
            &logs,
            &[
                "module=\"pdf_encryption_analyzer\"",
                "path=\"invoice.pdf\"",
                "hashes=1",
                "candidates=15",
                "tried=0",
            ],
        );
    }

    /// html2text raises an AssertionError, which has no text, on `<ol start>`: the record names its
    /// kind, and the result keeps ace3's words.
    #[test]
    fn a_wordlist_that_raises_an_assertion_logs_its_kind() {
        let (harness, _dir) = crate::testing::emailed_parts::<PdfEncryptionAnalyzer>(&[
            (b"plain", false),
            (b"<ol start>", true),
        ]);
        let file = harness
            .file("invoice.pdf", fixture("rc4_40.pdf"), &[])
            .expect("a file");
        let (outcome, logs) = ace_testkit::capture_logs(|| harness.run_parser(file));
        let Outcome::Done(result) = outcome.expect("runs") else {
            panic!("not done");
        };
        assert_eq!(result.error.as_deref(), Some("decryption failed: "));
        crate::testing::assert_wordlist_assertion_logged(&logs, "invoice.pdf");
    }

    /// A password John takes on a PDF libqpdf then can't write: rc4_40.pdf with its trailer's
    /// `/Root` naming an object it hasn't. The password is kept, the error is ace3's, and a WARN
    /// says why with the exception's kind.
    #[test]
    fn a_password_that_matches_on_a_pdf_that_wont_decrypt_logs_why() {
        let dir = tempfile::tempdir().expect("a directory");
        let mut data = std::fs::read(fixture("rc4_40.pdf")).expect("the fixture");
        let root = b"/Root 1 0 R";
        let at = data
            .windows(root.len())
            .position(|w| w == root)
            .expect("the trailer's /Root");
        data[at + 6] = b'9';
        let path = dir.path().join("broken_root.pdf");
        std::fs::write(&path, &data).expect("written");
        let (harness, _body) = crate::testing::emailed::<PdfEncryptionAnalyzer>("Rc4Forty\n");
        let file = harness.file("invoice.pdf", &path, &[]).expect("a file");
        let (outcome, logs) = ace_testkit::capture_logs(|| harness.run_parser(file));
        let Outcome::Done(result) = outcome.expect("runs") else {
            panic!("not done");
        };
        assert_eq!(result.details.password.as_deref(), Some("Rc4Forty"));
        assert!(result.files.is_empty());
        let error = result.error.expect("an error");
        assert!(
            error.starts_with("decryption failed: ")
                && error.ends_with("unable to find /Root dictionary"),
            "{error}"
        );
        let records: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("decryption raised"))
            .collect();
        assert_eq!(records.len(), 1, "{logs}");
        assert!(records[0].contains(" WARN "), "{logs}");
        for field in [
            "path=\"invoice.pdf\"",
            "error_kind=\"PdfError\"",
            "unable to find /Root dictionary\"",
        ] {
            assert!(records[0].contains(field), "no {field} in {}", records[0]);
        }
    }
}
