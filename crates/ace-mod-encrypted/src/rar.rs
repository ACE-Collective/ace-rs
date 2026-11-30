//! ace3's `RarEncryptionAnalyzer` (`saq/modules/email/encryption/rar.py`): a RAR that needs a
//! password, the one John finds among the email's candidates, and what unrar extracts with it.
//!
//! rar2john gives John one hash, and John's check is followed here, with libunrar:
//!
//! - headers encrypted (`rar -hp`), RAR4 or RAR5: the archive's own headers, which libunrar can't
//!   read with the wrong password;
//! - RAR5, files encrypted: the first encrypted file's password check value, which libunrar compares
//!   before it reads the file. John looks no further, so a candidate that passes it and then fails the
//!   file's CRC is still John's;
//! - RAR4, files encrypted: no check value, so the file rar2john picks, by its rule on the headers'
//!   sizes (`rar4_best`), is decrypted and unpacked and its CRC checked. rar2john writes that file's
//!   data into the hash, and ace3 stops a tool past 64 MiB of output, so a file of more than about
//!   32 MiB is ace3's `rar2john did not finish`.
//!
//! ace3 then runs `unrar x`, and adds nothing unless every file extracts.
//!
//! Which files it takes is a type test, `has_rar_signature`, which the type step makes on every
//! file, so the core queues the module only on a file with `Rar!\x1a\x07` in its first
//! `RAR_SIGNATURE_WINDOW` bytes (or one it couldn't type, which `analyze` opens with libunrar as
//! before). Neither the mime type nor the description could stand in: a self-extractor, or a JPEG
//! with a RAR appended, is typed as the stub, and both rarfile and libunrar look past the start.
//! The window covers both searches, so the test is false only where ace3's rarfile finds no
//! archive:
//!
//! - rarfile 4.5, ace3's (`_find_sfx_header`), reads 64 bytes and then `SFX_MAX_SIZE`, 2 MiB, more,
//!   and takes the first `Rar!\x1a\x07\x00` (RAR4) or `Rar!\x1a\x07\x01\x00` (RAR5) it finds
//!   whole in those 2 MiB + 64 bytes;
//! - libunrar (`Archive::IsArchive`, `MAXSFXSIZE` in `rardefs.hpp`) reads 7 bytes and then 2 MiB
//!   less 16, so a signature it finds ends within 2 MiB less 9 bytes.
//!
//! The owner set the window at 2 MiB, libunrar's `MAXSFXSIZE`, and widened it to rarfile's
//! 2 MiB + 64 bytes, the larger of the two (PLAN.md decision 74). Both signatures start with the six
//! bytes the test looks for, so it holds wherever either library would find a RAR4 or RAR5 archive.
//! libunrar also opens RAR 1.4 archives, which start `RE~^`; rarfile doesn't, so ace3 never analyzes
//! one, and the test, which doesn't look for it, keeps the module off one too.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use ace_mod_archive::extracted_name;
use ace_mod_archive::formats::Format;
use ace_results::types::encrypted::RarEncryptionAnalysis;
use ace_results::{AnalysisType, NewFile, ObservableKind, ResultEnvelope};
use ace_sdk::takes::{Condition, Takes, TypeFact, TypeTest};
use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, Resources, TaskContext};
use unrar::error::Code;

use crate::{
    ArchiveSettings, Carried, DIRECTIVE_EXTRACT_URLS, MAX_OUTPUT_BYTES, as_john_shows, carried,
    cracking_deadline, decrypted_detection, summarize,
};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::parser::<RarEncryptionAnalyzer>();

const DISPLAY_NAME: &str = "Rar Encryption Analysis";

/// How much of a file `has_rar_signature` searches: rarfile's 64 bytes and `SFX_MAX_SIZE` (2 MiB),
/// which reach past libunrar's `MAXSFXSIZE` (the module's docs).
const RAR_SIGNATURE_WINDOW: usize = 64 + (2 << 20);

/// The six bytes RAR4's and RAR5's signatures start with.
const RAR_SIGNATURE: &[u8] = b"Rar!\x1a\x07";

/// Whether `Rar!\x1a\x07` lies whole within the first `RAR_SIGNATURE_WINDOW` bytes: false only
/// where neither rarfile, ace3's gate, nor libunrar finds a RAR4 or RAR5 archive.
pub fn has_rar_signature(data: &[u8]) -> bool {
    memchr::memmem::find(&data[..data.len().min(RAR_SIGNATURE_WINDOW)], RAR_SIGNATURE).is_some()
}

/// `has_rar_signature` as a type test, for `rar_encryption_analyzer`.
pub static HAS_RAR_SIGNATURE: TypeTest = TypeTest {
    name: "has_rar_signature",
    test: has_rar_signature,
};

/// ace3's `RarEncryptionAnalyzer`.
pub struct RarEncryptionAnalyzer;

impl Module for RarEncryptionAnalyzer {
    const NAME: &'static str = RarEncryptionAnalysis::MODULE;
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const READS_CARRYING_EMAIL: bool = true;
    // ace3's global 60 s, in which John has ten threads. A RAR's key derivation is the dearest of the
    // three formats: 5,000 candidates take most of this on one thread (docs/measurements/encrypted.md),
    // and the candidates stop before it.
    const RESOURCES: Resources = Resources {
        timeout: Duration::from_secs(300),
        cpu_seconds: 300,
        memory_mb: 2048,
    };
    type Output = RarEncryptionAnalysis;
    type Settings = ArchiveSettings;
    const TYPE_TESTS: &'static [&'static TypeTest] = &[&HAS_RAR_SIGNATURE];

    fn init(_: &ArchiveSettings) -> Result<Self, ModuleError> {
        Ok(RarEncryptionAnalyzer)
    }

    fn takes(_: &ArchiveSettings) -> Takes {
        Takes::everything().and(
            Condition::type_fact(TypeFact::test(&HAS_RAR_SIGNATURE)),
            "no RAR signature",
        )
    }
}

/// What rar2john would hash, and so what a candidate is checked on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hash {
    /// The archive's headers are encrypted.
    Headers,
    /// The file at this index in the archive's order, RAR5's or RAR4's.
    File { index: usize, rar5: bool },
}

/// rarfile's `needs_password()`, and what rar2john would hash: None for what isn't a RAR or needs no
/// password; an error for one rar2john gives no hash for, as ace3 words it.
pub fn hash(path: &Path) -> Option<Result<Hash, String>> {
    let archive = unrar::Archive::new(path).open_for_listing().ok()?;
    if archive.has_encrypted_headers() {
        return Some(Ok(Hash::Headers));
    }
    let rar5 = is_rar5(path);
    let mut first_encrypted = None;
    let mut needs_password = false;
    let mut cursor = archive;
    let mut index = 0;
    loop {
        let Ok(Some(header)) = cursor.read_header() else {
            break;
        };
        let entry = header.entry();
        if entry.is_encrypted() {
            needs_password = true;
            if entry.is_file() && first_encrypted.is_none() {
                first_encrypted = Some(index);
            }
        }
        index += 1;
        let Ok(next) = header.skip() else {
            break;
        };
        cursor = next;
    }
    if !needs_password {
        return None;
    }
    let no_hash = || "rar2john failed: no encrypted file it hashes".to_owned();
    if rar5 {
        // rar2john hashes the first encrypted file's check value and stops
        return Some(
            first_encrypted
                .map(|index| Hash::File { index, rar5 })
                .ok_or_else(no_hash),
        );
    }
    let best = std::fs::read(path).ok().and_then(|data| rar4_best(&data));
    Some(match best {
        None => Err(no_hash()),
        // the line holds the file's packed data in hex
        Some(best) if 2 * best.pack + 200 > MAX_OUTPUT_BYTES => {
            Err("rar2john did not finish".to_owned())
        }
        Some(best) => Ok(Hash::File {
            index: best.index,
            rar5,
        }),
    })
}

/// A RAR4 file header, as rar2john reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rar4File {
    /// Its place among the archive's file headers, which is libunrar's order.
    pub index: usize,
    pub pack: u64,
    pub unp: u64,
    pub method: u8,
}

/// The file rar2john hashes in a RAR4 whose headers aren't encrypted: of the encrypted files that
/// aren't solid or directories, with RAR 2.9's encryption or later, the one its rule prefers, the
/// smallest packed with enough unpacked bytes to tell a wrong password.
pub(crate) fn rar4_best(data: &[u8]) -> Option<Rar4File> {
    let u16_at = |at: usize| -> Option<u64> {
        Some(u64::from(u16::from_le_bytes(
            data.get(at..at + 2)?.try_into().ok()?,
        )))
    };
    let u32_at = |at: usize| -> Option<u64> {
        Some(u64::from(u32::from_le_bytes(
            data.get(at..at + 4)?.try_into().ok()?,
        )))
    };
    let mut at = data.windows(7).position(|w| w == b"Rar!\x1a\x07\x00")?;
    let mut index = 0;
    let mut best: Option<Rar4File> = None;
    while at + 7 <= data.len() {
        let kind = *data.get(at + 2)?;
        let flags = u16_at(at + 3)?;
        let size = u16_at(at + 5)?;
        if size < 7 {
            break;
        }
        let mut next = at as u64 + size;
        if kind == 0x74 {
            let mut pack = u32_at(at + 7)?;
            let mut unp = u32_at(at + 11)?;
            if flags & 0x100 != 0 {
                pack += u32_at(at + 32)? << 32;
                unp += u32_at(at + 36)? << 32;
            }
            next += pack;
            let version = *data.get(at + 24)?;
            let method = *data.get(at + 25)?;
            let usable =
                flags & 0x10 == 0 && (flags & 0xe0) >> 5 != 7 && flags & 0x04 != 0 && version >= 29;
            if usable {
                let enough = |file_method: u8| if file_method > 0x30 { 4 } else { 1 };
                let better_already = best.is_some_and(|b| {
                    ((b.pack < pack && b.unp >= enough(b.method))
                        || (b.unp > unp && unp < enough(method)))
                        || (b.pack == pack
                            && ((b.unp > unp && unp < 8) || (b.unp <= unp && b.unp >= 8)))
                });
                if !better_already {
                    best = Some(Rar4File {
                        index,
                        pack,
                        unp,
                        method,
                    });
                }
            }
            index += 1;
        } else if kind == 0x7b {
            break;
        } else if flags & 0x8000 != 0 {
            next += u32_at(at + 7)?;
        }
        at = usize::try_from(next).ok()?;
    }
    best
}

/// RAR5's signature, at the start or after a self-extractor in the first megabyte, where libunrar
/// looks for one.
fn is_rar5(path: &Path) -> bool {
    let mut head = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1 << 20).read_to_end(&mut head))
        .is_ok_and(|_| head.windows(8).any(|w| w == b"Rar!\x1a\x07\x01\x00"))
}

/// Whether John would take this candidate.
fn opens(path: &Path, hash: &Hash, password: &str) -> bool {
    let Ok(archive) = unrar::Archive::with_password(path, password).open_for_processing() else {
        return false;
    };
    match hash {
        Hash::Headers => matches!(archive.read_header(), Ok(Some(_))),
        Hash::File { index, rar5 } => {
            let mut cursor = archive;
            let mut at = 0;
            loop {
                let Ok(Some(header)) = cursor.read_header() else {
                    return false;
                };
                if at == *index {
                    return match header.test() {
                        Ok(_) => true,
                        // the check value passed, and the data's CRC didn't
                        Err(e) => *rar5 && e.code == Code::BadData,
                    };
                }
                let Ok(next) = header.skip() else {
                    return false;
                };
                cursor = next;
                at += 1;
            }
        }
    }
}

/// The candidate John would find, in order, until `deadline`.
pub fn crack(path: &Path, hash: &Hash, candidates: &[String], deadline: Instant) -> Option<String> {
    for candidate in candidates {
        if Instant::now() >= deadline {
            return None;
        }
        if opens(path, hash, candidate) {
            return Some(candidate.clone());
        }
    }
    None
}

/// `unrar x -y -kb`: every file, where unrar writes it, or None when one doesn't extract, for which
/// unrar exits with an error and ace3 adds nothing.
fn extract_all(
    ctx: &TaskContext<ArchiveSettings>,
    path: &Path,
    base: &str,
    password: &str,
) -> Result<Option<Vec<NewFile>>, ModuleError> {
    let Ok(mut cursor) = unrar::Archive::with_password(path, password).open_for_processing() else {
        return Ok(None);
    };
    let mut by_path: std::collections::BTreeMap<String, NewFile> = Default::default();
    loop {
        ctx.check_cancelled()?;
        let header = match cursor.read_header() {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "unrar stopped");
                return Ok(None);
            }
        };
        let entry = header.entry();
        let name = extracted_name(Format::Zip, &entry.filename.to_string_lossy());
        if !entry.is_file() || name.is_none() {
            cursor = match header.skip() {
                Ok(next) => next,
                Err(_) => return Ok(None),
            };
            continue;
        }
        let (bytes, next) = match header.read() {
            Ok(read) => read,
            Err(e) => {
                tracing::warn!(error = %e, "an entry didn't extract");
                return Ok(None);
            }
        };
        let target = format!("{base}/{}", name.unwrap_or_default());
        let file = ctx.write_file(&target, &bytes, None)?;
        by_path.insert(target, file);
        cursor = next;
    }
    Ok(Some(by_path.into_values().collect()))
}

fn summary(details: &RarEncryptionAnalysis, error: Option<&str>) -> String {
    summarize(
        DISPLAY_NAME,
        error,
        details.password.as_deref(),
        details.email,
        details.email_body.as_deref(),
        &details.word_list,
    )
}

impl Parser for RarEncryptionAnalyzer {
    fn analyze(
        &self,
        ctx: &TaskContext<ArchiveSettings>,
    ) -> Result<Outcome<RarEncryptionAnalysis>, ModuleError> {
        let file = ctx.input_file()?;
        let Some(hash) = hash(&file.local_path) else {
            return Ok(Outcome::Skipped(
                "not a RAR that needs a password".to_owned(),
            ));
        };
        if let Some(delay) = ace_mod_msoffice::wait_for_emails(ctx) {
            return Ok(Outcome::Delay(delay));
        }
        let mut details = RarEncryptionAnalysis::default();
        // `error` is why nothing was extracted: ace3's `Analysis.error`
        let done = |details: RarEncryptionAnalysis, files: Vec<NewFile>, error: Option<String>| {
            let mut result = ResultEnvelope::new(details);
            result.summary = Some(summary(&result.details, error.as_deref()));
            result.error = error.filter(|e| !e.trim().is_empty());
            result.analyzed.tags.push("encrypted_rar".to_owned());
            result.files = files;
            Ok(Outcome::Done(result))
        };
        let hash = match hash {
            Ok(hash) => hash,
            Err(error) => return done(details, Vec::new(), Some(error)),
        };
        // rar.py's wordlist_from_email (1998ca56): an email with no text is still an email
        match carried(ctx)? {
            Carried::Absent => {}
            Carried::NoBody => details.email = true,
            Carried::Raised(message) => {
                tracing::warn!("building the wordlist raised: {message}");
                // rar.py's except Exception around the wordlist (its 41d44392), before it assigns
                // anything the wordlist gave
                let error = format!("unable to build the password wordlist: {message}");
                return done(details, Vec::new(), Some(error));
            }
            Carried::Body { text, words } => {
                details.email = true;
                details.email_body = Some(text);
                if !words.is_empty() {
                    let found = crack(&file.local_path, &hash, &words, cracking_deadline(ctx));
                    details.password = found.map(|p| as_john_shows(&p).to_owned());
                }
                details.word_list = words;
            }
        }
        // none of the candidates was the password: the summary says so, and since ace3's 1998ca56
        // it isn't an error
        let Some(password) = details.password.clone().filter(|p| !p.is_empty()) else {
            return done(details, Vec::new(), None);
        };
        let base = format!("{}.decrypted", file.path.as_str());
        let Some(mut files) = extract_all(ctx, &file.local_path, &base, &password)? else {
            // ace3's is `unrar exited with status <n>: <the last line unrar wrote>`, which the
            // library this links doesn't write
            let error = "unrar could not extract the archive".to_owned();
            return done(details, Vec::new(), Some(error));
        };
        for file in &mut files {
            file.detections.push(decrypted_detection());
            file.add_directive(DIRECTIVE_EXTRACT_URLS);
        }
        done(details, files, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/ace3/dumps/fixtures/encrypted/rar")
            .join(name)
    }

    #[test]
    fn each_kind_of_rar_cracks_with_its_password_and_no_other() {
        for (name, password) in [
            ("rar4.rar", "Rar4Pass"),
            ("rar4_headers.rar", "Rar4Head"),
            ("rar4_stored.rar", "Rar4Stor"),
            ("rar5.rar", "Rar5Pass"),
            ("rar5_headers.rar", "Rar5Head"),
            ("rar5_solid.rar", "Rar5Sold"),
        ] {
            let path = fixture(name);
            let hash = hash(&path).expect("a RAR").expect("a hash");
            let later = Instant::now() + Duration::from_secs(60);
            let candidates = ["Wr0ngOne".to_owned(), password.to_owned()];
            assert_eq!(
                crack(&path, &hash, &candidates, later).as_deref(),
                Some(password),
                "{name}"
            );
            assert_eq!(crack(&path, &hash, &candidates[..1], later), None, "{name}");
        }
    }

    #[test]
    fn rar2john_picks_a_rar4s_smallest_packed_file() {
        // invoice.txt packs to 80 bytes and docs/notes.txt to 64
        let data = std::fs::read(fixture("rar4.rar")).expect("the fixture");
        let best = rar4_best(&data).expect("a file");
        assert_eq!((best.index, best.pack, best.unp), (1, 64, 70));
        // the headers say nothing when they're encrypted
        let data = std::fs::read(fixture("rar4_headers.rar")).expect("the fixture");
        assert_eq!(rar4_best(&data), None);
    }

    /// The sample set's RAR files, each beginning with its signature.
    fn sample_rars() -> Vec<std::path::PathBuf> {
        let mut rars: Vec<_> = [
            "rar4.rar",
            "rar4_headers.rar",
            "rar4_stored.rar",
            "rar5.rar",
            "rar5_headers.rar",
            "rar5_solid.rar",
        ]
        .into_iter()
        .map(fixture)
        .collect();
        let samples = ace_testkit::samples_dir();
        rars.push(samples.join("ace3/archive/test.r07"));
        rars.push(samples.join("ace-rs/archive/encrypted_rar4_headers.rar"));
        rars
    }

    /// `archive` after `stub` padded with `fill` to `len` bytes, as after a self-extractor's stub or
    /// in a file a RAR was appended to.
    fn after(stub: &[u8], fill: u8, len: usize, archive: &[u8]) -> Vec<u8> {
        let mut data = stub.to_vec();
        data.resize(len, fill);
        data.extend(archive);
        data
    }

    fn libunrar_opens(path: &Path) -> bool {
        unrar::Archive::new(path).open_for_listing().is_ok()
    }

    /// The type step's answer for `bytes`, written to `dir` as `name`.
    fn typed(dir: &Path, name: &str, bytes: &[u8]) -> bool {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        ace_mod_files::file_type::type_of(name, &path, RarEncryptionAnalyzer::TYPE_TESTS)
            .expect("typed")
            .tests["has_rar_signature"]
    }

    /// True on every RAR of the sample set, and on a RAR after a self-extractor's stub or appended
    /// to an image, which the sample set lacks, at any offset rarfile and libunrar search.
    #[test]
    fn the_signature_test_finds_each_rar() {
        for path in sample_rars() {
            let data = std::fs::read(&path).unwrap();
            assert!(has_rar_signature(&data), "{}", path.display());
            assert!(libunrar_opens(&path), "{}", path.display());
        }
        let dir = tempfile::tempdir().unwrap();
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        let rar4 = std::fs::read(fixture("rar4.rar")).unwrap();
        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9";
        // the type step hands the test the whole file, so it finds the archive after a 1.5 MiB stub
        for (name, bytes) in [
            ("sfx.exe", after(b"MZ\x90\x00\x03\x00", 0, 300_000, &rar5)),
            (
                "big_sfx.exe",
                after(b"MZ\x90\x00\x03\x00", 0, 3 << 19, &rar5),
            ),
            ("image.jpg", after(jpeg, 0x20, 40_000, &rar4)),
        ] {
            assert!(typed(dir.path(), name, &bytes), "{name}");
            let path = dir.path().join(name);
            assert!(libunrar_opens(&path), "{name}");
        }
        // ace3's analysis of each: an encrypted RAR rarfile opens (is_rar5 reads the first MiB)
        for name in ["sfx.exe", "image.jpg"] {
            assert!(
                matches!(hash(&dir.path().join(name)), Some(Ok(_))),
                "{name}"
            );
        }
        // rarfile 4.5 opens a RAR4 that starts at 2,097,209 and a RAR5 at 2,097,208, measured in
        // ace3's dev container, and neither a byte later; the test holds up to 2,097,210
        assert!(has_rar_signature(&after(b"", 0, 2_097_208, &rar5)));
        assert!(has_rar_signature(&after(b"", 0, 2_097_209, &rar4)));
        assert!(has_rar_signature(&after(b"", 0, 2_097_210, &rar4)));
        assert!(!has_rar_signature(&after(b"", 0, 2_097_211, &rar4)));
        assert!(!has_rar_signature(b"Rar!\x1a"));
        assert!(!has_rar_signature(b""));
    }

    /// The issue's point: where the test is false, libunrar finds no archive, so the module's own
    /// open would have declined the file. Every file of the sample set, its fixtures, and RARs past
    /// the window, which rarfile and libunrar don't search.
    #[test]
    fn libunrar_finds_no_archive_where_the_test_is_false() {
        fn walk(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, files);
                } else {
                    files.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(&ace_testkit::samples_dir(), &mut files);
        walk(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ace3/dumps/fixtures"),
            &mut files,
        );
        assert!(files.len() > 500, "{} files", files.len());
        let dir = tempfile::tempdir().unwrap();
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        let rar4 = std::fs::read(fixture("rar4.rar")).unwrap();
        let w = RAR_SIGNATURE_WINDOW;
        for (name, bytes) in [
            ("late5.exe", after(b"MZ", 0, w - 5, &rar5)),
            ("late4.exe", after(b"MZ", 0, w - 5, &rar4)),
            ("past.exe", after(b"MZ", 0, w, &rar5)),
            ("cut", b"Rar!\x1a\x00\x07\x01\x00".to_vec()),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            files.push(path);
        }
        let mut declined = 0;
        for path in &files {
            let data = std::fs::read(path).unwrap();
            if !has_rar_signature(&data) {
                declined += 1;
                assert!(!libunrar_opens(path), "{}", path.display());
            }
        }
        assert!(declined > 500, "{declined} files without the signature");
    }

    /// libunrar opens a RAR 1.4 archive, which starts `RE~^`; rarfile doesn't, so ace3 never
    /// analyzes one, and the test, which looks only for RAR4's and RAR5's signature, is false.
    #[test]
    fn a_rar_1_4_archive_is_declined_as_ace3_declines_it() {
        // the main header (`RE~^`, its size, flags), then one encrypted file's header and data
        let mut data = b"RE~^\x07\x00\x00".to_vec();
        let name = b"a.txt";
        let head = 21 + name.len() as u16;
        data.extend(4u32.to_le_bytes()); // packed size
        data.extend(4u32.to_le_bytes()); // unpacked size
        data.extend(0u16.to_le_bytes()); // checksum
        data.extend(head.to_le_bytes());
        data.extend(0u32.to_le_bytes()); // time
        data.extend([0x20, 0x04, 2, name.len() as u8, 0]); // attributes, encrypted, version, method
        data.extend(name);
        data.extend(b"abcd");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.rar");
        std::fs::write(&path, &data).unwrap();
        assert!(libunrar_opens(&path));
        assert!(!has_rar_signature(&data));
        // without the declaration, `analyze` would give it a result ace3 doesn't
        assert!(hash(&path).is_some());
    }

    /// With the type step's answer the core queues the module only on a file with the signature;
    /// a file with no type, after a failed type step, gets libunrar's open in `analyze`.
    #[test]
    fn only_a_file_with_a_rar_signature_is_taken() {
        let typed = ace_testkit::Harness::<RarEncryptionAnalyzer>::new()
            .unwrap()
            .with_typer(ace_mod_files::file_type::type_of);
        let untyped = ace_testkit::Harness::<RarEncryptionAnalyzer>::new().unwrap();
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        let sfx = after(b"MZ\x90\x00\x03\x00", 0, 300_000, &rar5);
        for harness in [&typed, &untyped] {
            let run = |name: &str, bytes: &[u8]| {
                harness
                    .run_parser(harness.file_bytes(name, bytes, &[]).unwrap())
                    .unwrap()
            };
            assert!(matches!(run("rar5.rar", &rar5), Outcome::Done(_)));
            assert!(matches!(run("sfx.exe", &sfx), Outcome::Done(_)));
        }
        for (name, bytes) in [
            ("text.txt", b"hello\n".as_slice()),
            ("binary", b"MZ\x90\x00\x03\x00\xff\xfe".as_slice()),
            ("empty", b"".as_slice()),
        ] {
            let typed_run = typed
                .run_parser(typed.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(typed_run, Outcome::Skipped(ref why) if why == "no RAR signature"),
                "{name}: {typed_run:?}"
            );
            let untyped_run = untyped
                .run_parser(untyped.file_bytes(name, bytes, &[]).unwrap())
                .unwrap();
            assert!(
                matches!(untyped_run, Outcome::Skipped(ref why) if why == "not a RAR that needs a password"),
                "{name}: {untyped_run:?}"
            );
        }
    }

    #[test]
    fn a_rar_with_no_password_isnt_one() {
        let path = ace_testkit::samples_dir().join("ace3/archive/test.r07");
        assert_eq!(hash(&path), None);
    }
}
