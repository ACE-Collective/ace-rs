//! ace3's `RarEncryptionAnalyzer` (`saq/modules/email/encryption/rar.py`): a RAR that needs a
//! password, the one John finds among the email's candidates, and what unrar extracts with it.
//!
//! rar2john gives John the hashes below, and John's check is followed here:
//!
//! - headers encrypted (`rar -hp`), RAR4 or RAR5: the archive's own headers, which libunrar can't
//!   read with the wrong password;
//! - RAR5, files encrypted: a line for each encrypted file or service header, with its salt and its
//!   password check value, which John checks with PBKDF2 and looks no further, so a candidate that
//!   passes it and then fails the file's CRC is still John's. John cracks each line it can, and
//!   ace3's `crack_password` keeps the last line of `john --show` that names the file, so the
//!   password is that of the last cracked line. Where the files' passwords differ, it opens only
//!   some of them, and ace3's unrar fails and adds nothing;
//! - RAR4, files encrypted: one line, the file rar2john picks by its rule on the headers' sizes
//!   (`rar4_best`). It has no check value, so that file is decrypted and unpacked with libunrar and
//!   its CRC checked. rar2john writes that file's data into the hash, and ace3 stops a tool past
//!   64 MiB of output, so a file of more than about 32 MiB is ace3's `rar2john did not finish`.
//!
//! ace3 then runs `unrar x`, and adds nothing unless every file extracts.
//!
//! Which files it takes is a type test, `has_rar_signature`, which the type step makes on every
//! file, so the core queues the module only on a file with `Rar!\x1a\x07` in its first
//! `TypeTest::BOUND` bytes, the window (or one it couldn't type, which `analyze` opens with libunrar
//! as before). Neither the mime type nor the description could stand in: a self-extractor, or a JPEG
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

use std::io::{Read, Seek};
use std::path::Path;
use std::time::{Duration, Instant};

use ace_mod_archive::extracted_name;
use ace_mod_archive::formats::Format;
use ace_results::types::encrypted::RarEncryptionAnalysis;
use ace_results::{AnalysisType, NewFile, ObservableKind, ResultEnvelope};
use ace_sdk::takes::{Condition, Takes, TypeFact, TypeTest};
use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, Resources, TaskContext};

use crate::{
    ArchiveSettings, Carried, Cracked, DIRECTIVE_EXTRACT_URLS, MAX_OUTPUT_BYTES, as_john_shows,
    carried, cracking_deadline, decrypted_detection, first_that_opens, summarize,
};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::parser::<RarEncryptionAnalyzer>();

const DISPLAY_NAME: &str = "Rar Encryption Analysis";

/// The six bytes RAR4's and RAR5's signatures start with.
const RAR_SIGNATURE: &[u8] = b"Rar!\x1a\x07";

/// Whether `Rar!\x1a\x07` lies whole within the first `TypeTest::BOUND` bytes, rarfile's 64 bytes
/// and `SFX_MAX_SIZE` (2 MiB), which reach past libunrar's `MAXSFXSIZE` (the module's docs): false
/// only where neither rarfile, ace3's gate, nor libunrar finds a RAR4 or RAR5 archive.
pub fn has_rar_signature(data: &[u8]) -> bool {
    memchr::memmem::find(TypeTest::bounded(data), RAR_SIGNATURE).is_some()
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
    /// A RAR5's lines, in rar2john's order, which is the archive's.
    Rar5(Vec<Rar5Line>),
    /// The RAR4 file at this index in the archive's order.
    Rar4 { index: usize },
}

/// One of rar2john's `$rar5$` lines for an encrypted file or service header: what John checks a
/// candidate on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rar5Line {
    /// The PBKDF2 iterations' log2.
    pub lg2_count: u8,
    pub salt: [u8; 16],
    /// The password check value.
    pub check: [u8; 8],
}

/// rarfile's `needs_password()`, and what rar2john would hash: None for what isn't a RAR or needs no
/// password; an error for one rar2john gives no hash for, as ace3 words it, or `rar2john did not
/// finish` when a RAR5's headers aren't read by `deadline`.
pub fn hash(path: &Path, deadline: Instant) -> Option<Result<Hash, String>> {
    let archive = unrar::Archive::new(path).open_for_listing().ok()?;
    let headers = archive.has_encrypted_headers();
    let mut needs_password = headers;
    let mut cursor = archive;
    // an archive whose headers are encrypted lists nothing without the password
    loop {
        if headers {
            break;
        }
        let Ok(Some(header)) = cursor.read_header() else {
            break;
        };
        if header.entry().is_encrypted() {
            needs_password = true;
            break;
        }
        let Ok(next) = header.skip() else {
            break;
        };
        cursor = next;
    }
    if !needs_password {
        return None;
    }
    // the first 8 bytes decide the format but after an `MZ`, where rar2john searches the whole
    // file; a RAR4 whose files rar2john picks from (`rar4_best`) is read whole too
    let mut head = Vec::with_capacity(RAR5_SIGNATURE.len());
    if let Err(e) = std::fs::File::open(path)
        .and_then(|f| f.take(RAR5_SIGNATURE.len() as u64).read_to_end(&mut head))
    {
        return Some(Err(format!("rar2john failed: {e}")));
    }
    let whole = if head.starts_with(b"MZ") || (head.starts_with(RAR4_SIGNATURE) && !headers) {
        match std::fs::read(path) {
            Ok(data) => Some(data),
            Err(e) => return Some(Err(format!("rar2john failed: {e}"))),
        }
    } else {
        None
    };
    let format = match rar2john_format(whole.as_deref().unwrap_or(&head)) {
        Ok(format) => format,
        Err(why) => return Some(Err(format!("rar2john failed: {why}"))),
    };
    if headers {
        return Some(Ok(Hash::Headers));
    }
    let no_hash = || "rar2john failed: no encrypted file it hashes".to_owned();
    if let Rar2johnFormat::Rar5 { start } = format {
        // rar2john names the file by its basename in each line
        let name_len = path.file_name().map_or(0, |name| name.len());
        let lines = match std::fs::File::open(path) {
            Ok(file) => rar5_lines(file, start, rar5_line_bytes(name_len), deadline),
            Err(e) => return Some(Err(format!("rar2john failed: {e}"))),
        };
        return Some(match lines {
            Err(DidNotFinish) => Err("rar2john did not finish".to_owned()),
            Ok(lines) if lines.is_empty() => Err(no_hash()),
            Ok(lines) => Ok(Hash::Rar5(lines)),
        });
    }
    let best = whole.as_deref().and_then(rar4_best);
    Some(match best {
        None => Err(no_hash()),
        // the line holds the file's packed data in hex
        Some(best) if 2 * best.pack + 200 > MAX_OUTPUT_BYTES => {
            Err("rar2john did not finish".to_owned())
        }
        Some(best) => Ok(Hash::Rar4 { index: best.index }),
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

/// rar2john's lines don't all come out: ace3's `rar2john did not finish`, which it gives a tool
/// stopped at its timeout or past 64 MiB of output.
#[derive(Debug, PartialEq, Eq)]
struct DidNotFinish;

/// How many headers `rar5_lines` reads between looks at the deadline.
const HEADERS_PER_DEADLINE_CHECK: u32 = 4096;

/// rar2john's `$rar5$` lines for a RAR5 whose headers aren't encrypted, read from `start`, just past
/// the signature: one for each file or service header with an encryption record that has a password
/// check value (`process_file5`, `read_rar5_header` and `ProcessExtra50` in `src/rar2john.c`, at the
/// checkout `rar2john_format` names). It stops where rar2john does, at the end of the archive or at
/// a header it can't read. A record cut short by the end of the file, from which rar2john would print
/// a line with the bytes it had read before, gives none.
///
/// Each line is `line_bytes` of rar2john's output, and past `MAX_OUTPUT_BYTES` of them, or past
/// `deadline`, it stops with `DidNotFinish`. Zeros read as headers of 5 bytes, so a file is walked
/// a few bytes at a time and the reader moves within its buffer.
fn rar5_lines<R: Read + Seek>(
    reader: R,
    start: u64,
    line_bytes: u64,
    deadline: Instant,
) -> Result<Vec<Rar5Line>, DidNotFinish> {
    const HEAD_ENDARC: u8 = 5;
    let mut reader = Rar5Reader {
        inner: std::io::BufReader::new(reader),
        pos: 0,
        deadline,
        unchecked: 0,
        expired: false,
    };
    let mut lines = Vec::new();
    let mut at = start;
    let mut headers = 0u32;
    while reader.move_to(at) {
        headers = headers.wrapping_add(1);
        if headers.is_multiple_of(HEADERS_PER_DEADLINE_CHECK) && Instant::now() >= deadline {
            return Err(DidNotFinish);
        }
        let header = rar5_header(&mut reader, at, &mut lines);
        if reader.expired {
            return Err(DidNotFinish);
        }
        let Some((kind, next)) = header else {
            break;
        };
        if (lines.len() as u64).saturating_mul(line_bytes) > MAX_OUTPUT_BYTES {
            return Err(DidNotFinish);
        }
        if kind == HEAD_ENDARC {
            break;
        }
        at = next;
    }
    Ok(lines)
}

/// How many bytes `Rar5Reader` reads between looks at the deadline.
const BYTES_PER_DEADLINE_CHECK: u64 = 64 << 10;

/// A buffered reader that knows where it is, so it moves by `seek_relative`, which keeps its
/// buffer where a seek to a position would empty it. Past `deadline`, it fails its next read
/// after every `BYTES_PER_DEADLINE_CHECK` bytes, and says so in `expired`.
struct Rar5Reader<R> {
    inner: std::io::BufReader<R>,
    pos: u64,
    deadline: Instant,
    /// Bytes read since the last look at the deadline.
    unchecked: u64,
    expired: bool,
}

impl<R: Read + Seek> Rar5Reader<R> {
    /// Moves to `at`: false where the reader can't.
    fn move_to(&mut self, at: u64) -> bool {
        let Some(offset) = i64::try_from(i128::from(at) - i128::from(self.pos)).ok() else {
            return false;
        };
        if self.inner.seek_relative(offset).is_err() {
            return false;
        }
        self.pos = at;
        true
    }
}

impl<R: Read> Read for Rar5Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.unchecked >= BYTES_PER_DEADLINE_CHECK {
            self.unchecked = 0;
            if Instant::now() >= self.deadline {
                self.expired = true;
            }
        }
        if self.expired {
            return Err(std::io::Error::other("past the deadline"));
        }
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        self.unchecked += n as u64;
        Ok(n)
    }
}

/// One header's type and where the next starts, adding its line to `lines`: `read_rar5_header`.
fn rar5_header<R: Read + Seek>(
    reader: &mut Rar5Reader<R>,
    at: u64,
    lines: &mut Vec<Rar5Line>,
) -> Option<(u8, u64)> {
    let _crc = read_array::<4>(reader)?;
    let (size, size_len) = read_vint(reader)?;
    let head_size = size.checked_add(4 + size_len)?;
    let header_end = at.checked_add(head_size)?;
    let kind = read_array::<1>(reader)?[0];
    let (flags, _) = read_vint(reader)?;
    let extra_size = if flags & 1 != 0 {
        read_vint(reader)?.0
    } else {
        0
    };
    let data_size = if flags & 2 != 0 {
        read_vint(reader)?.0
    } else {
        0
    };
    // a file or service header
    if kind == 2 || kind == 3 {
        let (file_flags, _) = read_vint(reader)?;
        read_vint(reader)?; // unpacked size
        read_vint(reader)?; // attributes
        if file_flags & 2 != 0 {
            read_array::<4>(reader)?; // mtime
        }
        if file_flags & 4 != 0 {
            read_array::<4>(reader)?; // CRC32
        }
        read_vint(reader)?; // compression
        read_vint(reader)?; // host OS
        let (name_size, _) = read_vint(reader)?;
        let after_name = reader.pos.checked_add(name_size)?;
        if !reader.move_to(after_name) {
            return None;
        }
        if extra_size != 0 {
            // the area ends with the header; rar2john reads on past it (`rar5_crypt_record`)
            let left = header_end.saturating_sub(reader.pos);
            lines.extend(rar5_crypt_record(&mut reader.take(left), extra_size));
        }
    }
    // rar2john reads nothing more of the encryption, main or end header: an encryption header
    // means encrypted headers, which `hash` gives libunrar first
    Some((kind, header_end.checked_add(data_size)?))
}

/// rar2john's bound on a RAR5's iterations' log2: it refuses this and more.
const RAR5_LG2_COUNT_MAX: u8 = 24;

/// The line of an extra area's encryption record: `ProcessExtra50`, which, unlike the format, reads a
/// record's type and then the next record's size from where the type ended, so it finds the
/// encryption record when it comes first, as rar writes it.
///
/// `reader` ends where the header does. rar2john counts down only the area's declared size, which
/// may run past the header, through the headers after it to the end of the file, and so reads a file
/// of such headers in a time that grows with the square of its size. Only a record not wholly
/// inside its header could give rar2john a line this doesn't: rar2john bounds-checks only a
/// record's size and type, not its other fields.
fn rar5_crypt_record<R: Read>(reader: &mut R, extra_size: u64) -> Option<Rar5Line> {
    // rar2john counts the area down in a C `int`
    #[allow(clippy::cast_possible_truncation)]
    let mut left = extra_size as i32;
    loop {
        let (size, len) = read_vint(reader)?;
        if len > 3 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        {
            left = left
                .wrapping_sub(len as i32)
                .wrapping_sub(size as u32 as i32);
        }
        if left < 0 {
            return None;
        }
        let (kind, _) = read_vint(reader)?;
        if kind == 1 {
            read_vint(reader)?; // version
            let (flags, _) = read_vint(reader)?;
            // without a check value rar2john says so on stderr and writes no line
            if flags & 1 == 0 {
                return None;
            }
            let lg2_count = read_array::<1>(reader)?[0];
            if lg2_count >= RAR5_LG2_COUNT_MAX {
                return None;
            }
            let salt = read_array::<16>(reader)?;
            read_array::<16>(reader)?; // the IV
            let check = read_array::<8>(reader)?;
            return Some(Rar5Line {
                lg2_count,
                salt,
                check,
            });
        }
    }
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Option<[u8; N]> {
    let mut buf = [0; N];
    reader.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// RAR5's variable-length integer and the bytes it took, as rar2john's `read_vuint` reads it: at most
/// 10 bytes.
fn read_vint(reader: &mut impl Read) -> Option<(u64, u64)> {
    let mut value = 0u64;
    for i in 0..10u64 {
        let [byte] = read_array::<1>(reader)?;
        value = value.wrapping_add(u64::from(byte & 0x7f) << (7 * i));
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

/// The length of rar2john's line for a file named `name_len` bytes:
/// `<name>:$rar5$16$<salt>$<lg2>$<iv>$8$<check>` and a newline, with a two-digit log2.
fn rar5_line_bytes(name_len: usize) -> u64 {
    name_len as u64 + 98
}

/// The check value John computes for a candidate: PBKDF2-HMAC-SHA256 over 2^lg2_count + 32
/// iterations, its 32 bytes folded into 8 (`rar5_fmt_plug.c`).
/// `rar5_crypt_record` keeps `lg2_count` under `RAR5_LG2_COUNT_MAX`; past 31 it is capped, not a
/// panic.
fn rar5_check(password: &[u8], salt: &[u8; 16], lg2_count: u8) -> [u8; 8] {
    let rounds = 1u32
        .checked_shl(u32::from(lg2_count))
        .map_or(u32::MAX, |n| n.saturating_add(32));
    let mut value = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds, &mut value);
    let mut check = [0u8; 8];
    for (i, byte) in value.iter().enumerate() {
        check[i % 8] ^= byte;
    }
    check
}

/// John's `PLAINTEXT_LENGTH` for its RAR5 format (`rar5_fmt_plug.c`), which doesn't truncate: its
/// wordlist mode skips a longer candidate.
const RAR5_PLAINTEXT_LENGTH: usize = 32;

/// RAR5's lines cracked as John cracks them: each by the first candidate whose check value it holds,
/// of those no longer than `RAR5_PLAINTEXT_LENGTH`.
/// The answer is the last cracked line's, which ace3 reads from `john --show`. A candidate is
/// derived once for each salt and iteration count, which rar gives every file of one run.
fn crack_rar5(lines: &[Rar5Line], candidates: &[String], deadline: Instant) -> Cracked {
    let mut cracked: Vec<Option<&String>> = vec![None; lines.len()];
    for (tried, candidate) in candidates
        .iter()
        .filter(|c| c.len() <= RAR5_PLAINTEXT_LENGTH)
        .enumerate()
    {
        if cracked.iter().all(Option::is_some) {
            break;
        }
        let mut derived = std::collections::HashMap::new();
        for (line, found) in lines.iter().zip(cracked.iter_mut()) {
            if found.is_some() {
                continue;
            }
            let check = match derived.entry((line.lg2_count, line.salt)) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    // an archive crafted with a salt for each of many files costs a derivation each
                    if Instant::now() >= deadline {
                        return Cracked::DeadlineReached {
                            hashes: lines.len(),
                            tried,
                        };
                    }
                    *entry.insert(rar5_check(candidate.as_bytes(), &line.salt, line.lg2_count))
                }
            };
            if check == line.check {
                *found = Some(candidate);
            }
        }
    }
    match cracked.into_iter().rev().flatten().next() {
        Some(password) => Cracked::Matched(password.clone()),
        None => Cracked::Exhausted,
    }
}

/// RAR4's signature, as rar2john and rarfile look for it.
const RAR4_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x00";

/// RAR5's signature, as rar2john and rarfile look for it.
const RAR5_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// How rar2john reads a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rar2johnFormat {
    Rar4,
    /// RAR5, its headers starting at this offset, just past the signature.
    Rar5 {
        start: u64,
    },
}

/// Whether rar2john reads the file as RAR5 or RAR4, or why it reads neither, by its
/// own search (`process_file` and `process_file5` in `src/rar2john.c` of openwall/john's
/// bleeding-jumbo, which ace3's Dockerfile clones with no branch into `john-1.9.0-jumbo-1`; the
/// image's checkout is at `ea6b98c0`, and the 1.9.0-Jumbo-1 tag's `process_file5` has neither the
/// `Not a RAR file` nor the `RE~^` check). `data` is the whole file where it starts `MZ`, and at
/// least its first 8 bytes otherwise. The search differs from rarfile's and libunrar's: it looks
/// past the start only after an `MZ`, and then through the whole file, for RAR4's signature first
/// and RAR5's only where there is none. A file that starts with anything else, such as an image
/// with a RAR appended, which rarfile opens, is "Not a RAR file" to rar2john, and ace3 gives it
/// that error.
fn rar2john_format(data: &[u8]) -> Result<Rar2johnFormat, &'static str> {
    const RAR4: &[u8] = RAR4_SIGNATURE;
    const RAR5: &[u8] = RAR5_SIGNATURE;
    const NOT_A_RAR: &str = "not a RAR file";
    // where the signature ends, searched for from `from`
    let found = |from: usize, magic: &[u8]| {
        data.get(from..)
            .and_then(|rest| memchr::memmem::find(rest, magic))
            .map(|at| from + at + magic.len())
    };
    // rar2john reads the first 7 bytes, then searches the rest
    if data.len() < RAR4.len() {
        return Err(NOT_A_RAR);
    }
    if data.starts_with(b"RE~^") {
        return Err("a RAR older than 1.50");
    }
    if data.starts_with(RAR4) {
        return Ok(Rar2johnFormat::Rar4);
    }
    let sfx = data.starts_with(b"MZ");
    if sfx && found(RAR4.len(), RAR4).is_some() {
        return Ok(Rar2johnFormat::Rar4);
    }
    // process_file5 reads the first 8 bytes, then searches the rest after an `MZ`
    let start = if data.starts_with(RAR5) {
        Some(RAR5.len())
    } else if sfx {
        found(RAR5.len(), RAR5)
    } else {
        None
    };
    match start {
        Some(start) => Ok(Rar2johnFormat::Rar5 {
            start: start as u64,
        }),
        None => Err(NOT_A_RAR),
    }
}

/// Whether libunrar reads the encrypted headers with this password.
fn headers_open(path: &Path, password: &str) -> bool {
    unrar::Archive::with_password(path, password)
        .open_for_processing()
        .is_ok_and(|archive| matches!(archive.read_header(), Ok(Some(_))))
}

/// Whether the RAR4 file at `index` decrypts and unpacks to its CRC with this password.
fn rar4_file_opens(path: &Path, index: usize, password: &str) -> bool {
    let Ok(mut cursor) = unrar::Archive::with_password(path, password).open_for_processing() else {
        return false;
    };
    let mut at = 0;
    loop {
        let Ok(Some(header)) = cursor.read_header() else {
            return false;
        };
        if at == index {
            return header.test().is_ok();
        }
        let Ok(next) = header.skip() else {
            return false;
        };
        cursor = next;
        at += 1;
    }
}

/// The password ace3 would read from John's answer, if any: the candidates in order, until
/// `deadline`.
pub fn crack(path: &Path, hash: &Hash, candidates: &[String], deadline: Instant) -> Cracked {
    match hash {
        Hash::Rar5(lines) => crack_rar5(lines, candidates, deadline),
        Hash::Headers => first_that_opens(candidates, deadline, |p| headers_open(path, p)),
        Hash::Rar4 { index } => {
            first_that_opens(candidates, deadline, |p| rar4_file_opens(path, *index, p))
        }
    }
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
        let Some(hash) = hash(&file.local_path, cracking_deadline(ctx)) else {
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
            Carried::Raised(raised) => {
                // rar.py's except Exception around the wordlist (its 41d44392), before it assigns
                // anything the wordlist gave: `str(e) or type(e).__name__`
                let error = format!(
                    "unable to build the password wordlist: {}",
                    raised.str_or_name()
                );
                return done(details, Vec::new(), Some(error));
            }
            Carried::Body { text, words } => {
                details.email = true;
                details.email_body = Some(text);
                if !words.is_empty() {
                    let found = crack(&file.local_path, &hash, &words, cracking_deadline(ctx))
                        .password(Self::NAME, file.path.as_str(), words.len());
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
    use crate::testing::{later, words};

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
            let hash = hash(&path, later()).expect("a RAR").expect("a hash");
            let later = later();
            let candidates = ["Wr0ngOne".to_owned(), password.to_owned()];
            assert_eq!(
                crack(&path, &hash, &candidates, later).matched(),
                Some(password),
                "{name}"
            );
            assert_eq!(
                crack(&path, &hash, &candidates[..1], later),
                Cracked::Exhausted,
                "{name}"
            );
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
        // ace3 hashes a self-extractor's archive; the image is `an_image_with_a_rar_appended_...`
        for name in ["sfx.exe", "big_sfx.exe"] {
            assert!(
                matches!(hash(&dir.path().join(name), later()), Some(Ok(_))),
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
        let mut files = ace_testkit::sample_and_fixture_files();
        assert!(files.len() > 500, "{} files", files.len());
        let dir = tempfile::tempdir().unwrap();
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        let rar4 = std::fs::read(fixture("rar4.rar")).unwrap();
        let w = TypeTest::BOUND;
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

    /// The timing PLAN.md decision 74 records, which only a release build measures fairly:
    /// `docker compose exec -T dev cargo test --release --locked -p ace-mod-encrypted --lib
    /// rar::tests::time_the_type_test -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_the_type_test() {
        ace_testkit::time_type_test(
            &HAS_RAR_SIGNATURE,
            ace_mod_files::file_type::type_of,
            8 << 20,
        );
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
        // without the declaration, `analyze` would give it a result ace3 doesn't: rar2john's
        assert_eq!(
            hash(&path, later()),
            Some(Err("rar2john failed: a RAR older than 1.50".to_owned()))
        );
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

    /// rar2john finds a self-extractor's archive anywhere after its `MZ` stub, and ace3's rarfile
    /// opens it within the window: a RAR5 after a stub of 1.5 MiB is hashed as RAR5 and cracks.
    #[test]
    fn a_rar5_after_a_long_self_extractor_stub_is_hashed_as_rar5() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sfx.exe");
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        std::fs::write(&path, after(b"MZ\x90\x00\x03\x00", 0, 3 << 19, &rar5)).unwrap();
        let hash = hash(&path, later()).expect("a RAR").expect("a hash");
        assert!(
            matches!(hash, Hash::Rar5(ref lines) if lines.len() == 2),
            "{hash:?}"
        );
        let later = later();
        let found = crack(&path, &hash, &["Rar5Pass".to_owned()], later);
        assert_eq!(found.matched(), Some("Rar5Pass"));
    }

    /// rarfile opens an encrypted RAR appended to an image, but rar2john looks past the start only
    /// after an `MZ`, so ace3 gives it `rar2john failed: ! <path>: Not a RAR file` and tries no
    /// password; here too, in ace-rs's words.
    #[test]
    fn an_image_with_a_rar_appended_is_not_a_rar_to_rar2john() {
        let dir = tempfile::tempdir().unwrap();
        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00";
        for name in ["rar4.rar", "rar5.rar", "rar5_headers.rar"] {
            let path = dir.path().join(format!("{name}.jpg"));
            let rar = std::fs::read(fixture(name)).unwrap();
            std::fs::write(&path, after(jpeg, b' ', 40_000, &rar)).unwrap();
            assert!(libunrar_opens(&path), "{name}");
            assert_eq!(
                hash(&path, later()),
                Some(Err("rar2john failed: not a RAR file".to_owned())),
                "{name}"
            );
        }
    }

    /// rar2john finds a RAR4 after a self-extractor's `MZ` stub, and picks its file by its rule.
    #[test]
    fn a_rar4_self_extractor_is_hashed_as_rar4() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sfx.exe");
        let rar4 = std::fs::read(fixture("rar4.rar")).unwrap();
        std::fs::write(&path, after(b"MZ\x90\x00\x03\x00", 0, 300_000, &rar4)).unwrap();
        let hash = hash(&path, later()).expect("a RAR").expect("a hash");
        assert_eq!(hash, Hash::Rar4 { index: 1 });
        let later = later();
        let found = crack(&path, &hash, &["Rar4Pass".to_owned()], later);
        assert_eq!(found.matched(), Some("Rar4Pass"));
    }

    /// After an `MZ`, rar2john looks for RAR4's signature first, through the whole file, and for
    /// RAR5's only where there is none: ace3's rar2john took this file as RAR4 and failed on the
    /// header after the signature.
    #[test]
    fn after_an_mz_rar2john_looks_for_rar4_first() {
        let rar5 = std::fs::read(fixture("rar5.rar")).unwrap();
        let mut stub = b"MZ\x90\x00\x03\x00".to_vec();
        stub.resize(1000, 0);
        stub.extend(RAR4_SIGNATURE);
        let data = after(&stub, 0, 2000, &rar5);
        assert_eq!(rar2john_format(&data), Ok(Rar2johnFormat::Rar4));
        assert_eq!(
            rar2john_format(&after(b"MZ\x90\x00\x03\x00", 0, 2000, &rar5)),
            Ok(Rar2johnFormat::Rar5 { start: 2008 })
        );
    }

    /// rar2john writes a line for each of a RAR5's encrypted files, John cracks each it can, and
    /// crack_password keeps the last line that names the file: the later file's password whenever it
    /// is among the candidates, in whatever order, as ace3's rar2john and John gave on this fixture
    /// (invoice.txt's password is FirstPw1, readme.txt's SecondPw2).
    #[test]
    fn of_a_rar5s_files_the_last_cracked_ones_password_is_kept() {
        let path = fixture("rar5_two_passwords.rar");
        let hash = hash(&path, later()).expect("a RAR").expect("a hash");
        let later = later();
        for (candidates, password) in [
            (&["Wr0ngOne", "SecondPw2"][..], Some("SecondPw2")),
            (&["FirstPw1", "SecondPw2"], Some("SecondPw2")),
            (&["SecondPw2", "FirstPw1"], Some("SecondPw2")),
            (&["FirstPw1"], Some("FirstPw1")),
            (&["Wr0ngOne"], None),
        ] {
            assert_eq!(
                crack(&path, &hash, &words(candidates), later).matched(),
                password,
                "{candidates:?}"
            );
        }
    }

    /// The lines are rar2john's: its output on each fixture, from ace3's image, as salt, iterations'
    /// log2 and check value.
    #[test]
    fn a_rar5s_lines_are_rar2johns() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        for (name, lines) in [
            (
                "rar5.rar",
                &[
                    ("3dcdd0e46bc4f246312ecc442f4c060a", "389431bc1ba66b48"),
                    ("3dcdd0e46bc4f246312ecc442f4c060a", "389431bc1ba66b48"),
                ][..],
            ),
            (
                "rar5_solid.rar",
                &[
                    ("6b9ce784e9ae66b8bbcb0851f28e8655", "76d12eae64e45214"),
                    ("6b9ce784e9ae66b8bbcb0851f28e8655", "76d12eae64e45214"),
                ],
            ),
            (
                "rar5_two_passwords.rar",
                &[
                    ("8c666ca1a28fbf57a5ba2eea9654f5b5", "e0e2020e2457e559"),
                    ("8c666ca1a28fbf57a5ba2eea9654f5b5", "2fa7068e17f34e4c"),
                ],
            ),
        ] {
            let Some(Ok(Hash::Rar5(got))) = hash(&fixture(name), later()) else {
                panic!("{name}: no RAR5 lines");
            };
            let got: Vec<_> = got
                .iter()
                .map(|l| (l.lg2_count, l.salt.to_vec(), l.check.to_vec()))
                .collect();
            let want: Vec<_> = lines
                .iter()
                .map(|(salt, check)| (15, hex(salt), hex(check)))
                .collect();
            assert_eq!(got, want, "{name}");
        }
    }

    fn lines_of(data: &[u8]) -> Result<Vec<Rar5Line>, DidNotFinish> {
        rar5_lines(std::io::Cursor::new(data), 8, rar5_line_bytes(8), later())
    }

    /// `rar5.rar` and where each of its two encryption records' salts starts: the flags byte is 2
    /// before, the iterations' log2 1 before.
    fn rar5_records() -> (Vec<u8>, [usize; 2]) {
        let data = std::fs::read(fixture("rar5.rar")).unwrap();
        let salt = b"\x3d\xcd\xd0\xe4\x6b\xc4\xf2\x46\x31\x2e\xcc\x44\x2f\x4c\x06\x0a";
        let first = memchr::memmem::find(&data, salt).unwrap();
        let second = first + 1 + memchr::memmem::find(&data[first + 1..], salt).unwrap();
        (data, [first, second])
    }

    /// rar2john refuses an iteration count of 2^24 or more, and writes no line for it; 2^23 it takes.
    #[test]
    fn rar2john_takes_a_rar5s_iterations_up_to_2_to_the_23() {
        let (data, [first, _]) = rar5_records();
        let all = lines_of(&data).unwrap();
        let mut altered = data.clone();
        altered[first - 1] = 24;
        assert_eq!(lines_of(&altered).unwrap(), all[1..]);
        altered[first - 1] = 23;
        let lines = lines_of(&altered).unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].lg2_count, 23);
        assert_eq!(lines[1], all[1]);
    }

    /// rar2john writes no line for an encryption record without a check value.
    #[test]
    fn a_rar5_record_without_a_check_value_gives_no_line() {
        let (data, [first, _]) = rar5_records();
        let all = lines_of(&data).unwrap();
        let mut altered = data.clone();
        assert_eq!(altered[first - 2] & 1, 1);
        altered[first - 2] &= !1;
        assert_eq!(lines_of(&altered).unwrap(), all[1..]);
    }

    /// A file cut anywhere gives the lines of the records before the cut, and no panic.
    #[test]
    fn every_prefix_of_a_rar5_gives_a_prefix_of_its_lines() {
        let (data, _) = rar5_records();
        let all = lines_of(&data).unwrap();
        assert_eq!(all.len(), 2);
        for len in 0..=data.len() {
            let lines = lines_of(&data[..len]).unwrap();
            assert!(all.starts_with(&lines), "{len}");
        }
    }

    /// rar2john's `read_vuint` reads at most 10 bytes.
    #[test]
    fn a_vint_ends_within_ten_bytes() {
        let mut ten = vec![0x80; 9];
        ten.push(0x01);
        assert_eq!(
            read_vint(&mut std::io::Cursor::new(&ten)),
            Some((1 << 63, 10))
        );
        let mut eleven = vec![0x80; 10];
        eleven.push(0x01);
        assert_eq!(read_vint(&mut std::io::Cursor::new(&eleven)), None);
    }

    /// Zeros read as 5-byte headers of type 0, which rar2john walks to the end of the file: the
    /// lines before them are its answer, unless the deadline comes first.
    #[test]
    fn zeros_after_a_rar5s_headers_are_walked_until_the_deadline() {
        let rar = std::fs::read(fixture("rar5_two_passwords.rar")).unwrap();
        // without the end of archive header, its last 8 bytes
        let mut data = rar[..rar.len() - 8].to_vec();
        data.resize(data.len() + (50 << 20), 0);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zeros.rar");
        std::fs::write(&path, &data).unwrap();
        assert!(matches!(
            hash(&path, later()),
            Some(Ok(Hash::Rar5(ref lines))) if lines.len() == 2
        ));
        assert_eq!(
            hash(&path, Instant::now()),
            Some(Err("rar2john did not finish".to_owned()))
        );
    }

    /// Headers of 18 bytes, each declaring an extra area of 2^31 - 1 bytes: an area read past its
    /// header's end would re-read the rest of the file for each header. Each stays within its
    /// header, so the walk ends with the two lines before them, which ace3's rar2john gives on
    /// 64 KiB and 256 KiB of them (and, its reading of the areas growing with the square of the
    /// file's size, doesn't finish in 120 s on 1 MiB).
    #[test]
    fn a_rar5_headers_extra_area_is_read_only_within_the_header() {
        let rar = std::fs::read(fixture("rar5_two_passwords.rar")).unwrap();
        let mut data = rar[..rar.len() - 8].to_vec();
        let header = [
            0, 0, 0, 0, 0x0d, 0x02, 0x01, 0xff, 0xff, 0xff, 0xff, 0x07, 0, 0, 0, 0, 0, 0,
        ];
        while data.len() < 4 << 20 {
            data.extend(header);
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overlapping.rar");
        std::fs::write(&path, &data).unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = hash(&path, Instant::now() + Duration::from_secs(1));
            // the receiver is gone only when the hang guard has already failed the test
            let _ignored = sent.send(result);
        });
        // a hang guard: the walk takes well under a second
        let result = received
            .recv_timeout(Duration::from_secs(60))
            .expect("hash returned");
        assert!(
            matches!(result, Some(Ok(Hash::Rar5(ref lines))) if lines.len() == 2),
            "{result:?}"
        );
    }

    /// One header of 2 MiB whose extra area is a megabyte of empty records: the deadline is looked
    /// at as its bytes are read, not only between headers.
    #[test]
    fn a_rar5_header_read_past_the_deadline_doesnt_finish() {
        let mut data = vec![0, 0, 0, 0, 0x80, 0x80, 0x80, 0x01, 0x02, 0x01];
        data.extend([0xff, 0xff, 0xff, 0xff, 0x07, 0, 0, 0, 0, 0, 0]);
        data.resize(1 << 20, 0);
        let read = |deadline| rar5_lines(std::io::Cursor::new(&data), 0, 100, deadline);
        assert_eq!(read(later()), Ok(Vec::new()));
        assert_eq!(read(Instant::now()), Err(DidNotFinish));
    }

    /// ace3 stops rar2john past 64 MiB of output: here, past `MAX_OUTPUT_BYTES` of lines.
    #[test]
    fn rar5_lines_past_rar2johns_output_limit_dont_finish() {
        let (data, _) = rar5_records();
        let read = |line_bytes| rar5_lines(std::io::Cursor::new(&data), 8, line_bytes, later());
        assert_eq!(read(MAX_OUTPUT_BYTES / 2).map(|l| l.len()), Ok(2));
        assert_eq!(read(MAX_OUTPUT_BYTES / 2 + 1), Err(DidNotFinish));
    }

    /// A candidate is derived once for each salt: of two lines with their own salts, each cracks with
    /// its own password, and the later one's is kept.
    #[test]
    fn rar5_lines_with_their_own_salts_crack_each_with_its_own_password() {
        let first = lines_of(&std::fs::read(fixture("rar5.rar")).unwrap()).unwrap()[0];
        let second = lines_of(&std::fs::read(fixture("rar5_solid.rar")).unwrap()).unwrap()[0];
        assert_ne!(first.salt, second.salt);
        let lines = [first, second];
        assert_eq!(
            crack_rar5(&lines, &words(&["Rar5Pass", "Rar5Sold"]), later()).matched(),
            Some("Rar5Sold")
        );
        assert_eq!(
            crack_rar5(&lines, &words(&["Rar5Pass"]), later()).matched(),
            Some("Rar5Pass")
        );
        // the first candidate is derived on each salt, and cracks the second line
        assert_eq!(
            crack_rar5(&lines, &words(&["Rar5Sold", "Rar5Pass"]), later()).matched(),
            Some("Rar5Sold")
        );
    }

    /// John's RAR5 format skips a candidate over 32 bytes, which ace3's John, run on a RAR5 whose
    /// password is 33 bytes, didn't crack with that password.
    #[test]
    fn a_rar5_candidate_over_32_bytes_isnt_tried() {
        let salt = [7; 16];
        for (password, cracks) in [("a".repeat(32), true), ("a".repeat(33), false)] {
            let line = Rar5Line {
                lg2_count: 0,
                salt,
                check: rar5_check(password.as_bytes(), &salt, 0),
            };
            let found = crack_rar5(&[line], std::slice::from_ref(&password), later());
            assert_eq!(found.matched().is_some(), cracks, "{}", password.len());
        }
    }

    /// The timing docs/measurements/encrypted.md records, which only a release build measures
    /// fairly: `docker compose exec -T dev cargo test --release --locked -p ace-mod-encrypted --lib
    /// rar::tests::time_the_rar5_check -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_the_rar5_check() {
        let path = fixture("rar5.rar");
        let Some(Ok(Hash::Rar5(lines))) = hash(&path, later()) else {
            panic!("no RAR5 lines");
        };
        let candidates: Vec<String> = (0..200).map(|i| format!("wrong{i}")).collect();
        let per_candidate = |run: &dyn Fn()| {
            let start = Instant::now();
            run();
            start.elapsed().as_secs_f64() * 1000.0 / candidates.len() as f64
        };
        let (mut libunrar, mut ours) = (Vec::new(), Vec::new());
        for _ in 0..5 {
            libunrar.push(per_candidate(&|| {
                for candidate in &candidates {
                    let archive = unrar::Archive::with_password(&path, candidate.as_str())
                        .open_for_processing()
                        .unwrap();
                    let header = archive.read_header().unwrap().unwrap();
                    assert!(header.test().is_err());
                }
            }));
            ours.push(per_candidate(&|| {
                assert_eq!(crack_rar5(&lines, &candidates, later()), Cracked::Exhausted);
            }));
        }
        for (name, mut times) in [("libunrar", libunrar), ("crack_rar5", ours)] {
            times.sort_by(f64::total_cmp);
            eprintln!(
                "{name}: median {:.2} ms a candidate ({:.2}-{:.2}), 5 runs of {}",
                times[2],
                times[0],
                times[4],
                candidates.len()
            );
        }
    }

    /// The task's deadline reaches the hashing too, so a RAR5's cracking past it is shown here,
    /// with a deadline the hashing doesn't share: rar5.rar's two files are two lines.
    #[test]
    fn no_rar5_candidate_is_tried_past_the_deadline_and_that_is_logged() {
        let path = fixture("rar5.rar");
        let hash = hash(&path, later()).expect("a RAR").expect("a hash");
        let candidates = words(&["Rar5Pass", "Wr0ngOne"]);
        let cracked = crack(&path, &hash, &candidates, Instant::now());
        assert_eq!(
            cracked,
            Cracked::DeadlineReached {
                hashes: 2,
                tried: 0
            }
        );
        let (password, logs) = ace_testkit::capture_logs(|| {
            cracked.password(RarEncryptionAnalyzer::NAME, "invoice.rar", candidates.len())
        });
        assert_eq!(password, None);
        crate::testing::assert_one_deadline_warning(
            &logs,
            &[
                "module=\"rar_encryption_analyzer\"",
                "path=\"invoice.rar\"",
                "hashes=2",
                "candidates=2",
                "tried=0",
            ],
        );
    }

    /// A RAR4 gives one line, the file rar2john's rule picks, here readme.txt: John never tries
    /// invoice.txt, as ace3's rar2john and John gave on this fixture.
    #[test]
    fn of_a_rar4s_files_only_the_one_rar2john_picks_is_cracked() {
        let path = fixture("rar4_two_passwords.rar");
        let hash = hash(&path, later()).expect("a RAR").expect("a hash");
        let later = later();
        for (candidates, password) in [
            (&["Wr0ngOne", "SecondPw2"][..], Some("SecondPw2")),
            (&["FirstPw1", "SecondPw2"], Some("SecondPw2")),
            (&["FirstPw1"], None),
        ] {
            assert_eq!(
                crack(&path, &hash, &words(candidates), later).matched(),
                password,
                "{candidates:?}"
            );
        }
    }

    /// The password found opens one file and not the other, so unrar fails and ace3 adds nothing:
    /// it keeps the password, with unrar's failure as the error.
    #[test]
    fn a_rar5_whose_files_have_two_passwords_keeps_the_password_and_adds_nothing() {
        let (harness, _dir) =
            crate::testing::emailed::<RarEncryptionAnalyzer>("Use SecondPw2 to open it\n");
        let file = harness
            .file("invoice.rar", fixture("rar5_two_passwords.rar"), &[])
            .unwrap();
        let Outcome::Done(result) = harness.run_parser(file).unwrap() else {
            panic!("not done");
        };
        assert_eq!(result.details.password.as_deref(), Some("SecondPw2"));
        assert_eq!(
            result.error.as_deref(),
            Some("unrar could not extract the archive")
        );
        assert!(result.files.is_empty());
    }

    #[test]
    fn a_rar_with_no_password_isnt_one() {
        let path = ace_testkit::samples_dir().join("ace3/archive/test.r07");
        assert_eq!(hash(&path, later()), None);
    }

    /// At the deadline the result is ace3's when John is stopped, no password and no error, and a
    /// WARN says why. A RAR4 is one hash, the file rar2john picks.
    #[test]
    fn the_deadline_reached_by_a_rar4_is_logged_and_the_result_has_no_password() {
        let (harness, _dir) = crate::testing::emailed::<RarEncryptionAnalyzer>("Rar4Pass\n");
        let harness = harness.timeout(Duration::ZERO);
        let file = harness
            .file("invoice.rar", fixture("rar4.rar"), &[])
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
            Some("Rar Encryption Analysis: password not available")
        );
        // the word and its 14 substrings of 4 to 7 characters
        crate::testing::assert_one_deadline_warning(
            &logs,
            &[
                "module=\"rar_encryption_analyzer\"",
                "path=\"invoice.rar\"",
                "hashes=1",
                "candidates=15",
                "tried=0",
            ],
        );
    }

    /// html2text raises an AssertionError, which has no text, on `<ol start>`: the record names its
    /// kind, and the result has ace3's words.
    #[test]
    fn a_wordlist_that_raises_an_assertion_logs_its_kind() {
        let (harness, _dir) = crate::testing::emailed_parts::<RarEncryptionAnalyzer>(&[
            (b"plain", false),
            (b"<ol start>", true),
        ]);
        let file = harness
            .file("invoice.rar", fixture("rar4.rar"), &[])
            .expect("a file");
        let (outcome, logs) = ace_testkit::capture_logs(|| harness.run_parser(file));
        let Outcome::Done(result) = outcome.expect("runs") else {
            panic!("not done");
        };
        assert_eq!(
            result.error.as_deref(),
            Some("unable to build the password wordlist: AssertionError")
        );
        crate::testing::assert_wordlist_assertion_logged(&logs, "invoice.rar");
    }
}
