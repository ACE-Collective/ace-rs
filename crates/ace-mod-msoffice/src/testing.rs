//! What this crate's tests and ace-mod-encrypted's share (the `testing` feature).

use std::fs;
use std::path::Path;

use ace_sdk::{CarryingEmail, EmailBodyPart};

/// An email with these body parts, each its bytes and whether it is HTML, written to `dir` as the
/// core writes a carrying email's parts.
///
/// # Panics
///
/// When a part can't be written.
pub fn email_with(dir: &Path, parts: &[(&[u8], bool)]) -> CarryingEmail {
    CarryingEmail::Parts(
        parts
            .iter()
            .enumerate()
            .map(|(index, (text, html))| {
                let path = dir.join(format!("email_body.{index}"));
                fs::write(&path, text).expect("written");
                EmailBodyPart { path, html: *html }
            })
            .collect(),
    )
}
