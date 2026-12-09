//! Python's `re` pattern syntax where Rust's `regex` reads the same text another way, for patterns
//! ace3's users write for Python (a hunt's `ignored_values`, a correlation's `regex`, a module's
//! mapping).
//!
//! [`translate`] covers two differences found in ace3's patterns so far:
//! - Python's `sre_parse` reads a `{` as a quantifier only when what follows is `m}`, `m,}`, `,n}`
//!   or `m,n}` with `m` and `n` digits, and as a literal `{` otherwise, so `{PII Removed}` matches
//!   its own text. Rust's `regex` refuses such a pattern ("repetition quantifier expects a valid
//!   decimal").
//! - Python's `(?#...)` inline comments (where `\` escapes the next character inside the comment
//!   and the first unescaped `)` ends it), which Rust's `regex` rejects. An unclosed `(?#` is left
//!   untouched so `regex` still rejects the invalid pattern.
//!
//! Other differences (Python's `\Z`, lookarounds, backreferences) aren't translated: a pattern
//! using them still fails to compile, or matches as Rust reads it.

/// `pattern`, a Python `re` pattern, as Rust's `regex` reads the same thing: each `{` Python takes
/// as a literal escaped, a quantifier with no lower bound (`{,n}`) given Python's lower bound (0),
/// and closed `(?#...)` inline comments stripped. Escapes and character classes are copied as they
/// are.
pub fn translate(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 4);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                out.push('\\');
                if let Some(&next) = chars.get(i + 1) {
                    out.push(next);
                }
                i += 2;
            }
            '[' => {
                // a class runs to its first unescaped `]`, a `]` first in it (after any `^`)
                // being a literal, as sre_parse reads it
                let start = i;
                i += 1;
                if chars.get(i) == Some(&'^') {
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    i += 1;
                }
                while i < chars.len() && chars[i] != ']' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                let end = (i + 1).min(chars.len());
                out.extend(&chars[start..end]);
                i = end;
            }
            '(' if chars.get(i + 1) == Some(&'?') && chars.get(i + 2) == Some(&'#') => {
                // Python's `re._parser` skips `\x` pairs inside `(?#...)` and stops at the first
                // unescaped `)`. Leave an unclosed comment intact so `regex` still rejects it.
                let mut j = i + 3;
                let mut closed = false;
                while j < chars.len() {
                    if chars[j] == '\\' {
                        j = (j + 2).min(chars.len());
                    } else if chars[j] == ')' {
                        j += 1;
                        closed = true;
                        break;
                    } else {
                        j += 1;
                    }
                }
                if closed {
                    i = j;
                } else {
                    out.push('(');
                    i += 1;
                }
            }
            '{' => match quantifier(&chars[i + 1..]) {
                Some((lo, hi, len)) => {
                    out.push('{');
                    out.push_str(if lo.is_empty() { "0" } else { &lo });
                    if let Some(hi) = hi {
                        out.push(',');
                        out.push_str(&hi);
                    }
                    out.push('}');
                    i += 1 + len;
                }
                None => {
                    out.push_str("\\{");
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The quantifier `rest` starts with, after its `{`, as sre_parse reads one: its lower bound, its
/// upper bound when there's a comma (empty for none), and the characters it takes, its `}`
/// included. None when Python reads the `{` as a literal, `{}` among them.
fn quantifier(rest: &[char]) -> Option<(String, Option<String>, usize)> {
    let digits = |from: usize| -> String {
        rest[from..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .collect()
    };
    if rest.first() == Some(&'}') {
        return None;
    }
    let lo = digits(0);
    let mut at = lo.len();
    let hi = if rest.get(at) == Some(&',') {
        let hi = digits(at + 1);
        at += 1 + hi.len();
        Some(hi)
    } else {
        None
    };
    (rest.get(at) == Some(&'}')).then(|| (lo, hi, at + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each pattern as Rust's regex must read it to match what Python's re matches. The cases were
    /// checked against Python 3.14's `re.fullmatch` in ace3's dev container.
    #[test]
    fn braces_python_reads_as_literals_are_escaped() {
        for (python, rust) in [
            ("{PII Removed}", r"\{PII Removed}"),
            ("", ""),
            ("a{2}", "a{2}"),
            ("a{2,}", "a{2,}"),
            ("a{2,3}", "a{2,3}"),
            ("a{,3}", "a{0,3}"),
            ("a{,}", "a{0,}"),
            ("a{}", r"a\{}"),
            ("a{x}", r"a\{x}"),
            ("a{2", r"a\{2"),
            ("a{2,x}", r"a\{2,x}"),
            (r"\{x}", r"\{x}"),
            ("[{]x}", "[{]x}"),
            ("[]{]{", r"[]{]\{"),
            ("[^]{]{", r"[^]{]\{"),
            (r"[\]{]{", r"[\]{]\{"),
            ("(?s).*\\n.*", "(?s).*\\n.*"),
            (
                "ff000000-0000-0000-0000-000000000000",
                "ff000000-0000-0000-0000-000000000000",
            ),
            ("é{x}", r"é\{x}"),
        ] {
            assert_eq!(translate(python), rust, "{python:?}");
            assert!(regex::Regex::new(&translate(python)).is_ok(), "{python:?}");
        }
    }

    /// What ace3 does with a hunt's `ignored_values: ["{PII Removed}"]`: the value is ignored, and
    /// nothing else is.
    #[test]
    fn a_literal_brace_pattern_matches_its_own_text() {
        let ignored = regex::Regex::new(&format!(r"\A(?:{})\z", translate("{PII Removed}")))
            .expect("compiles");
        assert!(ignored.is_match("{PII Removed}"));
        assert!(!ignored.is_match("PII Removed"));
        assert!(!ignored.is_match("{PII Removed} "));
    }

    /// Python's `(?#...)` inline comments are stripped, matching `re._parser` (escaped `\)` stays
    /// inside the comment, `\\` before `)` closes it, `[...]` and `\(` are left alone, and an
    /// unclosed comment stays invalid so `regex` rejects it).
    #[test]
    fn python_inline_comments_are_stripped() {
        for (python, rust) in [
            ("^HOST01$(?#Alice)", "^HOST01$"),
            (
                r"@contractor\.example$(?#Vendor - ref: https://example.test/a?id=1)",
                r"@contractor\.example$",
            ),
            (r"a(?#comment\))b", "ab"),
            (r"a(?#comment\\)b", "ab"),
            ("a(?#c)+", "a+"),
            ("[(?#)]", "[(?#)]"),
            (r"\(\?#x\)", r"\(\?#x\)"),
            ("(?#first)foo(?#second)bar", "foobar"),
        ] {
            assert_eq!(translate(python), rust, "{python:?}");
            assert!(regex::Regex::new(&translate(python)).is_ok(), "{python:?}");
        }
        // Unclosed inline comments remain invalid so callers still reject them.
        for bad in ["a(?#unclosed", r"a(?#unclosed\)"] {
            assert!(regex::Regex::new(&translate(bad)).is_err(), "{bad:?}");
        }
    }
}
