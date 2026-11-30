//! Python's `fnmatch`: `translate`, which turns a shell glob into a regular expression, and
//! `fnmatch`, which matches a name against one as `fnmatch.fnmatch` does on POSIX, where
//! `os.path.normcase` changes nothing, so the match is case-sensitive.

/// `fnmatch.fnmatch(name, pattern)` on POSIX: what the regex `translate` gives would match.
///
/// It matches without compiling that regex. Python caches each compiled pattern; compiling it on
/// every call cost about 20 µs a pattern, and the core checks a declaration's globs for every file
/// it queues, as a parser task, a fresh process, does again. Every token but `*` takes one
/// character, so going back to the last `*` on a mismatch is enough, and a match costs at most the
/// name's length times the pattern's, however many `*`s a pattern has.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let (mut p, mut n) = (0, 0);
    // after the last `*`: where its pattern resumes, and where in the name its run ends
    let mut star = None;
    while let Some(c) = name[n..].chars().next() {
        let next = match pattern[p..].chars().next() {
            Some('*') => {
                p += 1;
                star = Some((p, n));
                continue;
            }
            Some('?') => Some(p + 1),
            Some('[') => match set_end(pattern, p) {
                Some(end) => set_matches(&pattern[p + 1..end], c).then_some(end + 1),
                // an unclosed `[` is itself
                None => (c == '[').then_some(p + 1),
            },
            Some(literal) => (literal == c).then_some(p + literal.len_utf8()),
            None => None,
        };
        match (next, star) {
            (Some(next), _) => {
                p = next;
                n += c.len_utf8();
            }
            (None, Some((resume, run_end))) => {
                // the `*` takes one more character and the rest is tried again after it
                let run_end = run_end + name[run_end..].chars().next().map_or(0, char::len_utf8);
                p = resume;
                n = run_end;
                star = Some((resume, run_end));
            }
            (None, None) => return false,
        }
    }
    pattern[p..].bytes().all(|b| b == b'*')
}

/// The `]` closing the set that opens at `open`, found as `translate` finds it: a `]` straight
/// after the `[` or `[!` is a member.
fn set_end(pattern: &str, open: usize) -> Option<usize> {
    let p = pattern.as_bytes();
    let mut j = open + 1;
    if p.get(j) == Some(&b'!') {
        j += 1;
    }
    if p.get(j) == Some(&b']') {
        j += 1;
    }
    p.get(j..)?.iter().position(|&b| b == b']').map(|at| j + at)
}

/// Whether `c` is in a set's text, as `set` reads it: `!` first negates it, `a-z` is a range, and
/// every other character is itself. A reversed range has no members, and Python deletes it from the
/// text before it looks for the `!`, so a `!` that only reversed ranges come before negates the set.
fn set_matches(stuff: &str, c: char) -> bool {
    let (mut negated, body) = match stuff.strip_prefix('!') {
        Some(body) => (true, body),
        None => (false, stuff),
    };
    let mut rest = body.chars();
    let mut member = false;
    // nothing kept yet, so a `!` would be first; and whether a reversed range was deleted before it
    let (mut at_start, mut deleted) = (!negated, false);
    while let Some(lo) = rest.next() {
        let mut ahead = rest.clone();
        let hi = match ahead.next() {
            Some('-') => ahead.next(),
            _ => None,
        };
        if hi.is_some() {
            rest = ahead;
        }
        let bang_first = at_start && deleted && lo == '!';
        match hi {
            Some(hi) if lo > hi => {
                deleted |= at_start;
                continue;
            }
            // `[z-a!-x]` reads as `[^-x]`: the `-` after the `!` is itself
            Some(hi) if bang_first => {
                negated = true;
                member |= c == '-' || c == hi;
            }
            Some(hi) => member |= (lo..=hi).contains(&c),
            None if bang_first => negated = true,
            None => member |= lo == c,
        }
        at_start = false;
    }
    member != negated
}

/// `fnmatch.translate(pattern)`: `*` any run, `?` any one character, `[...]` a set (`[!...]`
/// its complement), anything else itself, anchored at both ends, `.` matching a newline.
pub fn translate(pattern: &str) -> String {
    let p: Vec<char> = pattern.chars().collect();
    // fnmatch matches from the start, as `re.match` does
    let mut out = String::from("\\A(?s:");
    let mut i = 0;
    let mut last_star = false;
    while i < p.len() {
        let c = p[i];
        i += 1;
        match c {
            '*' => {
                if !last_star {
                    out.push_str(".*");
                }
                last_star = true;
                continue;
            }
            '?' => out.push('.'),
            '[' => {
                let mut j = i;
                if j < p.len() && p[j] == '!' {
                    j += 1;
                }
                if j < p.len() && p[j] == ']' {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    out.push_str("\\[");
                } else {
                    let stuff: Vec<char> = p[i..j].to_vec();
                    i = j + 1;
                    out.push_str(&set(&stuff));
                }
            }
            c => out.push_str(&regex::escape(&c.to_string())),
        }
        last_star = false;
    }
    out.push_str(")\\z");
    out
}

/// A `[...]` set's text as a Rust class, read as Python's `translate` reads it: `!` first negates
/// it, `a-z` is a range, and every other character is itself. Python splits the text into chunks at
/// the hyphens that make ranges and deletes each reversed range, then looks for the `!`, so a `!`
/// the deletions leave first negates the set.
fn set(stuff: &[char]) -> String {
    let chunks = chunks(stuff);
    match chunks.as_slice() {
        // an empty set never matches
        [only] if only.is_empty() => return "[^\\s\\S]".to_owned(),
        [only] if only == &['!'] => return ".".to_owned(),
        _ => {}
    }
    let escape = |c: char| -> String {
        if c.is_alphanumeric() {
            c.to_string()
        } else {
            format!("\\x{{{:x}}}", c as u32)
        }
    };
    let negated = chunks[0].first() == Some(&'!');
    let mut class = String::new();
    for (n, chunk) in chunks.iter().enumerate() {
        let chunk = if n == 0 && negated {
            &chunk[1..]
        } else {
            chunk
        };
        if n > 0 {
            // Python's `[^-x]`: a hyphen straight after the negation is itself
            if n == 1 && negated && chunks[0].len() == 1 {
                class.push_str(&escape('-'));
            } else {
                class.push('-');
            }
        }
        for &c in chunk {
            class.push_str(&escape(c));
        }
    }
    format!("[{}{class}]", if negated { "^" } else { "" })
}

/// Python's chunks of a set's text: the text between the hyphens that make ranges, with each
/// reversed range deleted. Every character in a chunk is itself; between two chunks is a range
/// from the last character of one to the first of the next.
fn chunks(stuff: &[char]) -> Vec<Vec<char>> {
    if !stuff.contains(&'-') {
        return vec![stuff.to_vec()];
    }
    let mut chunks = Vec::new();
    let mut start = 0;
    // a hyphen first, or straight after a negating `!`, is itself
    let mut k = if stuff[0] == '!' { 2 } else { 1 };
    while let Some(at) = stuff
        .get(k..)
        .and_then(|s| s.iter().position(|&c| c == '-'))
    {
        let hyphen = k + at;
        chunks.push(stuff[start..hyphen].to_vec());
        start = hyphen + 1;
        // the range's high end, and the character after it, start no range
        k = hyphen + 3;
    }
    match chunks.last_mut() {
        // a hyphen last is itself
        Some(last) if start == stuff.len() => last.push('-'),
        _ => chunks.push(stuff[start..].to_vec()),
    }
    for k in (1..chunks.len()).rev() {
        if chunks[k - 1].last() > chunks[k].first() {
            let next = chunks.remove(k);
            let prev = &mut chunks[k - 1];
            prev.pop();
            prev.extend_from_slice(&next[1..]);
        }
    }
    chunks
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use super::*;

    #[test]
    fn globs_match_as_fnmatch_does() {
        assert!(fnmatch("/data/a.pcap", "*.pcap"));
        assert!(!fnmatch(
            "/data/email.rfc822.combined",
            "email.rfc822.combined"
        ));
        assert!(fnmatch(
            "a.xlsx.extracted/xl/drawings/d.xml",
            "*/xl/drawings/*"
        ));
        assert!(fnmatch("a\nb", "a*b"));
        assert!(!fnmatch("A.PCAP", "*.pcap"));
        assert!(fnmatch("x1", "x[0-9]"));
        assert!(fnmatch("x!", "x[!a]"));
    }

    #[test]
    fn sets_read_as_translate_reads_them() {
        // `]` first is a member, and `-` first or last is itself
        assert!(fnmatch("]", "[]]"));
        assert!(!fnmatch("]", "[!]a]"));
        assert!(fnmatch("b", "[!]a]"));
        assert!(fnmatch("-", "[-a]") && fnmatch("-", "[a-]"));
        // an unclosed `[` is itself
        assert!(fnmatch("[a", "[a") && !fnmatch("a", "[a"));
        // a reversed range has no members, and a set left with none matches nothing
        assert!(!fnmatch("m", "[z-a]") && fnmatch("m", "[!z-a]"));
        // after a range, the next `-` starts a member, not a range
        assert!(fnmatch("-", "[a-c-e]") && !fnmatch("d", "[a-c-e]"));
        // a backslash is itself
        assert!(fnmatch("\\", "[\\]") && fnmatch("\\", "\\"));
        // `?` and a set take one character, not one byte
        assert!(fnmatch("é", "?") && fnmatch("é", "[à-ê]") && !fnmatch("é", "[!é]"));
    }

    #[test]
    fn a_bang_left_first_by_a_reversed_range_negates_the_set() {
        // Python deletes a reversed range from the set's text, then reads a `!` left first as the
        // negation, so `[z-a!y]` is `[^y]`. Each row is what Python 3.14's `fnmatchcase` says.
        let cases = [
            ("[z-a!y]", "y", false),
            ("[z-a!y]", "!", true),
            ("[z-a!y]", "b", true),
            ("[[-!!]", "!", true),
            ("[[-!!]", "b", true),
            // the `!` was a range's low end, so the `-` after it is a member
            ("[z-a!-x]", "-", false),
            ("[z-a!-x]", "x", false),
            ("[z-a!-x]", "!", true),
            ("[z-a!-x]", "b", true),
            // two reversed ranges in a row leave the `!` first
            ("[z-ay-b!]", "!", true),
            ("[z-ay-b!]", "b", true),
            // a reversed range that takes the `!` with it leaves nothing to match
            ("[z-a!- ]", "!", false),
            ("[z-a!- ]", "b", false),
            // a set negated already reads a later `!` as a member
            ("[!z-a!y]", "!", false),
            ("[!z-a!y]", "y", false),
            ("[!z-a!y]", "b", true),
        ];
        for (pattern, name, want) in cases {
            assert_eq!(
                fnmatch(name, pattern),
                want,
                "fnmatch({name:?}, {pattern:?})"
            );
            let re = Regex::new(&translate(pattern)).expect(pattern);
            assert_eq!(
                re.is_match(name),
                want,
                "translate({pattern:?}) on {name:?}"
            );
        }
    }

    #[test]
    fn many_stars_on_a_long_name_end() {
        // a backtracking matcher would try every way to split the name among the stars
        let name = "a".repeat(10_000);
        assert!(!fnmatch(&name, "*a*a*a*a*a*a*a*a*a*a*a*a*b"));
        assert!(fnmatch(&name, "*a*a*a*a*a*a*a*a*a*a*a*a*a"));
    }

    /// xorshift64*, so the cases are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
        }

        fn string(&mut self, alphabet: &[char], max: usize) -> String {
            let len = self.below(max + 1);
            (0..len)
                .map(|_| alphabet[self.below(alphabet.len())])
                .collect()
        }
    }

    /// A name the pattern may match: each wildcard replaced by something it could stand for.
    fn near_miss(rng: &mut Rng, pattern: &str, alphabet: &[char]) -> String {
        let mut out = String::new();
        for c in pattern.chars() {
            match c {
                '*' => out.push_str(&rng.string(alphabet, 3)),
                '?' | '[' | ']' | '!' | '-' if rng.below(2) == 0 => {
                    out.push(alphabet[rng.below(alphabet.len())]);
                }
                c => out.push(c),
            }
        }
        out
    }

    #[test]
    fn matches_what_the_translated_regex_matches() {
        let pattern_chars: Vec<char> = "*?[]!-/\\.\nabcé".chars().collect();
        let name_chars: Vec<char> = "[]!-/\\.\nabcdé*?".chars().collect();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let (mut cases, mut matched) = (0, 0);
        let mut differ = Vec::new();
        for _ in 0..20_000 {
            let pattern = rng.string(&pattern_chars, 10);
            let Ok(re) = Regex::new(&translate(&pattern)) else {
                panic!("{pattern:?} doesn't compile");
            };
            for k in 0..10 {
                let name = if k < 5 {
                    near_miss(&mut rng, &pattern, &name_chars)
                } else {
                    rng.string(&name_chars, 8)
                };
                let want = re.is_match(&name);
                cases += 1;
                matched += usize::from(want);
                if fnmatch(&name, &pattern) != want && differ.len() < 10 {
                    differ.push(format!("{name:?} against {pattern:?}: regex says {want}"));
                }
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
        // both outcomes, often enough that each kind of token is seen deciding a match
        assert!(
            matched > cases / 10 && matched < cases * 9 / 10,
            "{matched} of {cases} matched"
        );
    }
}
