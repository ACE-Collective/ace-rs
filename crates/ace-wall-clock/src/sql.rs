//! What a query returns: the columns of its outermost SELECT list, or of its RETURNING list, and
//! which of them do arithmetic on the database's clock.

use crate::analysis::Dir;

/// One column a query returns.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Column {
    /// Its name: the alias after AS, or the column it reads.
    pub name: Option<String>,
    /// `now() - t` is elapsed, `t - now()` remaining.
    pub dir: Option<Dir>,
    /// It reads the database's clock: a time, or a time worked out from one.
    pub clock: bool,
}

const CLOCKS: [&str; 6] = [
    "now()",
    "clock_timestamp()",
    "statement_timestamp()",
    "transaction_timestamp()",
    "current_timestamp",
    "localtimestamp",
];

/// Words that end a SELECT list at the list's own depth.
const LIST_ENDS: [&str; 13] = [
    "from",
    "where",
    "group",
    "having",
    "order",
    "limit",
    "offset",
    "union",
    "intersect",
    "except",
    "window",
    "for",
    "into",
];

/// The columns the statement returns: its outermost SELECT list (after any WITH), or its
/// RETURNING list. A subquery's or a CTE's list is inside brackets and isn't read, so a count of
/// recent rows doesn't read as a time.
pub fn result_columns(sql: &str) -> Vec<Column> {
    let text = clean(sql);
    let depths = depths(&text);
    let words = words(&text, &depths);
    let mut list = None;
    if let Some(&(at, _)) = words.iter().find(|(_, w)| w == "returning") {
        let start = at + "returning".len();
        let end = text[start..].find(';').map_or(text.len(), |k| start + k);
        list = Some((start, end));
    } else if let Some((_, first)) = words.first()
        && (first == "select" || first == "with")
    {
        let verb = words
            .iter()
            .find(|(_, w)| matches!(w.as_str(), "select" | "insert" | "update" | "delete"));
        if let Some(&(at, ref w)) = verb
            && w == "select"
        {
            let mut start = at + "select".len();
            if let Some(&(next, ref word)) = words.iter().find(|(k, _)| *k >= start)
                && word == "distinct"
                && text[start..next].trim().is_empty()
            {
                start = next + "distinct".len();
            }
            let end = words
                .iter()
                .find(|(k, w)| *k > start && LIST_ENDS.contains(&w.as_str()))
                .map_or_else(
                    || text[start..].find(';').map_or(text.len(), |k| start + k),
                    |(k, _)| *k,
                );
            list = Some((start, end));
        }
    }
    let Some((start, end)) = list else {
        return Vec::new();
    };
    split_items(&text, &depths, start, end)
        .into_iter()
        .map(|item| column(&item))
        .collect()
}

/// The statement lowercased, with each string literal's text and each comment blanked, so a word
/// or a bracket inside one isn't read. The quotes of a string stay.
fn clean(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            out.push('\'');
            while let Some(d) = chars.next() {
                if d == '\'' {
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                        out.push_str("  ");
                        continue;
                    }
                    break;
                }
                out.push(if d.is_ascii() { ' ' } else { d });
            }
            out.push('\'');
        } else if c == '/' && chars.peek() == Some(&'*') {
            // a block comment, to its end (Postgres nests them)
            chars.next();
            out.push_str("  ");
            let mut depth = 1usize;
            while depth > 0 {
                let Some(d) = chars.next() else {
                    break;
                };
                if d == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    depth -= 1;
                    out.push_str("  ");
                } else if d == '/' && chars.peek() == Some(&'*') {
                    chars.next();
                    depth += 1;
                    out.push_str("  ");
                } else {
                    out.push(if d.is_ascii() && d != '\n' { ' ' } else { d });
                }
            }
        } else if c == '-' && chars.peek() == Some(&'-') {
            out.push(' ');
            for d in chars.by_ref() {
                if d == '\n' {
                    out.push('\n');
                    break;
                }
                out.push(if d.is_ascii() { ' ' } else { d });
            }
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// Each byte's bracket depth.
fn depths(text: &str) -> Vec<usize> {
    let mut depth = 0usize;
    text.bytes()
        .map(|b| match b {
            b'(' => {
                depth += 1;
                depth - 1
            }
            b')' => {
                depth = depth.saturating_sub(1);
                depth
            }
            _ => depth,
        })
        .collect()
}

/// The words at depth 0, with their byte offsets.
fn words(text: &str, depths: &[usize]) -> Vec<(usize, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut k = 0;
    while k < bytes.len() {
        let b = bytes[k];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = k;
            while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                k += 1;
            }
            let previous = start.checked_sub(1).map(|p| bytes[p]);
            // not a column of a table (t.from) or a cast's type
            if depths[start] == 0 && previous != Some(b'.') {
                out.push((start, text[start..k].to_owned()));
            }
        } else {
            k += 1;
        }
    }
    out
}

/// The list's items, split at its own depth's commas.
fn split_items(text: &str, depths: &[usize], start: usize, end: usize) -> Vec<String> {
    let base = depths.get(start).copied().unwrap_or(0);
    let mut items = Vec::new();
    let mut from = start;
    for (k, b) in text.bytes().enumerate().take(end).skip(start) {
        if b == b',' && depths[k] == base {
            items.push(text[from..k].trim().to_owned());
            from = k + 1;
        }
    }
    items.push(text[from..end].trim().to_owned());
    items.retain(|item| !item.is_empty());
    items
}

fn column(item: &str) -> Column {
    let name = alias(item);
    let mut column = Column {
        name,
        ..Column::default()
    };
    for clock in CLOCKS {
        let mut from = 0;
        while let Some(found) = item[from..].find(clock) {
            let at = from + found;
            from = at + clock.len();
            let before_ok = item[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            // a clock compared, or in a condition, picks rows or a branch; the item's value isn't it
            if !before_ok || in_condition(item, at) {
                continue;
            }
            column.clock = true;
            if column.dir.is_some() {
                continue;
            }
            let before = item[..at].trim_end();
            let after = item[at + clock.len()..].trim_start();
            if let Some(rest) = after.strip_prefix('-') {
                let rest = rest.trim_start();
                // now() - interval '1 hour' is a time, not how long since one
                let moved = rest.starts_with("interval")
                    || rest.starts_with("make_interval")
                    || rest.starts_with('$')
                    || rest.starts_with('\'');
                if !moved {
                    column.dir = Some(Dir::Elapsed);
                }
            } else if before.ends_with('-') {
                column.dir = Some(Dir::Remaining);
            }
        }
    }
    column
}

/// Words that end an operand within its brackets.
const OPERAND_ENDS: [&str; 11] = [
    "select", "from", "where", "when", "then", "else", "case", "end", "and", "or", "filter",
];

/// Whether the clock read at `at` is part of a condition rather than of the value: an operand of a
/// comparison (`now() - t < interval '1 minute'`), or in a `WHEN`'s, a `FILTER`'s or a subquery's
/// `WHERE`. Each bracket around it is tried, from the innermost out, on the operand that holds it:
/// the text between its bracket's ends, commas and the words of `OPERAND_ENDS`. So
/// `CASE WHEN done THEN now() - t END` and `max(now() - t) FILTER (WHERE ...)` are still ages.
fn in_condition(item: &str, at: usize) -> bool {
    let depths = depths(item);
    // JSON's ->, ->>, #> and #>> aren't comparisons, nor is a quoted name's text (`AS "a<b"`)
    let mut quoted = false;
    let masked: String = item
        .replace("->>", "   ")
        .replace("#>>", "   ")
        .replace("->", "  ")
        .replace("#>", "  ")
        .chars()
        .map(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            if quoted && c.is_ascii() { ' ' } else { c }
        })
        .collect();
    let bytes = masked.as_bytes();
    let mut words = Vec::new();
    let mut k = 0;
    while k < bytes.len() {
        if bytes[k].is_ascii_alphabetic() || bytes[k] == b'_' {
            let start = k;
            while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                k += 1;
            }
            words.push((start, k, &masked[start..k]));
        } else {
            k += 1;
        }
    }
    let mut pos = at;
    loop {
        let depth = depths[pos];
        let bound = |k: usize| depths[k] < depth || (depths[k] == depth && bytes[k] == b',');
        let mut start = (0..pos).rev().find(|&k| bound(k)).map_or(0, |k| k + 1);
        let mut end = (pos..bytes.len())
            .find(|&k| bound(k))
            .unwrap_or(bytes.len());
        let ends = |w: &(usize, usize, &str)| depths[w.0] == depth && OPERAND_ENDS.contains(&w.2);
        if let Some(&(_, word_end, word)) = words
            .iter()
            .rev()
            .find(|w| w.0 >= start && w.1 <= pos && ends(w))
        {
            if word == "when" || word == "where" {
                return true;
            }
            start = word_end;
        }
        if let Some(&(word_start, _, _)) = words.iter().find(|w| w.0 > pos && w.0 < end && ends(w))
        {
            end = word_start;
        }
        if (start..end).any(|k| depths[k] == depth && matches!(bytes[k], b'<' | b'>' | b'=')) {
            return true;
        }
        // out to the bracket around this operand
        match (0..pos).rev().find(|&k| depths[k] < depth) {
            Some(open) if depth > 0 => pos = open,
            _ => return false,
        }
    }
}

/// The name a column comes back under: its alias, or the column it reads.
fn alias(item: &str) -> Option<String> {
    let trimmed = item.trim().trim_matches('"');
    let identifier = |s: &str| {
        !s.is_empty()
            && s.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if let Some(at) = trimmed.rfind(" as ") {
        let name = trimmed[at + 4..].trim().trim_matches('"');
        if identifier(name) {
            return Some(name.to_owned());
        }
    }
    let last = trimmed.rsplit('.').next().unwrap_or(trimmed);
    let last = last.split("::").next().unwrap_or(last).trim();
    identifier(last).then(|| last.to_owned())
}
