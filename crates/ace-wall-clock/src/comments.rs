//! The source's comments, by line. syn's tree has none, so they are the text between tokens: the
//! lexer reads strings, raw strings and characters, so a "hang guard:" in a string isn't one.

use std::collections::{HashMap, HashSet};

use proc_macro2::{LineColumn, TokenStream, TokenTree};

/// The marker that lets an assertion's bound stand.
const MARKER: &str = "hang guard:";

pub struct Comments {
    /// The comment text on each line (1-based).
    text: HashMap<usize, String>,
    /// The lines holding any token.
    code: HashSet<usize>,
}

impl Comments {
    pub fn new(source: &str) -> Comments {
        let mut comments = Comments {
            text: HashMap::new(),
            code: HashSet::new(),
        };
        let Ok(stream) = source.parse::<TokenStream>() else {
            return comments;
        };
        let mut spans = Vec::new();
        flatten(stream, &mut spans);
        let lines: Vec<Vec<char>> = source.split('\n').map(|l| l.chars().collect()).collect();
        let mut previous = LineColumn { line: 1, column: 0 };
        for &(start, end) in &spans {
            comments.gap(&lines, previous, start);
            comments.code.extend(start.line..=end.line);
            previous = end;
        }
        let last = LineColumn {
            line: lines.len(),
            column: lines.last().map_or(0, Vec::len),
        };
        comments.gap(&lines, previous, last);
        comments
    }

    /// Whether an assertion over these lines (1-based, inclusive) carries the marker: in a comment
    /// on one of its lines, or in the block of comment-only lines right above it.
    pub fn guarded(&self, first: usize, last: usize) -> bool {
        let marks = |line: usize| {
            self.text.get(&line).is_some_and(|text| {
                text.find(MARKER)
                    .is_some_and(|at| !text[at + MARKER.len()..].trim().is_empty())
            })
        };
        if (first..=last).any(marks) {
            return true;
        }
        let mut line = first;
        while line > 1 {
            line -= 1;
            if !self.text.contains_key(&line) || self.code.contains(&line) {
                return false;
            }
            if marks(line) {
                return true;
            }
        }
        false
    }

    /// Records what lies between two tokens, which is only space and comments.
    fn gap(&mut self, lines: &[Vec<char>], from: LineColumn, to: LineColumn) {
        for line in from.line..=to.line {
            let Some(chars) = lines.get(line - 1) else {
                break;
            };
            let start = if line == from.line { from.column } else { 0 };
            let end = if line == to.line {
                to.column
            } else {
                chars.len()
            };
            if start >= end.min(chars.len()) {
                continue;
            }
            let piece: String = chars[start..end.min(chars.len())].iter().collect();
            if !piece.trim().is_empty() {
                self.text.entry(line).or_default().push_str(&piece);
            }
        }
    }
}

/// Each token's span in order, a group's brackets as tokens of their own.
fn flatten(stream: TokenStream, out: &mut Vec<(LineColumn, LineColumn)>) {
    for tree in stream {
        match tree {
            TokenTree::Group(group) => {
                let open = group.span_open();
                out.push((open.start(), open.end()));
                flatten(group.stream(), out);
                let close = group.span_close();
                out.push((close.start(), close.end()));
            }
            other => {
                let span = other.span();
                out.push((span.start(), span.end()));
            }
        }
    }
}
