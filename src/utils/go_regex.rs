// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Go (RE2) meaning of Perl classes for Rego patterns.

use alloc::borrow::Cow;
use alloc::string::String;

/// Rewrites `\d`, `\w`, `\s` and their negations to the ASCII classes Go uses, and `\b`/`\B`
/// to ASCII word boundaries; the rest of the pattern keeps Unicode semantics.
pub fn perl_classes_to_ascii(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains('\\') {
        return Cow::Borrowed(pattern);
    }
    let mut out = String::with_capacity(pattern.len());
    let mut changed = false;
    let mut class_depth: usize = 0;
    let mut chars = pattern.chars().peekable();
    // True right after `[` or `[^`, where `]` is a literal.
    let mut class_start = false;
    // True after a single character in a class, which a `-` can make a range start.
    let mut range_start = false;
    // True right after a range `-`. Go rejects a Perl class as the range end, so the
    // escape is kept as written and the engine rejects it too.
    let mut range_end = false;
    while let Some(c) = chars.next() {
        let at_class_start = core::mem::take(&mut class_start);
        let at_range_end = core::mem::take(&mut range_end);
        let was_range_start = core::mem::take(&mut range_start);
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push(c);
                    break;
                };
                range_start = class_depth > 0
                    && !at_range_end
                    && !matches!(next, 'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'p' | 'P');
                let replacement = match next {
                    _ if at_range_end => None,
                    'd' => Some("[0-9]"),
                    'D' => Some("[^0-9]"),
                    'w' => Some("[0-9A-Za-z_]"),
                    'W' => Some("[^0-9A-Za-z_]"),
                    's' => Some("[\\t\\n\\f\\r ]"),
                    'S' => Some("[^\\t\\n\\f\\r ]"),
                    'b' if class_depth == 0 => Some("(?-u:\\b)"),
                    'B' if class_depth == 0 => Some("(?-u:\\B)"),
                    _ => None,
                };
                if let Some(r) = replacement {
                    out.push_str(r);
                    changed = true;
                } else {
                    out.push(c);
                    out.push(next);
                    copy_escape_tail(next, &mut chars, &mut out);
                }
            }
            '[' if class_depth > 0 && chars.peek() == Some(&':') => {
                // A POSIX class such as `[:alpha:]`, copied up to its `:]`.
                out.push(c);
                let mut prev = c;
                for p in chars.by_ref() {
                    out.push(p);
                    if prev == ':' && p == ']' {
                        break;
                    }
                    prev = p;
                }
            }
            '[' => {
                out.push(c);
                class_depth = class_depth.saturating_add(1);
                class_start = true;
                if chars.peek() == Some(&'^') {
                    if let Some(caret) = chars.next() {
                        out.push(caret);
                    }
                }
            }
            ']' if class_depth > 0 && !at_class_start => {
                out.push(c);
                class_depth = class_depth.saturating_sub(1);
            }
            '-' if class_depth > 0 && was_range_start && chars.peek() != Some(&']') => {
                out.push(c);
                range_end = true;
            }
            _ => {
                out.push(c);
                range_start = class_depth > 0 && !at_range_end;
            }
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(pattern)
    }
}

/// Copies the rest of a multi-character escape (`\xHH`, `\x{..}`, octal, `\pX`, `\p{..}`)
/// so its tail is not read as class members.
fn copy_escape_tail(
    first: char,
    chars: &mut core::iter::Peekable<core::str::Chars<'_>>,
    out: &mut String,
) {
    let braced = matches!(first, 'x' | 'p' | 'P') && chars.peek() == Some(&'{');
    if braced {
        for c in chars.by_ref() {
            out.push(c);
            if c == '}' {
                break;
            }
        }
        return;
    }
    let (max, accepts): (usize, fn(char) -> bool) = match first {
        'x' => (2, |c| c.is_ascii_hexdigit()),
        'p' | 'P' => (1, |_| true),
        '0'..='7' => (2, |c| matches!(c, '0'..='7')),
        _ => return,
    };
    for _ in 0..max {
        match chars.next_if(|c| accepts(*c)) {
            Some(c) => out.push(c),
            None => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::perl_classes_to_ascii;

    #[test]
    fn rewrites_perl_classes_only() {
        assert_eq!(perl_classes_to_ascii(r"^\w+$"), r"^[0-9A-Za-z_]+$");
        assert_eq!(perl_classes_to_ascii(r"[\w.-]"), r"[[0-9A-Za-z_].-]");
        assert_eq!(perl_classes_to_ascii(r"\\w"), r"\\w");
        assert_eq!(perl_classes_to_ascii(r"[]\d]"), r"[][0-9]]");
        assert_eq!(
            perl_classes_to_ascii(r"[[:alpha:]\s]"),
            r"[[:alpha:][\t\n\f\r ]]"
        );
        assert_eq!(perl_classes_to_ascii(r"a\bb"), r"a(?-u:\b)b");
        assert_eq!(perl_classes_to_ascii(r"\pL\x41"), r"\pL\x41");
        assert_eq!(perl_classes_to_ascii(r"[+-\d]"), r"[+-\d]");
        assert_eq!(perl_classes_to_ascii(r"[\.-\w]"), r"[\.-\w]");
        assert_eq!(perl_classes_to_ascii(r"[-\d]"), r"[-[0-9]]");
        assert_eq!(perl_classes_to_ascii(r"[^-\d]"), r"[^-[0-9]]");
        assert_eq!(perl_classes_to_ascii(r"[\d-\w]"), r"[[0-9]-[0-9A-Za-z_]]");
        assert_eq!(perl_classes_to_ascii(r"[a-b-\d]"), r"[a-b-[0-9]]");
        assert_eq!(
            perl_classes_to_ascii(r"[\x01-\x41-\d]"),
            r"[\x01-\x41-[0-9]]"
        );
        assert_eq!(
            perl_classes_to_ascii(r"[\x{41}-\x{5A}-\w]"),
            r"[\x{41}-\x{5A}-[0-9A-Za-z_]]"
        );
        assert_eq!(perl_classes_to_ascii(r"[\p{L}-\d]"), r"[\p{L}-[0-9]]");
        assert_eq!(perl_classes_to_ascii(r"[\pL-\d]"), r"[\pL-[0-9]]");
        assert_eq!(perl_classes_to_ascii(r"[\01-\02-\d]"), r"[\01-\02-[0-9]]");
        assert_eq!(perl_classes_to_ascii(r"[\x01-\d]"), r"[\x01-\d]");
    }
}
