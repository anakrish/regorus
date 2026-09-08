// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::utils::limits::{DEFAULT_MAX_COL, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_LINES};
// SAFETY: Arithmetic operations in this module are safe by design:
// 1. Column width is bounded by a configurable max_col limit (default DEFAULT_MAX_COL=1024,
//    overridable via Engine::set_policy_length_config) and enforced by advance_col
// 2. File size is bounded by a configurable limit (default DEFAULT_MAX_FILE_BYTES) at load time
// 3. Total line count is bounded by a configurable limit (default DEFAULT_MAX_LINES) at load time
// 4. State-modifying operations (advance_col/advance_line) use checked arithmetic
// 5. Remaining arithmetic is for bounded calculations (spans, error reporting)
//    where operands are constrained by the column width and file size/line limits
// 6. Defensive saturating_sub used for subtractions that could theoretically underflow
use crate::*;
use core::cmp;
use core::fmt::{self, Debug, Formatter};
use core::iter::Peekable;
use core::num::{NonZeroU32, NonZeroUsize};
use core::ops::Range;
use core::str::CharIndices;

use crate::Value;

use anyhow::{anyhow, bail, Result};

#[inline]
fn check_memory_limit() -> Result<()> {
    crate::utils::limits::check_memory_limit_if_needed().map_err(|err| anyhow!(err))
}

#[inline]
fn usize_to_u32(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| anyhow!("value exceeds u32::MAX"))
}

#[inline]
fn span_range(start: u32, end: u32) -> Option<Range<usize>> {
    let s = usize::try_from(start).ok()?;
    let e = usize::try_from(end).ok()?;
    Some(s..e)
}

#[derive(Clone)]
#[cfg_attr(feature = "ast", derive(serde::Serialize))]
struct SourceInternal {
    pub file: String,
    pub contents: String,
    #[cfg_attr(feature = "ast", serde(skip_serializing))]
    pub lines: Vec<(u32, u32)>,
}

/// A policy file.
#[derive(Clone)]
#[cfg_attr(feature = "ast", derive(serde::Serialize))]
pub struct Source {
    #[cfg_attr(feature = "ast", serde(flatten))]
    src: Rc<SourceInternal>,
}

impl Source {
    /// The path associated with the policy file.
    pub fn get_path(&self) -> &String {
        &self.src.file
    }

    /// The contents of the policy file.
    pub fn get_contents(&self) -> &String {
        &self.src.contents
    }
}

impl cmp::Ord for Source {
    fn cmp(&self, other: &Source) -> cmp::Ordering {
        Rc::as_ptr(&self.src).cmp(&Rc::as_ptr(&other.src))
    }
}

impl cmp::PartialOrd for Source {
    fn partial_cmp(&self, other: &Source) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl cmp::PartialEq for Source {
    fn eq(&self, other: &Source) -> bool {
        Rc::as_ptr(&self.src) == Rc::as_ptr(&other.src)
    }
}

impl cmp::Eq for Source {}

#[cfg(feature = "std")]
impl core::hash::Hash for Source {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        Rc::as_ptr(&self.src).hash(state);
    }
}

impl Debug for Source {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        self.src.file.fmt(f)
    }
}

#[derive(Clone)]
pub struct SourceStr {
    source: Source,
    start: u32,
    end: u32,
}

impl Debug for SourceStr {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        self.text().fmt(f)
    }
}

impl fmt::Display for SourceStr {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        fmt::Display::fmt(&self.text(), f)
    }
}

impl SourceStr {
    pub const fn new(source: Source, start: u32, end: u32) -> Self {
        Self { source, start, end }
    }

    pub fn text(&self) -> &str {
        // Use safe slicing to avoid panics on malformed spans
        span_range(self.start, self.end).map_or("<invalid-span>", |range| {
            self.source
                .contents()
                .get(range)
                .unwrap_or("<invalid-span>")
        })
    }

    pub fn clone_empty(&self) -> SourceStr {
        Self {
            source: self.source.clone(),
            start: 0,
            end: 0,
        }
    }
}

impl cmp::PartialEq for SourceStr {
    fn eq(&self, other: &Self) -> bool {
        self.text().eq(other.text())
    }
}

impl cmp::Eq for SourceStr {}

impl cmp::PartialOrd for SourceStr {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl cmp::Ord for SourceStr {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.text().cmp(other.text())
    }
}

impl Source {
    pub fn from_contents(file: String, contents: String) -> Result<Source> {
        Self::from_contents_with_limits(file, contents, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_LINES)
    }

    pub fn from_contents_with_limits(
        file: String,
        contents: String,
        max_file_bytes: NonZeroUsize,
        max_lines: NonZeroUsize,
    ) -> Result<Source> {
        if contents.len() > max_file_bytes.get() {
            bail!("{file} exceeds maximum allowed policy file size {max_file_bytes} bytes",);
        }
        let mut lines = vec![];
        let mut prev_ch = ' ';
        let mut prev_pos = 0_u32;
        let mut start = 0_u32;
        for (i, ch) in contents.char_indices() {
            let i_u32 = usize_to_u32(i)?;
            if ch == '\n' {
                let end = match prev_ch {
                    '\r' => prev_pos,
                    _ => i_u32,
                };
                if lines.len() >= max_lines.get() {
                    bail!("{file} exceeds maximum allowed line count {max_lines}",);
                }
                lines.push((start, end));
                // Enforce the current global memory cap after recording each line span.
                check_memory_limit()?;
                start = i_u32.saturating_add(1);
            }
            prev_ch = ch;
            prev_pos = i_u32;
        }

        let start_usize = usize::try_from(start).unwrap_or(usize::MAX);
        if start_usize < contents.len() {
            if lines.len() >= max_lines.get() {
                bail!("{file} exceeds maximum allowed line count {max_lines}",);
            }
            lines.push((start, usize_to_u32(contents.len())?));
            // Enforce the global limit after appending the final line span.
            check_memory_limit()?;
        } else if contents.is_empty() {
            lines.push((0, 0));
            // Enforce the global limit even for empty sources.
            check_memory_limit()?;
        } else {
            let s = usize_to_u32(contents.len().saturating_sub(1))?;
            if lines.len() >= max_lines.get() {
                bail!("{file} exceeds maximum allowed line count {max_lines}",);
            }
            lines.push((s, s));
            // Enforce the global limit after storing the trailing span.
            check_memory_limit()?;
        }
        Ok(Self {
            src: Rc::new(SourceInternal {
                file,
                contents,
                lines,
            }),
        })
    }

    #[cfg(feature = "std")]
    pub fn from_file<P: AsRef<std::path::Path>>(path: P) -> Result<Source> {
        Self::from_file_with_limits(path, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_LINES)
    }

    #[cfg(feature = "std")]
    pub fn from_file_with_limits<P: AsRef<std::path::Path>>(
        path: P,
        max_file_bytes: NonZeroUsize,
        max_lines: NonZeroUsize,
    ) -> Result<Source> {
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => bail!("Failed to read {}. {e}", path.as_ref().display()),
        };
        // TODO: retain path instead of converting to string
        Self::from_contents_with_limits(
            path.as_ref().to_string_lossy().to_string(),
            contents,
            max_file_bytes,
            max_lines,
        )
    }

    pub fn file(&self) -> &String {
        &self.src.file
    }
    pub fn contents(&self) -> &String {
        &self.src.contents
    }
    pub fn line(&self, idx: u32) -> &str {
        let idx = usize::try_from(idx).unwrap_or(usize::MAX);
        match self.src.lines.get(idx) {
            Some(&(start, end)) => self
                .src
                .contents
                .get(span_range(start, end).unwrap_or(0..0))
                .unwrap_or(""),
            None => "",
        }
    }

    pub fn message(&self, line: u32, col: u32, kind: &str, msg: &str) -> String {
        if usize::try_from(line).unwrap_or(usize::MAX) > self.src.lines.len() {
            return format!("{}: invalid line {} specified", self.src.file, line);
        }

        let line_str = format!("{line}");
        let line_num_width = line_str.len().saturating_add(1);
        let col_spaces = usize::try_from(col).unwrap_or(0).saturating_sub(1);

        format!(
            "\n--> {}:{}:{}\n{:<line_num_width$}|\n\
		{:<line_num_width$}| {}\n\
		{:<line_num_width$}| {:<col_spaces$}^\n\
		{}: {}",
            self.src.file,
            line,
            col,
            "",
            line,
            self.line(line.saturating_sub(1)),
            "",
            "",
            kind,
            msg
        )
    }

    pub fn error(&self, line: u32, col: u32, msg: &str) -> anyhow::Error {
        anyhow!(self.message(line, col, "error", msg))
    }
}

#[derive(Clone)]
#[cfg_attr(feature = "ast", derive(serde::Serialize))]
pub struct Span {
    #[cfg_attr(feature = "ast", serde(skip_serializing))]
    pub source: Source,
    pub line: u32,
    pub col: u32,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn text(&self) -> &str {
        // Use safe slicing to avoid panics on malformed spans
        span_range(self.start, self.end).map_or("<invalid-span>", |range| {
            self.source
                .contents()
                .get(range)
                .unwrap_or("<invalid-span>")
        })
    }

    pub fn source_str(&self) -> SourceStr {
        SourceStr::new(self.source.clone(), self.start, self.end)
    }

    pub fn message(&self, kind: &str, msg: &str) -> String {
        self.source.message(self.line, self.col, kind, msg)
    }

    pub fn error(&self, msg: &str) -> anyhow::Error {
        self.source.error(self.line, self.col, msg)
    }
}

impl Debug for Span {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        let t = self.text().escape_debug().to_string();
        let max = 32;
        let (txt, trailer) = if t.len() > max {
            (&t[0..max], "...")
        } else {
            (t.as_str(), "")
        };

        f.write_fmt(format_args!(
            "{}:{}:{}:{}, \"{}{}\"",
            self.line, self.col, self.start, self.end, txt, trailer
        ))
    }
}

#[cfg(feature = "azure-rbac")]
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum AzureRbacTokenKind {
    At,         // @ symbol for attribute sources (@Request, @Resource, etc.)
    LogicalAnd, // && operator
    LogicalOr,  // || operator
}

#[cfg(feature = "cel-core")]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum CelTokenKind {
    // && operator
    And,
    // || operator
    Or,
    // ! operator (logical NOT)
    Not,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum TokenKind {
    Symbol,
    String,
    RawString,
    Number,
    Ident,
    Eof,
    // Azure RBAC-specific tokens
    #[cfg(feature = "azure-rbac")]
    AzureRbac(AzureRbacTokenKind),
    // CEL-specific tokens
    #[cfg(feature = "cel-core")]
    Cel(CelTokenKind),
}

#[derive(Debug, Clone)]
pub struct Token(pub TokenKind, pub Span);

#[derive(Clone)]
pub struct Lexer<'source> {
    source: Source,
    iter: Peekable<CharIndices<'source>>,
    line: u32,
    col: u32,
    max_col: NonZeroU32,
    unknown_char_is_symbol: bool,
    allow_slash_star_escape: bool,
    comment_starts_with_double_slash: bool,
    double_colon_token: bool,
    #[cfg(feature = "azure-rbac")]
    enable_rbac_tokens: bool,
    #[cfg(feature = "azure-rbac")]
    allow_single_quoted_strings: bool,
    #[cfg(feature = "cel-core")]
    enable_cel_tokens: bool,
}

impl<'source> fmt::Debug for Lexer<'source> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lexer").finish_non_exhaustive()
    }
}

impl<'source> Lexer<'source> {
    pub fn new(source: &'source Source) -> Self {
        Self {
            source: source.clone(),
            iter: source.contents().char_indices().peekable(),
            line: 1,
            col: 1,
            max_col: DEFAULT_MAX_COL,
            unknown_char_is_symbol: false,
            allow_slash_star_escape: false,
            comment_starts_with_double_slash: false,
            double_colon_token: false,
            #[cfg(feature = "azure-rbac")]
            enable_rbac_tokens: false,
            #[cfg(feature = "azure-rbac")]
            allow_single_quoted_strings: false,
            #[cfg(feature = "cel-core")]
            enable_cel_tokens: false,
        }
    }

    pub const fn set_unknown_char_is_symbol(&mut self, b: bool) {
        self.unknown_char_is_symbol = b;
    }

    pub const fn set_allow_slash_star_escape(&mut self, b: bool) {
        self.allow_slash_star_escape = b;
    }

    pub const fn set_comment_starts_with_double_slash(&mut self, b: bool) {
        self.comment_starts_with_double_slash = b;
    }

    pub const fn set_double_colon_token(&mut self, b: bool) {
        self.double_colon_token = b;
    }

    pub const fn set_max_col(&mut self, max_col: NonZeroU32) {
        self.max_col = max_col;
    }

    #[cfg(feature = "azure-rbac")]
    pub const fn set_enable_rbac_tokens(&mut self, b: bool) {
        self.enable_rbac_tokens = b;
    }

    #[cfg(feature = "azure-rbac")]
    pub const fn set_allow_single_quoted_strings(&mut self, b: bool) {
        self.allow_single_quoted_strings = b;
    }

    /// Enable CEL tokenization: `&&`, `||`, and standalone `!` become
    /// [`CelTokenKind`] tokens, number literals accept digit separators,
    /// `0x` hex and `u`/`U` uint suffixes, and string literals accept
    /// single/triple quotes plus `r`/`b` prefixes.
    #[cfg(feature = "cel-core")]
    pub const fn set_enable_cel_tokens(&mut self, b: bool) {
        self.enable_cel_tokens = b;
    }

    fn peek(&mut self) -> (usize, char) {
        match self.iter.peek() {
            Some(&(index, chr)) => (index, chr),
            _ => (self.source.contents().len(), '\x00'),
        }
    }

    #[inline]
    fn advance_col(&mut self, delta: u32) -> Result<()> {
        let max_col = self.max_col.get();
        let new_col = self
            .col
            .checked_add(delta)
            .filter(|&c| c <= max_col)
            .ok_or_else(|| {
                self.source.error(
                    self.line,
                    self.col,
                    &format!("line exceeds maximum column width of {max_col}"),
                )
            })?;
        self.col = new_col;
        Ok(())
    }

    #[inline]
    fn advance_line(&mut self, delta: u32) -> Result<()> {
        self.line = self.line.checked_add(delta).ok_or_else(|| {
            self.source
                .error(self.line, self.col, "line number overflow")
        })?;
        Ok(())
    }

    fn peekahead(&mut self, n: usize) -> (usize, char) {
        match self.iter.clone().nth(n) {
            Some((index, chr)) => (index, chr),
            _ => (self.source.contents().len(), '\x00'),
        }
    }

    fn read_ident(&mut self) -> Result<Token> {
        let start = self.peek().0;
        let col = self.col;
        loop {
            let ch = self.peek().1;
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.iter.next();
            } else {
                break;
            }
        }
        let end = self.peek().0;
        self.advance_col(usize_to_u32(end.saturating_sub(start))?)?;
        Ok(Token(
            TokenKind::Ident,
            Span {
                source: self.source.clone(),
                line: self.line,
                col,
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?,
            },
        ))
    }

    fn read_digits(&mut self) {
        while self.peek().1.is_ascii_digit() {
            self.iter.next();
        }
    }

    // See https://www.json.org/json-en.html for number's grammar
    fn read_number(&mut self) -> Result<Token> {
        let (start, chr) = self.peek();
        let col = self.col;
        self.iter.next();

        // Read integer part.
        if chr != '0' {
            // Starts with 1.. or 9. Read digits.
            self.read_digits();
        }

        // Read fraction part
        // . must be followed by at least 1 digit.
        if self.peek().1 == '.' && self.peekahead(1).1.is_ascii_digit() {
            self.iter.next(); // .
            self.read_digits();
        }

        // Read exponent part
        let exp_ch = self.peek().1;
        if exp_ch == 'e' || exp_ch == 'E' {
            self.iter.next();
            // e must be followed by an optional sign and digits
            if matches!(self.peek().1, '+' | '-') {
                self.iter.next();
            }
            // Read digits. Absence of digit will be validated by serde later.
            self.read_digits();
        }

        let end = self.peek().0;
        self.advance_col(usize_to_u32(end.saturating_sub(start))?)?;

        // Check for invalid number.Valid number cannot be followed by
        // these characters:
        let trailing_ch = self.peek().1;
        if trailing_ch == '_' || trailing_ch == '.' || trailing_ch.is_ascii_alphanumeric() {
            return Err(self.source.error(self.line, self.col, "invalid number"));
        }

        // Ensure that the number is parsable in Rust.
        let num_slice = self
            .source
            .contents()
            .get(start..end)
            .ok_or_else(|| self.source.error(self.line, col, "invalid number span"))?;

        let parsed_number = match serde_json::from_str::<Value>(num_slice) {
            Ok(value) => value,
            Err(e) => {
                let serde_msg = &e.to_string();
                let msg = match &serde_msg {
                    m if m.contains("out of range") => "out of range",
                    m if m.contains("invalid number") => "invalid number",
                    m if m.contains("expected value") => "expected value",
                    m if m.contains("trailing characters") => "trailing characters",
                    m => m.to_owned(),
                };

                bail!(
                    "{} {}",
                    self.source.error(
                        self.line,
                        col,
                        "invalid number. serde_json cannot parse number:"
                    ),
                    msg
                )
            }
        };

        // Enforce the global memory limit after serde allocates the temporary Value.
        check_memory_limit()?;
        drop(parsed_number);

        Ok(Token(
            TokenKind::Number,
            Span {
                source: self.source.clone(),
                line: self.line,
                col,
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?,
            },
        ))
    }

    /// Whether the current alphabetic character (`b`/`B`/`r`/`R`) begins a
    /// CEL string literal with a bytes/raw prefix, i.e. is directly followed
    /// by a quote (optionally after one more prefix character).
    #[cfg(feature = "cel-core")]
    fn is_cel_string_start(&mut self) -> bool {
        let second = self.peekahead(1).1;
        let third = self.peekahead(2).1;
        matches!(second, '"' | '\'')
            || (matches!(second, 'b' | 'B' | 'r' | 'R') && matches!(third, '"' | '\''))
    }

    /// Consume a CEL string prefix (`b`/`B` and/or `r`/`R`, either order) and
    /// read the string literal it introduces.
    #[cfg(feature = "cel-core")]
    fn read_prefixed_cel_string(&mut self) -> Result<Token> {
        let mut raw = false;
        // First prefix character (already identified by the caller).
        match self.peek().1 {
            'b' | 'B' => {
                let _ = self.iter.next();
            }
            'r' | 'R' => {
                let _ = self.iter.next();
                raw = true;
            }
            _ => {
                return Err(self
                    .source
                    .error(self.line, self.col, "invalid string prefix"));
            }
        }
        self.advance_col(1)?;
        // Optional second prefix character in the other order.
        match self.peek().1 {
            'b' | 'B' => {
                self.iter.next();
                self.advance_col(1)?;
            }
            'r' | 'R' => {
                self.iter.next();
                self.advance_col(1)?;
                raw = true;
            }
            _ => (),
        }
        match self.peek().1 {
            '"' => self.read_string_cel('"', raw),
            '\'' => self.read_string_cel('\'', raw),
            _ => Err(self
                .source
                .error(self.line, self.col, "expected string after prefix")),
        }
    }

    /// Read a CEL string literal with the given opening quote (not yet
    /// consumed). Handles triple-quoted (multi-line) literals and CEL escape
    /// sequences. Raw literals (`raw = true`) skip escape processing.
    ///
    /// The resulting [`TokenKind::String`] span covers the raw content
    /// between the quotes; the parser decodes escapes (and inspects the
    /// prefix in the source for the bytes/raw flags).
    #[cfg(feature = "cel-core")]
    fn read_string_cel(&mut self, quote: char, raw: bool) -> Result<Token> {
        let (line, col) = (self.line, self.col);
        self.iter.next(); // opening quote
        self.advance_col(1)?;

        // Triple-quoted literals may span newlines. `start` is captured
        // *after* the extra delimiters so the span covers content only.
        let triple = self.peek().1 == quote && self.peekahead(1).1 == quote;
        if triple {
            self.iter.next();
            self.iter.next();
            self.advance_col(2)?;
        }
        let (start, _) = self.peek();

        loop {
            let (offset, ch) = self.peek();
            let cursor_col = self
                .col
                .saturating_add(usize_to_u32(offset.saturating_sub(start))?);
            match ch {
                '\x00' => {
                    return Err(self.source.error(line, col, "unterminated string"));
                }
                q if q == quote => {
                    if !triple {
                        break;
                    }
                    if self.peekahead(1).1 == quote && self.peekahead(2).1 == quote {
                        self.iter.next();
                        self.iter.next();
                        self.iter.next();
                        self.advance_col(3)?;
                        break;
                    }
                    // A run of one or two quotes is literal content.
                    self.iter.next();
                    self.advance_col(1)?;
                }
                '\n' if !triple => {
                    return Err(self.source.error(
                        line,
                        col,
                        "newline in non-triple-quoted string",
                    ));
                }
                '\\' if !raw => {
                    self.iter.next();
                    let (esc_offset, esc_ch) = self.peek();
                    let esc_col = self
                        .col
                        .saturating_add(usize_to_u32(esc_offset.saturating_sub(start))?);
                    self.iter.next();
                    self.advance_col(1)?;
                    match esc_ch {
                        'a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\\' | '?' | '"' | '\'' | '`' => {
                        }
                        'x' | 'X' => {
                            self.read_cel_hex_escape(start, line, 2)?;
                        }
                        'u' => {
                            let cp = self.read_cel_hex_escape(start, line, 4)?;
                            if (0xD800..=0xDFFF).contains(&cp) {
                                return Err(self.source.error(
                                    line,
                                    esc_col,
                                    "invalid Unicode surrogate escape",
                                ));
                            }
                        }
                        'U' => {
                            let cp = self.read_cel_hex_escape(start, line, 8)?;
                            if (0xD800..=0xDFFF).contains(&cp) {
                                return Err(self.source.error(
                                    line,
                                    esc_col,
                                    "invalid Unicode surrogate escape",
                                ));
                            }
                        }
                        '0'..='3' => {
                            // Two more octal digits (000-377 total).
                            for _ in 0..2 {
                                let oct = self.peek().1;
                                if !matches!(oct, '0'..='7') {
                                    return Err(self.source.error(
                                        line,
                                        esc_col,
                                        "invalid octal escape sequence",
                                    ));
                                }
                                self.iter.next();
                                self.advance_col(1)?;
                            }
                        }
                        _ => {
                            return Err(self.source.error(
                                line,
                                esc_col,
                                "invalid escape sequence",
                            ));
                        }
                    }
                }
                _ => {
                    // CEL allows raw control characters unescaped in string
                    // literals, except NUL (a source sentinel) and LF/CR
                    // (line structure).
                    if !triple && !raw && matches!(ch, '\u{0000}' | '\n' | '\r') {
                        return Err(self.source.error(
                            line,
                            cursor_col,
                            "invalid character in string",
                        ));
                    }
                    self.iter.next();
                    self.advance_col(1)?;
                }
            }
        }

        // For single-quoted literals the closing quote has not been consumed
        // yet (triple-quoted literals consume all three delimiters above).
        // The span covers the literal *content* only (between the quotes);
        // the parser decodes escapes from it. Capture the content end before
        // consuming the closing delimiter(s).
        let end = if triple {
            // Inside the loop above, a closing triple-quote run was consumed
            // before breaking; the content ends three chars back. We track
            // it via the position saved when the break happened by
            // re-deriving from the iterator offset of the next character.
            self.peek().0.saturating_sub(3)
        } else {
            self.peek().0
        };
        if !triple {
            self.iter.next();
            self.advance_col(1)?;
        }

        check_memory_limit()?;
        Ok(Token(
            TokenKind::String,
            Span {
                source: self.source.clone(),
                line,
                col: col.saturating_add(1),
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?,
            },
        ))
    }

    /// Read exactly `count` hex digits following a `\x`/`\u`/`\U` escape and
    /// return the code point (0 for `\x`).
    #[cfg(feature = "cel-core")]
    fn read_cel_hex_escape(&mut self, start: usize, line: u32, count: usize) -> Result<u32> {
        let mut cp: u32 = 0;
        for _ in 0..count {
            let (hex_offset, hex_ch) = self.peek();
            if !hex_ch.is_ascii_hexdigit() {
                let hex_col = self
                    .col
                    .saturating_add(usize_to_u32(hex_offset.saturating_sub(start))?);
                return Err(self
                    .source
                    .error(line, hex_col, "invalid hex escape sequence"));
            }
            cp = cp
                .saturating_mul(16)
                .saturating_add(hex_ch.to_digit(16).unwrap_or(0));
            self.iter.next();
            self.advance_col(1)?;
        }
        Ok(cp)
    }

    /// Read a CEL number literal: decimal (with `_` separators) or `0x` hex,
    /// optional fraction/exponent for floats, optional trailing `u`/`U` uint
    /// suffix. The raw text (minus nothing — suffix and separators included)
    /// is carried in the span; the parser performs range validation.
    #[cfg(feature = "cel-core")]
    fn read_number_cel(&mut self) -> Result<Token> {
        let (start, first) = self.peek();
        let col = self.col;

        if first == '0' && matches!(self.peekahead(1).1, 'x' | 'X') {
            // Hex integer (with `_` separators allowed between digits).
            self.iter.next(); // '0'
            self.iter.next(); // 'x'
            let hex_start = self.peek().0;
            loop {
                let ch = self.peek().1;
                if ch.is_ascii_hexdigit() {
                    self.iter.next();
                } else if ch == '_' {
                    self.iter.next();
                    if !self.peek().1.is_ascii_hexdigit() {
                        return Err(self.source.error(self.line, self.col, "invalid hex number"));
                    }
                } else {
                    break;
                }
            }
            if self.peek().0 == hex_start {
                return Err(self.source.error(self.line, self.col, "invalid hex number"));
            }
            self.consume_cel_uint_suffix()?;
        } else {
            // Decimal integer part (leading digit guaranteed by caller, or a
            // leading `.` handled by the caller's float special case).
            loop {
                let ch = self.peek().1;
                if ch.is_ascii_digit() || (ch == '_' && self.peekahead(1).1.is_ascii_digit()) {
                    self.iter.next();
                } else {
                    break;
                }
            }
            // Fraction part.
            if self.peek().1 == '.' && self.peekahead(1).1.is_ascii_digit() {
                self.iter.next(); // '.'
                loop {
                    let ch = self.peek().1;
                    if ch.is_ascii_digit() || (ch == '_' && self.peekahead(1).1.is_ascii_digit()) {
                        self.iter.next();
                    } else {
                        break;
                    }
                }
            }
            // Exponent part.
            if matches!(self.peek().1, 'e' | 'E') {
                self.iter.next();
                if matches!(self.peek().1, '+' | '-') {
                    self.iter.next();
                }
                if !self.peek().1.is_ascii_digit() {
                    return Err(self.source.error(self.line, col, "invalid number exponent"));
                }
                self.read_digits();
            }
            self.consume_cel_uint_suffix()?;
        }

        let end = self.peek().0;
        self.advance_col(usize_to_u32(end.saturating_sub(start))?)?;

        // A number cannot be immediately followed by identifier characters
        // (the optional uint suffix was already consumed above).
        let trailing_ch = self.peek().1;
        if trailing_ch.is_ascii_alphanumeric() || trailing_ch == '_' {
            return Err(self.source.error(self.line, self.col, "invalid number"));
        }

        check_memory_limit()?;
        Ok(Token(
            TokenKind::Number,
            Span {
                source: self.source.clone(),
                line: self.line,
                col,
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?,
            },
        ))
    }

    /// Consume an optional `u`/`U` uint suffix, rejecting it when it would
    /// make the literal a float or hex (suffixes are only allowed on
    /// integer literals) — enforced by the caller only invoking this at
    /// integer positions.
    #[cfg(feature = "cel-core")]
    fn consume_cel_uint_suffix(&mut self) -> Result<()> {
        if matches!(self.peek().1, 'u' | 'U') && !self.peekahead(1).1.is_ascii_alphanumeric() {
            self.iter.next();
            self.advance_col(1)?;
        }
        Ok(())
    }

    fn read_raw_string(&mut self) -> Result<Token> {
        self.iter.next();
        self.advance_col(1)?;
        let (start, _) = self.peek();
        let (line, col) = (self.line, self.col);
        loop {
            let (_, ch) = self.peek();
            self.iter.next();
            match ch {
                '`' => {
                    self.advance_col(1)?;
                    break;
                }
                '\x00' => {
                    return Err(self.source.error(line, col, "unmatched `"));
                }
                '\t' => self.advance_col(4)?,
                '\n' => {
                    self.advance_line(1)?;
                    self.col = 1;
                }
                _ => self.advance_col(1)?,
            }
        }
        let end = self.peek().0;
        if end <= start {
            // Guard against invalid span that would underflow end - 1
            return Err(self.source.error(line, col, "invalid raw string span"));
        }
        check_memory_limit()?;
        Ok(Token(
            TokenKind::RawString,
            Span {
                source: self.source.clone(),
                line,
                col,
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?.saturating_sub(1),
            },
        ))
    }

    fn read_string(&mut self) -> Result<Token> {
        let (line, col) = (self.line, self.col);
        self.iter.next();
        self.advance_col(1)?;
        let (start, _) = self.peek();
        loop {
            let (offset, ch) = self.peek();
            match ch {
                '"' | '\x00' => {
                    break;
                }
                '\\' => {
                    self.iter.next();
                    let (_, escape_ch) = self.peek();
                    self.iter.next();
                    match escape_ch {
                        // json escape sequence
                        '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => (),
                        '*' if self.allow_slash_star_escape => (),
                        'u' => {
                            for _i in 0..4 {
                                let (hex_offset, hex_ch) = self.peek();
                                let rel = usize_to_u32(hex_offset.saturating_sub(start))?;
                                let cursor_col = self.col.saturating_add(rel);
                                if !hex_ch.is_ascii_hexdigit() {
                                    return Err(self.source.error(
                                        line,
                                        cursor_col,
                                        "invalid hex escape sequence",
                                    ));
                                }
                                self.iter.next();
                            }
                        }
                        _ => {
                            let cursor_col = self
                                .col
                                .saturating_add(usize_to_u32(offset.saturating_sub(start))?);
                            return Err(self.source.error(
                                line,
                                cursor_col,
                                "invalid escape sequence",
                            ));
                        }
                    }
                }
                _ => {
                    // check for valid json chars
                    let cursor_col = self
                        .col
                        .saturating_add(usize_to_u32(offset.saturating_sub(start))?);
                    if !('\u{0020}'..='\u{10FFFF}').contains(&ch) {
                        return Err(self.source.error(
                            line,
                            cursor_col,
                            "invalid character in string",
                        ));
                    }
                    self.iter.next();
                }
            }
        }

        if self.peek().1 != '"' {
            return Err(self.source.error(line, col, "unmatched \""));
        }

        self.iter.next();
        let end = self.peek().0;
        self.advance_col(usize_to_u32(end.saturating_sub(start))?)?;

        if start == 0 || end <= start {
            // Reject invalid spans before slicing/serde to avoid panic
            return Err(self.source.error(line, col, "invalid string span"));
        }

        let str_slice = self
            .source
            .contents()
            .get(start.saturating_sub(1)..end)
            .ok_or_else(|| self.source.error(line, col, "invalid string span"))?;

        // Ensure that the string is parsable in Rust.
        match serde_json::from_str::<String>(str_slice) {
            Ok(_) => (),
            Err(e) => {
                let serde_msg = &e.to_string();
                let msg = serde_msg;
                bail!(
                    "{} {}",
                    self.source
                        .error(self.line, col, "serde_json cannot parse string:"),
                    msg
                )
            }
        }

        check_memory_limit()?;

        Ok(Token(
            TokenKind::String,
            Span {
                source: self.source.clone(),
                line,
                col: col.saturating_add(1),
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?.saturating_sub(1),
            },
        ))
    }

    #[cfg(feature = "azure-rbac")]
    fn read_single_quoted_string(&mut self) -> Result<Token> {
        let (line, col) = (self.line, self.col);
        self.iter.next();
        self.advance_col(1)?;
        let (start, _) = self.peek();
        loop {
            let (offset, ch) = self.peek();
            let cursor_col = self
                .col
                .saturating_add(usize_to_u32(offset.saturating_sub(start))?);
            match ch {
                '\'' | '\x00' => {
                    break;
                }
                '\\' => {
                    self.iter.next();
                    let (_, escape_ch) = self.peek();
                    self.iter.next();
                    match escape_ch {
                        // Basic escape sequences for single-quoted strings
                        '\'' | '\\' | 'n' | 'r' | 't' => (),
                        _ => {
                            return Err(self.source.error(
                                line,
                                cursor_col,
                                "invalid escape sequence",
                            ))
                        }
                    }
                }
                _ => {
                    // check for valid chars
                    let inner_cursor_col = self
                        .col
                        .saturating_add(usize_to_u32(offset.saturating_sub(start))?);
                    if !('\u{0020}'..='\u{10FFFF}').contains(&ch) {
                        return Err(self.source.error(
                            line,
                            inner_cursor_col,
                            "invalid character in string",
                        ));
                    }
                    self.iter.next();
                }
            }
        }

        if self.peek().1 != '\'' {
            return Err(self.source.error(line, col, "unmatched '"));
        }

        self.iter.next();
        let end = self.peek().0;
        self.advance_col(usize_to_u32(end.saturating_sub(start))?)?;

        check_memory_limit()?;

        Ok(Token(
            TokenKind::String,
            Span {
                source: self.source.clone(),
                line,
                col: col.saturating_add(1),
                start: usize_to_u32(start)?,
                end: usize_to_u32(end)?.saturating_sub(1),
            },
        ))
    }

    #[inline]
    fn skip_past_newline(&mut self) -> Result<()> {
        self.iter.next();
        loop {
            match self.peek().1 {
                '\n' | '\x00' => break,
                _ => self.iter.next(),
            };
        }
        Ok(())
    }

    /// Consume a `/* ... */` block comment (CEL mode).
    ///
    /// Line/col are tracked so spans of the following tokens stay correct,
    /// but the max-column limit is not enforced on comment content (a comment
    /// is not code).
    #[cfg(feature = "cel-core")]
    fn skip_block_comment(&mut self) -> Result<()> {
        self.iter.next(); // '/'
        self.iter.next(); // '*'
        loop {
            match self.peek().1 {
                '\x00' => {
                    return Err(self.source.error(
                        self.line,
                        self.col,
                        "unterminated block comment",
                    ));
                }
                '\n' => {
                    self.iter.next();
                    self.col = 1;
                    self.advance_line(1)?;
                }
                '*' if self.peekahead(1).1 == '/' => {
                    self.iter.next(); // '*'
                    self.iter.next(); // '/'
                    break;
                }
                _ => {
                    self.iter.next();
                    self.col = self.col.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    fn skip_ws(&mut self) -> Result<()> {
        // Only the 4 json whitespace characters are recognized.
        // https://www.crockford.com/mckeeman.html.
        // Additionally, comments are also skipped.
        // A tab is considered 4 space characters.
        loop {
            match self.peek().1 {
                ' ' => self.advance_col(1)?,
                '\t' => self.advance_col(4)?,
                '\r' => {
                    if self.peekahead(1).1 != '\n' {
                        return Err(self.source.error(
                            self.line,
                            self.col,
                            "\\r must be followed by \\n",
                        ));
                    }
                }
                '\n' => {
                    self.col = 1;
                    self.advance_line(1)?;
                }
                '#' if !self.comment_starts_with_double_slash => {
                    self.skip_past_newline()?;
                    continue;
                }
                '/' if self.comment_starts_with_double_slash && self.peekahead(1).1 == '/' => {
                    self.skip_past_newline()?;
                    continue;
                }
                // CEL mode additionally recognizes the spec's `//` line
                // comments and `/* */` block comments. (`#` still works.)
                #[cfg(feature = "cel-core")]
                '/' if self.enable_cel_tokens && self.peekahead(1).1 == '/' => {
                    self.skip_past_newline()?;
                    continue;
                }
                #[cfg(feature = "cel-core")]
                '/' if self.enable_cel_tokens && self.peekahead(1).1 == '*' => {
                    self.skip_block_comment()?;
                    continue;
                }
                _ => break,
            }
            self.iter.next();
        }
        Ok(())
    }

    pub fn next_token(&mut self) -> Result<Token> {
        self.skip_ws()?;

        let (start, chr) = self.peek();
        let start_u32 = usize_to_u32(start)?;
        let col = self.col;

        let token = match chr {
            // Special case for - followed by digit which is a negative json
            // number. In CEL mode `-` stays a standalone symbol: the parser
            // implements unary negation (per the CEL spec, negative integers
            // are produced by the unary minus operator).
            '-' if self.peekahead(1).1.is_ascii_digit() => {
                #[cfg(feature = "cel-core")]
                {
                    if self.enable_cel_tokens {
                        self.advance_col(1)?;
                        self.iter.next();
                        Token(
                            TokenKind::Symbol,
                            Span {
                                source: self.source.clone(),
                                line: self.line,
                                col,
                                start: start_u32,
                                end: start_u32.saturating_add(1),
                            },
                        )
                    } else {
                        self.read_number()?
                    }
                }
                #[cfg(not(feature = "cel-core"))]
                {
                    self.read_number()?
                }
            }
            // Leading-dot float (e.g. `.5`): invalid as a plain number in the
            // base grammar but accepted as a float literal in CEL.
            '.' if self.peekahead(1).1.is_ascii_digit() => {
                #[cfg(feature = "cel-core")]
                {
                    if self.enable_cel_tokens {
                        self.read_number_cel()?
                    } else {
                        self.read_number()?
                    }
                }
                #[cfg(not(feature = "cel-core"))]
                {
                    self.read_number()?
                }
            }
            // grouping characters
            '{' | '}' | '[' | ']' | '(' | ')' | '?'
            // arith operator
            | '+' | '-' | '*' | '/' | '%' |
            // separators
            ',' | ';' | '.' => {
                self.advance_col(1)?;
                self.iter.next();
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(1),
                })
            }
            #[cfg(feature = "azure-rbac")]
            // RBAC logical AND operator (&&)
            '&' if self.enable_rbac_tokens && self.peekahead(1).1 == '&' => {
                self.advance_col(2)?;
                self.iter.next();
                self.iter.next();
                Token(TokenKind::AzureRbac(AzureRbacTokenKind::LogicalAnd), Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(2),
                })
            }
            #[cfg(feature = "azure-rbac")]
            // RBAC logical OR operator (||)
            '|' if self.enable_rbac_tokens && self.peekahead(1).1 == '|' => {
                self.advance_col(2)?;
                self.iter.next();
                self.iter.next();
                Token(TokenKind::AzureRbac(AzureRbacTokenKind::LogicalOr), Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(2),
                })
            }
            // CEL logical AND operator (&&)
            #[cfg(feature = "cel-core")]
            '&' if self.enable_cel_tokens && self.peekahead(1).1 == '&' => {
                self.advance_col(2)?;
                self.iter.next();
                self.iter.next();
                Token(TokenKind::Cel(CelTokenKind::And), Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(2),
                })
            }
            // CEL logical OR operator (||)
            #[cfg(feature = "cel-core")]
            '|' if self.enable_cel_tokens && self.peekahead(1).1 == '|' => {
                self.advance_col(2)?;
                self.iter.next();
                self.iter.next();
                Token(TokenKind::Cel(CelTokenKind::Or), Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(2),
                })
            }
            // Generic bin operators (when RBAC/CEL tokens not enabled or single & |)
            '&' | '|' => {
                self.advance_col(1)?;
                self.iter.next();
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(1),
                })
            }
            ':' => {
                self.advance_col(1)?;
                self.iter.next();
                let mut end = start_u32.saturating_add(1);
                if self.peek().1 == '=' || (self.peek().1 == ':' && self.double_colon_token) {
                    self.advance_col(1)?;
                    self.iter.next();
                    end = end.saturating_add(1);
                }
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end,
                })
            }
            // < <= > >= = ==
            '<' | '>' | '=' => {
                self.advance_col(1)?;
                self.iter.next();
                if self.peek().1 == '=' {
                    self.advance_col(1)?;
                    self.iter.next();
                };
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: usize_to_u32(self.peek().0)?,
                })
            }
            '!' if self.peekahead(1).1 == '=' => {
                self.advance_col(2)?;
                self.iter.next();
                self.iter.next();
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: usize_to_u32(self.peek().0)?,
                })
            }
            // CEL logical NOT (standalone `!`)
            #[cfg(feature = "cel-core")]
            '!' if self.enable_cel_tokens => {
                self.advance_col(1)?;
                self.iter.next();
                Token(
                    TokenKind::Cel(CelTokenKind::Not),
                    Span {
                        source: self.source.clone(),
                        line: self.line,
                        col,
                        start: start_u32,
                        end: start_u32.saturating_add(1),
                    },
                )
            }
            #[cfg(feature = "azure-rbac")]
            // RBAC @ token for attribute references
            '@' if self.enable_rbac_tokens => {
                self.advance_col(1)?;
                self.iter.next();
                Token(TokenKind::AzureRbac(AzureRbacTokenKind::At), Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(1),
                })
            }
            '"' => {
                #[cfg(feature = "cel-core")]
                {
                    if self.enable_cel_tokens {
                        return self.read_string_cel('"', false);
                    }
                }
                self.read_string()?
            }
            // CEL string literals: single- or double-quoted, optionally with
            // an `r`/`R` (raw) or `b`/`B` (bytes) prefix, which are detected
            // here because the prefix character is alphabetic.
            #[cfg(feature = "cel-core")]
            'b' | 'B' | 'r' | 'R' if self.enable_cel_tokens && self.is_cel_string_start() => {
                self.read_prefixed_cel_string()?
            }
            #[cfg(feature = "azure-rbac")]
            '\'' if self.allow_single_quoted_strings => self.read_single_quoted_string()?,
            #[cfg(feature = "cel-core")]
            '\'' if self.enable_cel_tokens => self.read_string_cel('\'', false)?,
            '`' => self.read_raw_string()?,
            '\x00' => Token(TokenKind::Eof, Span {
                source: self.source.clone(),
                line: self.line,
                col,
                start: start_u32,
                end: start_u32,
            }),
            _ if chr.is_ascii_digit() => {
                #[cfg(feature = "cel-core")]
                {
                    if self.enable_cel_tokens {
                        self.read_number_cel()?
                    } else {
                        self.read_number()?
                    }
                }
                #[cfg(not(feature = "cel-core"))]
                {
                    self.read_number()?
                }
            },
            _ if chr.is_ascii_alphabetic() || chr == '_' => {
                let mut ident = self.read_ident()?;
                if ident.1.text() == "set" && self.peek().1 == '(' {
                    // set immediately followed by ( is treated as set( if
                    // the next token is ).
                    let state = (self.iter.clone(), self.line, self.col);
                    self.iter.next();

                    // Check it next token is ).
                    let next_tok = self.next_token()?;
                    let is_setp = next_tok.1.text() == ")";

                    // Restore state
                    (self.iter, self.line, self.col) = state;

                    if is_setp {
                        self.iter.next();
                        self.advance_col(1)?;
                        ident.1.end = ident.1.end.saturating_add(1);
                    }
                }
                ident
            }
            _ if self.unknown_char_is_symbol => {
                self.advance_col(1)?;
                self.iter.next();
                Token(TokenKind::Symbol, Span {
                    source: self.source.clone(),
                    line: self.line,
                    col,
                    start: start_u32,
                    end: start_u32.saturating_add(1),
                })
            }
            _ => return Err(self.source.error(self.line, self.col, "invalid character")),
        };

        check_memory_limit()?;
        Ok(token)
    }
}
