// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![allow(clippy::pattern_type_mismatch)]

use crate::ast::{Expr, Ref};
use crate::builtins;
use crate::builtins::utils::{
    enforce_limit, ensure_args_count, ensure_string, ensure_string_element,
};
use crate::lexer::Span;
use crate::utils::limits::LimitError;
use crate::value::Value;
use crate::*;

use alloc::collections::BTreeSet;
use anyhow::{bail, Result};
use core::{iter::Peekable, str::Chars};
use regex::bytes::{Regex, RegexBuilder};

const GLOB_REGEX_SIZE_LIMIT: usize = 10_485_760;

pub fn register(m: &mut builtins::BuiltinsMap<&'static str, builtins::BuiltinFcn>) {
    m.insert("glob.match", (glob_match, 3));
    m.insert("glob.quote_meta", (quote_meta, 1));
}

// Translates a glob to a regex with the syntax and semantics of the glob library
// OPA uses (github.com/gobwas/glob): `?`, `*` and classes match one character
// (not one byte), `*` and `?` do not match separators, `**` matches anything,
// classes are `[abc]`, `[a-z]` or negated with a leading `!`, `{a,b}` holds
// alternatives and `\` escapes the next character.
struct GlobTranslator<'a> {
    chars: Peekable<Chars<'a>>,
    separators: &'a BTreeSet<char>,
    depth: usize,
    regex: String,
    limit: usize,
}

enum SequenceEnd {
    Eof,
    Comma,
    Close,
}

#[derive(Debug)]
struct InvalidGlob;

impl core::fmt::Display for InvalidGlob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid glob")
    }
}

fn invalid_glob<T>() -> Result<T> {
    Err(anyhow::Error::msg(InvalidGlob))
}

fn size_limit_error(limit: usize) -> anyhow::Error {
    LimitError::RegexSizeLimitExceeded { limit }.into()
}

impl GlobTranslator<'_> {
    fn push(&mut self, text: &str) -> Result<()> {
        if text.len() > self.limit.saturating_sub(self.regex.len()) {
            return Err(size_limit_error(self.limit));
        }
        let needed = self.regex.len().saturating_add(text.len());
        if needed > self.regex.capacity() {
            let capacity = self
                .regex
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(self.limit);
            #[cfg(all(feature = "allocator-memory-limits", not(miri)))]
            let capacity = match crate::utils::limits::check_memory_allocation(capacity) {
                Ok(()) => capacity,
                Err(_) => {
                    crate::utils::limits::check_memory_allocation(needed)?;
                    needed
                }
            };
            self.regex
                .try_reserve_exact(capacity.saturating_sub(self.regex.len()))?;
            #[cfg(all(feature = "allocator-memory-limits", not(miri)))]
            crate::utils::limits::check_global_memory_limit()?;
        }
        self.regex.push_str(text);
        Ok(())
    }

    fn push_literal(&mut self, c: char) -> Result<()> {
        // Match regex::escape without allocating the escaped string.
        if matches!(
            c,
            '\\' | '.'
                | '+'
                | '*'
                | '?'
                | '('
                | ')'
                | '|'
                | '['
                | ']'
                | '{'
                | '}'
                | '^'
                | '$'
                | '#'
                | '&'
                | '-'
                | '~'
        ) {
            self.push("\\")?;
        }
        self.push(c.encode_utf8(&mut [0; 4]))
    }

    fn push_single(&mut self) -> Result<()> {
        if self.separators.is_empty() {
            self.push("(?s:.)")
        } else {
            self.push("[^")?;
            for c in self.separators {
                enforce_limit()?;
                self.push_literal(*c)?;
            }
            self.push("]")
        }
    }

    fn sequence(&mut self) -> Result<SequenceEnd> {
        let in_terms = self.depth > 0;
        loop {
            enforce_limit()?;
            let Some(c) = self.chars.next() else {
                return Ok(SequenceEnd::Eof);
            };
            match c {
                '{' => self.terms()?,
                ',' if in_terms => return Ok(SequenceEnd::Comma),
                '}' if in_terms => return Ok(SequenceEnd::Close),
                '[' => self.class()?,
                '?' => self.push_single()?,
                '*' if self.chars.next_if_eq(&'*').is_some() => {
                    self.push("(?s:.*)")?;
                }
                '*' => {
                    self.push_single()?;
                    self.push("*")?;
                }
                _ => self.push_text_char(c)?,
            }
        }
    }

    fn push_text_char(&mut self, c: char) -> Result<()> {
        match c {
            '\\' => match self.chars.next() {
                Some(escaped) => self.push_literal(escaped),
                None => invalid_glob(),
            },
            _ => self.push_literal(c),
        }
    }

    fn terms(&mut self) -> Result<()> {
        if self.depth >= crate::utils::depth::MAX_DEPTH {
            return Err(crate::utils::depth::DepthExceeded(crate::utils::depth::MAX_DEPTH).into());
        }
        self.depth = self.depth.saturating_add(1);
        self.push("(?:")?;
        loop {
            match self.sequence()? {
                SequenceEnd::Comma => self.push("|")?,
                SequenceEnd::Close => break,
                SequenceEnd::Eof => return invalid_glob(),
            }
        }
        self.push(")")?;
        self.depth = self.depth.saturating_sub(1);
        Ok(())
    }

    fn class(&mut self) -> Result<()> {
        let negated = self.chars.next_if_eq(&'!').is_some();
        let Some(first) = self.chars.next() else {
            return invalid_glob();
        };
        self.push(if negated { "[^" } else { "[" })?;
        if self.chars.next_if_eq(&'-').is_some() {
            let (Some(hi), Some(']')) = (self.chars.next(), self.chars.next()) else {
                return invalid_glob();
            };
            if hi < first {
                return invalid_glob();
            }
            self.push_literal(first)?;
            self.push("-")?;
            self.push_literal(hi)?;
        } else {
            if first == ']' {
                return invalid_glob();
            }
            self.push_text_char(first)?;
            while let Some(c) = self.chars.next() {
                enforce_limit()?;
                if c == ']' {
                    return self.push("]");
                }
                self.push_text_char(c)?;
            }
            return invalid_glob();
        }
        self.push("]")
    }
}

fn translate_glob(pattern: &str, separators: &BTreeSet<char>, limit: usize) -> Result<String> {
    let mut translator = GlobTranslator {
        chars: pattern.chars().peekable(),
        separators,
        depth: 0,
        regex: String::new(),
        limit,
    };
    translator.push("\\A(?:")?;
    match translator.sequence()? {
        SequenceEnd::Eof => {}
        _ => return invalid_glob(),
    }
    translator.push(")\\z")?;
    Ok(translator.regex)
}

fn compile_glob(pattern: &str, separators: &BTreeSet<char>, span: &Span) -> Result<Regex> {
    let regex = match translate_glob(pattern, separators, GLOB_REGEX_SIZE_LIMIT) {
        Ok(regex) => regex,
        Err(e) if !e.is::<InvalidGlob>() => return Err(e),
        _ => bail!(span.error("invalid glob")),
    };
    build_regex(&regex, span, GLOB_REGEX_SIZE_LIMIT)
}

fn build_regex(pattern: &str, span: &Span, limit: usize) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .size_limit(limit)
        .dfa_size_limit(limit)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => size_limit_error(limit),
            _ => anyhow::anyhow!(span.error("invalid glob")),
        })
}

fn make_glob(pattern: &str, separators: &BTreeSet<char>, span: &Span) -> Result<Regex> {
    #[cfg(feature = "cache")]
    if pattern.len() <= GLOB_REGEX_SIZE_LIMIT {
        let mut key = format!("{}:", separators.len());
        key.extend(separators);
        key.push_str(pattern);
        {
            let mut cache = crate::cache::GLOB_CACHE.lock();
            if let Some(matcher) = cache.get(&key) {
                return Ok(matcher.clone());
            }
        }
        let matcher = compile_glob(pattern, separators, span)?;
        {
            let mut cache = crate::cache::GLOB_CACHE.lock();
            cache.put(key, matcher.clone());
        }
        return Ok(matcher);
    }
    compile_glob(pattern, separators, span)
}

fn glob_match(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "glob.match";
    ensure_args_count(span, name, params, args, 3)?;

    let pattern = ensure_string(name, &params[0], &args[0])?;
    let value = ensure_string(name, &params[2], &args[2])?;

    let separators = match &args[1] {
        Value::Null => BTreeSet::new(),
        Value::Array(delimiters) => {
            let mut separators = BTreeSet::new();
            for (idx, delimiter) in delimiters.iter().enumerate() {
                enforce_limit()?;
                let d = ensure_string_element(name, &params[1], delimiter, idx)?;
                let mut chars = d.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => {
                        separators.insert(c);
                    }
                    _ => bail!(params[1]
                        .span()
                        .error("delimiters must be single character")),
                }
            }
            if separators.is_empty() {
                separators.insert('.');
            }
            separators
        }
        _ => bail!(params[1]
            .span()
            .error(format!("{name} requires string array").as_str())),
    };

    let glob = make_glob(pattern.as_ref(), &separators, params[0].span())?;
    // Match the regex directly so the result does not depend on the host OS.
    Ok(Value::Bool(glob.is_match(value.as_bytes())))
}

fn quote_meta(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "glob.quote_meta";
    ensure_args_count(span, name, params, args, 1)?;

    let pattern = ensure_string(name, &params[0], &args[0])?;
    let mut quoted = String::with_capacity(pattern.len());
    for c in pattern.chars() {
        if matches!(c, '*' | '?' | '\\' | '[' | ']' | '{' | '}') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    Ok(Value::String(quoted.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translated_glob_limit_counts_utf8_and_generated_syntax() -> Result<()> {
        let separators = BTreeSet::from(['é']);
        let expected = r"\A(?:\.[^é])\z";
        assert_eq!(translate_glob(".?", &separators, expected.len())?, expected);
        let limit = expected.len().saturating_sub(1);
        assert_eq!(
            translate_glob(".?", &separators, limit)
                .err()
                .and_then(|err| err.downcast::<LimitError>().ok()),
            Some(LimitError::RegexSizeLimitExceeded { limit })
        );
        Ok(())
    }

    #[test]
    fn glob_distinguishes_compiled_size_limit_and_syntax_error() -> Result<()> {
        let source = crate::Source::from_contents("glob.rego".into(), "a".into())?;
        let span = Span {
            source,
            line: 1,
            col: 1,
            start: 0,
            end: 1,
        };
        let pattern = translate_glob("a?", &BTreeSet::new(), GLOB_REGEX_SIZE_LIMIT)?;
        let limit = 1;
        assert_eq!(
            build_regex(&pattern, &span, limit)
                .err()
                .and_then(|err| err.downcast::<LimitError>().ok()),
            Some(LimitError::RegexSizeLimitExceeded { limit })
        );
        let error = compile_glob("[", &BTreeSet::new(), &span)
            .err()
            .ok_or_else(|| anyhow::anyhow!("unterminated class compiled"))?;
        assert!(!error.is::<LimitError>());
        assert!(error.to_string().contains("invalid glob"));
        Ok(())
    }
}
