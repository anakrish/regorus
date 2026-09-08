// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL string builtins.
//!
//! v1 notes: `lower`/`upper` are ASCII case mappings (full Unicode case
//! folding is a future enhancement); regex builtins require the `regex`
//! feature.

use crate::ast::{Expr, Ref};
use crate::lexer::Span;
use crate::value::Value;
use crate::Map as BuiltinsMap;

use alloc::string::{String, ToString as _};

use super::{as_i64, as_u64, num_class, BuiltinFcn, NumClass};

use anyhow::Result;

pub fn register(m: &mut BuiltinsMap<&'static str, BuiltinFcn>) {
    m.insert("cel.concat", (concat, 1));
    m.insert("cel.contains", (contains, 2));
    m.insert("cel.starts_with", (starts_with, 2));
    m.insert("cel.ends_with", (ends_with, 2));
    m.insert("cel.lower", (lower, 1));
    m.insert("cel.upper", (upper, 1));
    m.insert("cel.trim", (trim, 1));
    m.insert("cel.trim_prefix", (trim_prefix, 2));
    m.insert("cel.trim_suffix", (trim_suffix, 2));
    m.insert("cel.replace", (replace, 3));
    m.insert("cel.split", (split, 2));
    m.insert("cel.pad_start", (pad_start, 3));
    m.insert("cel.pad_end", (pad_end, 3));
    m.insert("cel.quote", (quote, 1));
    m.insert("cel.unquote", (unquote, 1));
    #[cfg(feature = "regex")]
    m.insert("cel.matches", (matches_, 2));
    #[cfg(feature = "regex")]
    m.insert("cel.match", (first_match, 2));
}

fn fail() -> Value {
    Value::Undefined
}

fn as_str(v: &Value) -> Option<&str> {
    v.as_string().ok().map(|s| s.as_ref())
}

fn two_strings(a: &[Value]) -> Option<(&str, &str)> {
    Some((as_str(&a[0])?, as_str(&a[1])?))
}

/// `concat(parts)`: list of strings.
fn concat(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let Value::Array(parts) = &a[0] else {
        return Ok(fail());
    };
    let mut out = String::new();
    for part in parts.iter() {
        let Some(s) = as_str(part) else {
            return Ok(fail());
        };
        out.push_str(s);
    }
    Ok(Value::String(out.into()))
}

fn contains(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match two_strings(a) {
        Some((hay, needle)) => Value::Bool(hay.contains(needle)),
        None => fail(),
    })
}

fn starts_with(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match two_strings(a) {
        Some((hay, needle)) => Value::Bool(hay.starts_with(needle)),
        None => fail(),
    })
}

/// CEL 2-argument string operator evaluated directly by the RVM
/// `CelString` fast-path instruction (mirrors `starts_with`/`ends_with`/
/// `contains` above, including the `Undefined`-on-non-string result).
pub fn cel_string_op(
    op: crate::rvm::instructions::CelStringOp,
    a: &Value,
    b: &Value,
) -> Result<Value> {
    let (hay, needle) = match (as_str(a), as_str(b)) {
        (Some(h), Some(n)) => (h, n),
        _ => return Ok(fail()),
    };
    Ok(match op {
        crate::rvm::instructions::CelStringOp::StartsWith => Value::Bool(hay.starts_with(needle)),
        crate::rvm::instructions::CelStringOp::EndsWith => Value::Bool(hay.ends_with(needle)),
        crate::rvm::instructions::CelStringOp::Contains => Value::Bool(hay.contains(needle)),
    })
}

fn ends_with(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match two_strings(a) {
        Some((hay, needle)) => Value::Bool(hay.ends_with(needle)),
        None => fail(),
    })
}

fn lower(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match as_str(&a[0]) {
        Some(s) => Value::String(s.to_ascii_lowercase().into()),
        None => fail(),
    })
}

fn upper(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match as_str(&a[0]) {
        Some(s) => Value::String(s.to_ascii_uppercase().into()),
        None => fail(),
    })
}

fn trim(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match as_str(&a[0]) {
        Some(s) => Value::String(s.trim().to_string().into()),
        None => fail(),
    })
}

fn trim_prefix(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match two_strings(a) {
        Some((s, prefix)) => Value::String(s.strip_prefix(prefix).unwrap_or(s).to_string().into()),
        None => fail(),
    })
}

fn trim_suffix(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match two_strings(a) {
        Some((s, suffix)) => Value::String(s.strip_suffix(suffix).unwrap_or(s).to_string().into()),
        None => fail(),
    })
}

/// `replace(s, from, to)`: replaces every occurrence of `from` with `to`.
/// (The 4-argument `n` overload is not supported in v1.)
fn replace(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, from, to) = (as_str(&a[0]), as_str(&a[1]), as_str(&a[2]));
    Ok(match (s, from, to) {
        (Some(s), Some(from), Some(to)) => Value::String(s.replace(from, to).into()),
        _ => fail(),
    })
}

/// `split(s, sep)`: split on a non-empty separator.
fn split(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, sep) = (as_str(&a[0]), as_str(&a[1]));
    Ok(match (s, sep) {
        (Some(s), Some(sep)) if !sep.is_empty() => {
            let parts: crate::value::Array = s.split(sep).map(Value::from).collect();
            parts.into_value()
        }
        _ => fail(),
    })
}

fn pad_args(a: &[Value]) -> Option<(&str, &str, u64)> {
    let (s, pad) = (as_str(&a[0])?, as_str(&a[1])?);
    let n = match num_class(&a[2]) {
        Some(NumClass::Int) => as_i64(&a[2]).and_then(|i| u64::try_from(i).ok())?,
        Some(NumClass::UInt) => as_u64(&a[2])?,
        _ => return None,
    };
    Some((s, pad, n))
}

/// `padStart(s, pad, n)`: left-pad (no-op when `s` is already `n` or more
/// code points long).
fn pad_start(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, pad, n) = match pad_args(a) {
        Some(t) => t,
        None => return Ok(fail()),
    };
    let cur = s.chars().count() as u64;
    if cur >= n || pad.is_empty() {
        return Ok(Value::String(s.to_string().into()));
    }
    let needed = n - cur;
    let mut out = String::new();
    // Repeat the pad, truncating to the needed number of code points.
    let mut produced = 0_u64;
    while produced < needed {
        for c in pad.chars() {
            out.push(c);
            produced += 1;
            if produced == needed {
                break;
            }
        }
    }
    out.push_str(s);
    Ok(Value::String(out.into()))
}

/// `padEnd(s, pad, n)`: right-pad.
fn pad_end(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, pad, n) = match pad_args(a) {
        Some(t) => t,
        None => return Ok(fail()),
    };
    let cur = s.chars().count() as u64;
    if cur >= n || pad.is_empty() {
        return Ok(Value::String(s.to_string().into()));
    }
    let needed = n - cur;
    let mut out = s.to_string();
    let mut produced = 0_u64;
    while produced < needed {
        for c in pad.chars() {
            out.push(c);
            produced += 1;
            if produced == needed {
                break;
            }
        }
    }
    Ok(Value::String(out.into()))
}

/// `quote(s)`: a valid double-quoted CEL string literal containing `s`.
fn quote(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let Some(s) = as_str(&a[0]) else {
        return Ok(fail());
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0007}' => out.push_str("\\a"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000B}' => out.push_str("\\v"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(Value::String(out.into()))
}

/// `unquote(s)`: the value of a quoted string literal (inverse of
/// `quote`). An unquoted argument is returned unchanged.
fn unquote(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let Some(s) = as_str(&a[0]) else {
        return Ok(fail());
    };
    let inner = s
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')));
    let Some(inner) = inner else {
        // Not quoted: return as-is.
        return Ok(Value::String(s.to_string().into()));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('a') => out.push('\u{0007}'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('v') => out.push('\u{000B}'),
            Some('\'') => out.push('\''),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    Ok(Value::String(out.into()))
}

/// `matches(s, re)`: whether `s` matches the regex (feature `regex`).
#[cfg(feature = "regex")]
fn matches_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, re) = match two_strings(a) {
        Some(t) => t,
        None => return Ok(fail()),
    };
    Ok(match regex::Regex::new(re) {
        Ok(r) => Value::Bool(r.is_match(s)),
        Err(_) => fail(),
    })
}

/// `match(s, re)`: the first match as a list of capture groups, or `null`.
#[cfg(feature = "regex")]
fn first_match(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (s, re) = match two_strings(a) {
        Some(t) => t,
        None => return Ok(fail()),
    };
    Ok(match regex::Regex::new(re) {
        Ok(r) => match r.captures(s) {
            Some(caps) => {
                let parts: crate::value::Array = caps
                    .iter()
                    .map(|m| m.map(|m| Value::from(m.as_str())).unwrap_or(Value::Null))
                    .collect();
                parts.into_value()
            }
            None => Value::Null,
        },
        Err(_) => fail(),
    })
}
