// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL type-conversion builtins, `type()`, and the `ip`/`email` predicates.

use crate::ast::{Expr, Ref};
use crate::lexer::Span;
use crate::number::Number;
use crate::value::Value;
use crate::Map as BuiltinsMap;

use alloc::string::ToString as _;
use alloc::vec::Vec;

use super::BuiltinFcn;

use anyhow::Result;

pub fn register(m: &mut BuiltinsMap<&'static str, BuiltinFcn>) {
    m.insert("cel.type", (type_, 1));
    m.insert("cel.int", (int_, 1));
    m.insert("cel.uint", (uint_, 1));
    m.insert("cel.double", (double_, 1));
    m.insert("cel.string", (string_, 1));
    m.insert("cel.bool", (bool_, 1));
    m.insert("cel.ip", (ip, 1));
    m.insert("cel.ip_address", (ip_address, 1));
    m.insert("cel.email", (email, 1));
    m.insert("cel.dyn", (dyn_, 1));
}

/// `dyn(x)`: the identity cast to the dynamic type. With no static type
/// system in v1, `dynamic` values are indistinguishable from plain values,
/// so this is a no-op (the cast never fails).
fn dyn_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(a[0].clone())
}

fn fail() -> Value {
    Value::Undefined
}

/// `type(x)`: the CEL type name of the value.
fn type_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Number(n) => match n {
            Number::Int(_) => "int",
            Number::UInt(_) => "uint",
            Number::Float(_) => "double",
            Number::BigInt(_) => "int",
        },
        Value::Bool(_) => "bool",
        Value::String(_) => "string",
        Value::Null => "null_value",
        Value::Array(_) | Value::Set(_) => "list",
        Value::Object(_) => "map",
        _ => return Ok(fail()),
    }
    .to_string()
    .into())
}

/// `int(x)`: convert to 64-bit signed int (truncating for doubles;
/// parsing for strings — decimal, optional sign).
fn int_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Number(Number::Int(i)) => Value::Number(Number::from(*i)),
        Value::Number(Number::UInt(u)) => i64::try_from(*u)
            .map(|v| Value::Number(Number::from(v)))
            .unwrap_or(fail()),
        Value::Number(Number::Float(f)) => {
            let f = *f;
            // The boundary doubles (±2^63) are out of range per the
            // conformance corpus: `int(±9223372036854775808.0)` is an error.
            if f.is_nan() || f.is_infinite() || f <= i64::MIN as f64 || f >= i64::MAX as f64 {
                fail()
            } else {
                Value::Number(Number::from(f as i64))
            }
        }
        Value::Number(_) => fail(), // BigInt
        Value::String(s) => s
            .parse::<i64>()
            .map(|v| Value::Number(Number::from(v)))
            .unwrap_or(fail()),
        _ => fail(),
    })
}

/// `uint(x)`: convert to 64-bit unsigned int.
fn uint_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Number(Number::UInt(u)) => Value::Number(Number::from(*u)),
        Value::Number(Number::Int(i)) => u64::try_from(*i)
            .map(|v| Value::Number(Number::from(v)))
            .unwrap_or(fail()),
        Value::Number(Number::Float(f)) => {
            let f = *f;
            if f.is_nan() || f.is_infinite() || f < 0.0 || f >= u64::MAX as f64 {
                fail()
            } else {
                Value::Number(Number::from(f as u64))
            }
        }
        Value::Number(_) => fail(),
        Value::String(s) => s
            .parse::<u64>()
            .map(|v| Value::Number(Number::from(v)))
            .unwrap_or(fail()),
        _ => fail(),
    })
}

/// `double(x)`: convert to 64-bit float. Strings may also be `inf`/`-inf`/
/// `nan` (case-insensitive).
fn double_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Number(Number::Int(i)) => Value::Number(Number::from(*i as f64)),
        Value::Number(Number::UInt(u)) => Value::Number(Number::from(*u as f64)),
        Value::Number(Number::Float(f)) => Value::Number(Number::from(*f)),
        Value::Number(_) => fail(),
        Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            match lower.as_str() {
                "inf" | "+inf" => Value::Number(Number::from(f64::INFINITY)),
                "-inf" => Value::Number(Number::from(f64::NEG_INFINITY)),
                "nan" => Value::Number(Number::from(f64::NAN)),
                _ => s
                    .parse::<f64>()
                    .map(|v| Value::Number(Number::from(v)))
                    .unwrap_or(fail()),
            }
        }
        _ => fail(),
    })
}

/// `string(x)`: canonical string rendering of scalars (lists/maps are an
/// error per CEL).
fn string_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Number(n) => {
            let text = match n {
                Number::Int(i) => i.to_string(),
                Number::UInt(u) => u.to_string(),
                Number::Float(f) => f.to_string(),
                Number::BigInt(b) => b.to_string(),
            };
            Value::String(text.into())
        }
        Value::Bool(b) => Value::String(if *b { "true" } else { "false" }.into()),
        Value::String(s) => Value::String(s.clone()),
        Value::Null => Value::String("null".into()),
        _ => fail(),
    })
}

/// `bool(x)`: booleans pass through; strings must be `true`/`false`.
fn bool_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(b) => Value::Bool(*b),
        Value::String(s) => match s.as_ref() {
            "true" | "True" | "TRUE" | "t" | "1" => Value::Bool(true),
            "false" | "False" | "FALSE" | "f" | "0" => Value::Bool(false),
            _ => fail(),
        },
        _ => fail(),
    })
}

// ── ip / email ──────────────────────────────────────────────────────────

/// `ip(x)`: whether `x` is a valid IP address string.
fn ip(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::String(s) => Value::Bool(is_ip(s)),
        _ => fail(),
    })
}

/// `ip_address(x)`: the normalized (lowercased) IP, or an error.
fn ip_address(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::String(s) => {
            if is_ip(s) {
                Value::String(s.to_ascii_lowercase().into())
            } else {
                fail()
            }
        }
        _ => fail(),
    })
}

/// `email(x)`: a pragmatic email-address shape check.
fn email(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::String(s) => Value::Bool(is_email(s)),
        _ => fail(),
    })
}

/// Validate an IPv4 or IPv6 address string.
fn is_ip(s: &str) -> bool {
    is_ipv4(s) || is_ipv6(s)
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && (p.len() == 1 || !p.starts_with('0'))
            && p.parse::<u32>().is_ok_and(|v| v <= 255)
    })
}

/// Validate an IPv6 address (full or `::`-compressed, optional embedded
/// IPv4 suffix).
fn is_ipv6(s: &str) -> bool {
    if s.is_empty() || s.matches("::").count() > 1 {
        return false;
    }
    let (head, tail, compressed) = match s.find("::") {
        Some(idx) => (&s[..idx], &s[idx + 2..], true),
        None => (s, "", false),
    };

    // Head: hex groups separated by `:`.
    let head_groups = if head.is_empty() {
        0
    } else {
        let gs: Vec<&str> = head.split(':').collect();
        if gs.iter().any(|g| g.is_empty() || !is_hex_group(g)) {
            return false;
        }
        gs.len()
    };

    // Tail: hex groups, optionally ending in an embedded IPv4 suffix.
    let tail_groups = if tail.is_empty() {
        0
    } else if tail.contains('.') {
        // Form `[H.]a.b.c.d` where H is an optional hex group; a bare
        // `a.b.c.d` tail is allowed only when the address is compressed and
        // the head is empty (e.g. `::1.2.3.4`).
        let (h, v4) = match tail.rfind(':') {
            Some(i) => (&tail[..i], &tail[i + 1..]),
            None => ("", tail),
        };
        if !is_ipv4(v4) {
            return false;
        }
        if !h.is_empty() && !is_hex_group(h) {
            return false;
        }
        if h.is_empty() && (!compressed || !head.is_empty()) {
            return false;
        }
        1 + if h.is_empty() { 0 } else { 1 }
    } else {
        let gs: Vec<&str> = tail.split(':').collect();
        if gs.iter().any(|g| g.is_empty() || !is_hex_group(g)) {
            return false;
        }
        gs.len()
    };

    let total = head_groups + tail_groups;
    if compressed {
        // `::` must stand for at least one zero group: at most 7 explicit
        // groups (`::` alone is valid).
        total <= 7
    } else {
        total == 8
    }
}

fn is_hex_group(g: &str) -> bool {
    (1..=4).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Pragmatic email shape: `local@domain` with a dotted domain and a TLD of
/// at least two characters.
fn is_email(s: &str) -> bool {
    let (local, domain) = match s.rfind('@') {
        Some(idx) if idx > 0 => (&s[..idx], &s[idx + 1..]),
        _ => return false,
    };
    if local.is_empty()
        || local.len() > 64
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'.'
                || b == b'_'
                || b == b'%'
                || b == b'+'
                || b == b'-'
        })
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    }) && labels[labels.len() - 1].len() >= 2
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
}
