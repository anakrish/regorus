// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//! CEL conformance runner for the upstream `google/cel-spec` corpus.
//!
//! Mirrors the `--test opa` runner: clones the corpus at a pinned tag into
//! `target/`, runs every test in `tests/simple/testdata/*.textproto`
//! (eval-phase tests only), and compares results against the expected
//! `value` matcher (default: `true`) or the `eval_error` matcher.
//!
//! Usage:
//!   cargo test --features cel-full,std,arc --test cel              # full report
//!   cargo test --features cel-full,std,arc --test cel -- plumbing  # one file
//!
//! The committed supported list is `tests/cel.passing` (one file name per
//! line, like `tests/opa.passing`). A fresh result is written to
//! `target/cel.passing` for diffing; prepush runs only the committed list.
//! See `CEL-CONFORMANCE.md` for the gap analysis behind the skip lists.

use regorus::cel::compile_cel;
use regorus::value::Object;
use regorus::{Rc, Value};
use std::collections::HashMap;

use anyhow::{bail, Context as _, Result};
use clap::Parser;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const CEL_SPEC_REPO: &str = "https://github.com/google/cel-spec";
/// Pinned corpus revision (test format + expected results).
const CEL_SPEC_TAG: &str = "v0.25.3";
const PASSING_LIST: &str = "tests/cel.passing";
const FRESH_PASSING_LIST: &str = "target/cel.passing";

/// Files that are out of scope for the v1 interpreter (protobuf types,
/// check phase, or extension libraries). See CEL-CONFORMANCE.md.
const CEL_SKIP_FILES: &[&str] = &[
    "bindings_ext",   // `cel.bind(...)` scoped-bindings extension
    "block_ext",      // `cel.block(...)` + `cel.index(i)` extension
    "encoders_ext",   // base64/JSON encoders over `bytes`
    "enums",          // protobuf enums
    "lists_ext",      // list extension library (sort/slice/flatten/...)
    "macros2",        // transformMap/transformList/existsOne (new-spec macros)
    "math_ext",       // `math.*` namespaced functions
    "namespace",      // imports / package resolution
    "network_ext",    // `cidr(...)`/`containsIP(...)` network extension
    "optionals",      // the `optional` type
    "proto2",         // protobuf messages
    "proto2_ext",     // proto2 extension functions
    "proto3",         // protobuf messages
    "string_ext",     // string extension library (indexOf/substring/format/...)
    "timestamps",     // the `timestamp` type
    "type_deduction", // check phase (no type checker)
    "unknowns",       // unknown-value propagation (no checker)
    "wrappers",       // protobuf well-known wrapper types
];

// ── protobuf text format (minimal reader) ────────────────────────────────

/// A parsed textproto value.
#[derive(Debug, Clone, PartialEq)]
enum Tp {
    /// `null_value` (or an absent oneof).
    Null,
    Bool(bool),
    /// Raw numeric or keyword literal (`-1`, `1e12`, `NaN`, `-inf`).
    Num(String),
    Str(String),
    /// Raw bytes (a textproto `bytes` field; not valid UTF-8).
    Bytes(Vec<u8>),
    /// A proto enum member (e.g. `primitive: INT64`); parse-and-ignore.
    Enum(String),
    /// A message: ordered `(field, value)` pairs; repeated fields repeat.
    Msg(Vec<(String, Tp)>),
}

impl Tp {
    /// The last value stored under `field`, if any.
    fn get(&self, field: &str) -> Option<&Tp> {
        match self {
            Tp::Msg(fields) => fields
                .iter()
                .rev()
                .find(|(name, _)| name == field)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// All values stored under `field` (repeated/map entries, in order).
    fn gets(&self, field: &str) -> Vec<&Tp> {
        match self {
            Tp::Msg(fields) => fields
                .iter()
                .filter(|(name, _)| name == field)
                .map(|(_, v)| v)
                .collect(),
            _ => vec![],
        }
    }

    /// The `name: "..."` field, if any.
    fn name(&self) -> Option<&str> {
        self.get("name").and_then(Tp::as_str)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Tp::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Tp::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_num(&self) -> Option<&str> {
        match self {
            Tp::Num(n) => Some(n.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Str(Vec<u8>),
    Colon,
    Open,
    Close,
    OpenBracket,
    CloseBracket,
}

impl Tok {
    fn label(&self) -> String {
        match self {
            Tok::Ident(s) | Tok::Num(s) => s.clone(),
            Tok::Str(b) => String::from_utf8_lossy(b).into_owned(),
            Tok::Colon => ":".into(),
            Tok::Open => "{".into(),
            Tok::Close => "}".into(),
            Tok::OpenBracket => "[".into(),
            Tok::CloseBracket => "]".into(),
        }
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>> {
    let mut toks = vec![];
    let mut chars = src.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' | '\r' | '\n' | ',' => {
                // Commas are valid separators between textproto values.
                chars.next();
            }
            '#' => {
                while let Some(&c) = chars.peek() {
                    chars.next();
                    if c == '\n' {
                        break;
                    }
                }
            }
            '/' => {
                // `//` line comment; anything else is invalid textproto.
                let next = chars.clone().next().unwrap_or('\0');
                if next == '/' {
                    while let Some(&c) = chars.peek() {
                        chars.next();
                        if c == '\n' {
                            break;
                        }
                    }
                } else {
                    bail!("unexpected character '/' in textproto");
                }
            }
            '"' | '\'' => {
                let quote = c;
                chars.next();
                // Textproto strings are byte sequences (escapes like
                // `\xHH`/`\ooo` denote raw bytes); the final byte string
                // must be valid UTF-8.
                let mut bytes = Vec::new();
                loop {
                    let Some(c) = chars.next() else {
                        bail!("unterminated string literal");
                    };
                    if c == quote {
                        break;
                    }
                    if c != '\\' {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        continue;
                    }
                    let Some(e) = chars.next() else {
                        bail!("unterminated escape sequence");
                    };
                    match e {
                        '"' | '\\' | '?' | '\'' | '`' => bytes.push(e as u8),
                        'a' => bytes.push(7),
                        'b' => bytes.push(8),
                        'f' => bytes.push(12),
                        'n' => bytes.push(b'\n'),
                        'r' => bytes.push(b'\r'),
                        't' => bytes.push(b'\t'),
                        'v' => bytes.push(11),
                        'x' => {
                            let mut h = String::new();
                            for _ in 0..2 {
                                let Some(d) = chars.next() else {
                                    bail!("truncated \\x escape");
                                };
                                h.push(d);
                            }
                            bytes.push(u8::from_str_radix(&h, 16).context("bad \\x escape")?);
                        }
                        'u' | 'U' => {
                            let n = if e == 'U' { 8 } else { 4 };
                            let mut h = String::new();
                            for _ in 0..n {
                                let Some(d) = chars.next() else {
                                    bail!("truncated \\u escape");
                                };
                                h.push(d);
                            }
                            let v = u32::from_str_radix(&h, 16)
                                .map_err(|_| anyhow::anyhow!("bad \\u escape: \\{h}"))?;
                            let ch = char::from_u32(v)
                                .ok_or_else(|| anyhow::anyhow!("bad code point \\{h}"))?;
                            let mut buf = [0u8; 4];
                            bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        '0'..='7' => {
                            // Octal escape: up to 3 octal digits; the first
                            // digit is already consumed.
                            let mut v = e as u32 - '0' as u32;
                            let mut n = 1;
                            while n < 3 {
                                if let Some(&d @ '0'..='7') = chars.peek() {
                                    chars.next();
                                    v = v * 8 + (d as u32 - '0' as u32);
                                    n += 1;
                                } else {
                                    break;
                                }
                            }
                            bytes.push(v as u8);
                        }
                        _ => bail!("unsupported escape \\{e}"),
                    }
                }
                toks.push(Tok::Str(bytes));
            }
            '-' | '+' => {
                // A sign starts a signed number (`-1`) or a signed keyword
                // numeric (`-inf`); standalone signs are invalid textproto.
                let mut lit = String::new();
                lit.push(c);
                chars.next();
                match chars.peek() {
                    Some('0'..='9') => {
                        while let Some(&d) = chars.peek() {
                            match d {
                                '0'..='9' | '.' => {
                                    lit.push(d);
                                    chars.next();
                                }
                                'e' | 'E' if !lit.contains('e') && !lit.contains('E') => {
                                    lit.push(d);
                                    chars.next();
                                    if let Some(s) = chars.peek().copied() {
                                        if s == '+' || s == '-' {
                                            lit.push(s);
                                            chars.next();
                                        }
                                    }
                                }
                                _ => break,
                            }
                        }
                        toks.push(Tok::Num(lit));
                    }
                    Some('N') | Some('n') | Some('i') => {
                        // Keyword numerics: NaN, inf, infinity.
                        while let Some(&d) = chars.peek() {
                            if d.is_ascii_alphabetic() {
                                lit.push(d);
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        toks.push(Tok::Num(lit));
                    }
                    _ => bail!("unexpected character '{c}' in textproto"),
                }
            }
            '0'..='9' => {
                let mut lit = String::new();
                while let Some(&d) = chars.peek() {
                    match d {
                        '0'..='9' | '.' => {
                            lit.push(d);
                            chars.next();
                        }
                        'e' | 'E' if !lit.contains('e') && !lit.contains('E') => {
                            lit.push(d);
                            chars.next();
                            if let Some(s) = chars.peek().copied() {
                                if s == '+' || s == '-' {
                                    lit.push(s);
                                    chars.next();
                                }
                            }
                        }
                        _ => break,
                    }
                }
                toks.push(Tok::Num(lit));
            }
            'A'..='Z' | 'a'..='z' | '_' => {
                let mut s = String::new();
                while let Some(&d) = chars.peek() {
                    // `/` is allowed mid-identifier: the `google.protobuf.Any`
                    // entry shorthand uses a bare type URL
                    // (`[type.googleapis.com/...]`).
                    if d.is_ascii_alphanumeric() || d == '_' || d == '.' || d == '/' {
                        s.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                toks.push(Tok::Ident(s));
            }
            ':' => {
                chars.next();
                toks.push(Tok::Colon);
            }
            '{' => {
                chars.next();
                toks.push(Tok::Open);
            }
            '}' => {
                chars.next();
                toks.push(Tok::Close);
            }
            '[' => {
                chars.next();
                toks.push(Tok::OpenBracket);
            }
            ']' => {
                chars.next();
                toks.push(Tok::CloseBracket);
            }
            other => bail!("unexpected character '{other}' in textproto"),
        }
    }
    Ok(toks)
}

struct TextProto {
    toks: Vec<Tok>,
    pos: usize,
}

impl TextProto {
    fn new(src: &str) -> Result<Self> {
        Ok(Self {
            toks: tokenize(src)?,
            pos: 0,
        })
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    /// Parse a message body: fields until `}` (or end of input at top level).
    fn parse_fields(&mut self) -> Result<Tp> {
        let mut fields = vec![];
        loop {
            match self.peek().cloned() {
                None => return Ok(Tp::Msg(fields)),
                Some(Tok::Close) => {
                    self.pos += 1;
                    return Ok(Tp::Msg(fields));
                }
                Some(Tok::Ident(name)) => {
                    self.pos += 1;
                    match self.peek() {
                        Some(Tok::Colon) => {
                            self.pos += 1;
                            self.push_value(&mut fields, name.clone())?;
                        }
                        Some(Tok::Open) => {
                            self.pos += 1;
                            let inner = self.parse_fields()?;
                            fields.push((name.clone(), inner));
                        }
                        _ => bail!("expected ':' or '{{' after field '{name}'"),
                    }
                }
                Some(Tok::OpenBracket) => {
                    // A `[...] { ... }` pair at message level is the textproto
                    // shorthand for a `google.protobuf.Any` entry
                    // (`[type_url] { unpacked fields }`); protobuf objects are
                    // out of scope, so skip both parts.
                    self.pos += 1; // consume the opening `[`.
                    let mut depth = 1;
                    while depth > 0 {
                        match self.peek() {
                            Some(Tok::OpenBracket) => depth += 1,
                            Some(Tok::CloseBracket) => depth -= 1,
                            Some(_) => {}
                            None => bail!("unterminated list literal"),
                        }
                        self.pos += 1;
                    }
                    if matches!(self.peek(), Some(Tok::Open)) {
                        self.pos += 1;
                        self.parse_fields()?;
                    }
                }
                Some(other) => bail!("expected field, got {}", other.label()),
            }
        }
    }

    /// Parse the value of a `name: <value>` field.
    fn push_value(&mut self, fields: &mut Vec<(String, Tp)>, name: String) -> Result<()> {
        match self.peek().cloned() {
            Some(Tok::Open) => {
                self.pos += 1;
                let inner = self.parse_fields()?;
                fields.push((name, inner));
            }
            Some(Tok::Str(b)) => {
                self.pos += 1;
                // Adjacent string literals concatenate (textproto).
                let mut bytes = b;
                while let Some(Tok::Str(rest)) = self.peek().cloned() {
                    self.pos += 1;
                    bytes.extend_from_slice(&rest);
                }
                let tp = match String::from_utf8(bytes) {
                    Ok(s) => Tp::Str(s),
                    Err(buf) => Tp::Bytes(buf.into_bytes()),
                };
                fields.push((name, tp));
            }
            Some(Tok::Num(n)) => {
                self.pos += 1;
                fields.push((name, Tp::Num(n.clone())));
            }
            Some(Tok::OpenBracket) => {
                // `[a, b, ...]` shorthand for a repeated field.
                self.pos += 1;
                loop {
                    match self.peek().cloned() {
                        Some(Tok::CloseBracket) => {
                            self.pos += 1;
                            break;
                        }
                        Some(tok) => {
                            self.pos += 1;
                            let tp = match tok {
                                Tok::Str(b) => match String::from_utf8(b) {
                                    Ok(s) => Tp::Str(s),
                                    Err(buf) => Tp::Bytes(buf.into_bytes()),
                                },
                                Tok::Num(n) => Tp::Num(n),
                                Tok::Ident(w) => match w.as_str() {
                                    "true" => Tp::Bool(true),
                                    "false" => Tp::Bool(false),
                                    "NULL_VALUE" => Tp::Null,
                                    _ if w.parse::<f64>().is_ok() => Tp::Num(w),
                                    _ => Tp::Enum(w),
                                },
                                Tok::Open => self.parse_fields()?,
                                other => bail!("unsupported list element {other:?}"),
                            };
                            fields.push((name.clone(), tp));
                        }
                        None => bail!("unterminated list literal"),
                    }
                }
            }
            Some(Tok::Ident(w)) => {
                self.pos += 1;
                let tp = match w.as_str() {
                    "true" => Tp::Bool(true),
                    "false" => Tp::Bool(false),
                    "NULL_VALUE" => Tp::Null,
                    // Keyword numerics: NaN, inf, infinity.
                    _ if w.parse::<f64>().is_ok() => Tp::Num(w.clone()),
                    // Proto enum members (`INT64`, `DYNAMIC`, ...): keep the
                    // name; never read by the value extractors.
                    _ => Tp::Enum(w.clone()),
                };
                fields.push((name, tp));
            }
            _ => bail!("missing value for field '{name}'"),
        }
        Ok(())
    }
}

// ── test model ───────────────────────────────────────────────────────────

/// Why a test cannot be run at all (reported as SKIP, not FAIL).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Skip {
    CheckPhase,
    Unknowns,
    Proto,
    Bytes,
    UnsupportedValue,
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Skip::CheckPhase => "check phase",
            Skip::Unknowns => "unknown propagation",
            Skip::Proto => "protobuf value",
            Skip::Bytes => "bytes value",
            Skip::UnsupportedValue => "unsupported value",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone)]
enum Matcher {
    /// Expected concrete value (NaN-aware deep equality).
    Value(Value),
    /// Any error (parse/compile/runtime).
    Error,
}

#[derive(Debug, Clone)]
struct CelTest {
    name: String,
    section: String,
    expr: String,
    /// `bindings` as the inner `cel.expr.Value` textproto values.
    bindings: Vec<(String, Tp)>,
    container: Option<String>,
    /// `None` means "must evaluate to `true`" (the corpus default).
    matcher: Option<Matcher>,
    skip: Option<Skip>,
}

#[derive(Debug, Clone)]
struct TestFile {
    tests: Vec<CelTest>,
}

/// Convert a `cel.expr.Value` textproto message to a [`Value`].
fn extract_cel_value(v: &Tp) -> Result<Value, Skip> {
    let Tp::Msg(fields) = v else {
        return Err(Skip::UnsupportedValue);
    };
    // `cel.expr.Value` is a oneof: take the first known variant field.
    let (field, val) = fields
        .iter()
        .find(|(name, _)| {
            matches!(
                name.as_str(),
                "null_value"
                    | "bool_value"
                    | "int64_value"
                    | "uint64_value"
                    | "double_value"
                    | "string_value"
                    | "bytes_value"
                    | "list_value"
                    | "map_value"
            )
        })
        .map(|(name, val)| (name.as_str(), val))
        .ok_or(Skip::UnsupportedValue)?;
    match field {
        "null_value" => Ok(Value::Null),
        "bool_value" => val.as_bool().map(Value::Bool).ok_or(Skip::UnsupportedValue),
        "int64_value" => val
            .as_num()
            .and_then(|s| s.parse::<i64>().ok())
            .map(Value::from)
            .ok_or(Skip::UnsupportedValue),
        "uint64_value" => {
            let raw = val
                .as_num()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(Skip::UnsupportedValue)?;
            // Values that fit in `i64` compare equal across the engine's
            // int/uint distinction, so normalize down when possible.
            if raw <= i64::MAX as u64 {
                Ok(Value::from(raw as i64))
            } else {
                Ok(Value::from(raw))
            }
        }
        "double_value" => val
            .as_num()
            .and_then(|s| s.parse::<f64>().ok())
            .map(Value::from)
            .ok_or(Skip::UnsupportedValue),
        "string_value" => val
            .as_str()
            .map(|s| Value::from(s.to_string()))
            .ok_or(Skip::UnsupportedValue),
        "bytes_value" => Err(Skip::Bytes),
        "list_value" => {
            let Tp::Msg(items) = val else {
                return Err(Skip::UnsupportedValue);
            };
            let mut out = vec![];
            for item in items
                .iter()
                .filter(|(name, _)| name == "values")
                .map(|(_, v)| v)
            {
                out.push(extract_cel_value(item)?);
            }
            Ok(Value::from(out))
        }
        "map_value" => {
            let Tp::Msg(entries) = val else {
                return Err(Skip::UnsupportedValue);
            };
            let mut out: BTreeMap<Value, Value> = BTreeMap::new();
            for entry in entries.iter().map(|(_, v)| v) {
                let key = entry
                    .get("key")
                    .map(extract_cel_value)
                    .transpose()?
                    .ok_or(Skip::UnsupportedValue)?;
                let value = entry
                    .get("value")
                    .map(extract_cel_value)
                    .transpose()?
                    .ok_or(Skip::UnsupportedValue)?;
                out.insert(key, value);
            }
            Ok(Value::from(out))
        }
        _ => Err(Skip::UnsupportedValue),
    }
}

/// Deep equality with conformance semantics: any NaN matches any NaN, maps
/// compare order-insensitively, lists order-sensitively.
fn values_match(expected: &Value, actual: &Value) -> bool {
    let e_nan = is_nan(expected);
    let a_nan = is_nan(actual);
    if e_nan || a_nan {
        return e_nan && a_nan;
    }
    match (expected, actual) {
        (Value::Array(x), Value::Array(y)) => {
            let (x, y) = (x.as_ref(), y.as_ref());
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(i, j)| values_match(i, j))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).map(|bv| values_match(v, bv)).unwrap_or(false))
        }
        _ => expected == actual,
    }
}

fn is_nan(v: &Value) -> bool {
    matches!(v, Value::Number(_)) && v.as_f64().map(|f| f.is_nan()).unwrap_or(false)
}

// ── file loading ─────────────────────────────────────────────────────────

fn parse_test_file(path: &Path) -> Result<TestFile> {
    let src = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut parser = TextProto::new(&src)?;
    let file = parser.parse_fields()?;
    let mut tests = vec![];
    for section in file.gets("section") {
        let section_name = section.name().unwrap_or("(unnamed)").to_string();
        for test in section.gets("test") {
            let name = test.name().unwrap_or("(unnamed)").to_string();
            let expr = test
                .get("expr")
                .and_then(|e| e.as_str())
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("test '{name}' has no expr"))?;
            let mut bindings = vec![];
            for b in test.gets("bindings") {
                let key = b
                    .get("key")
                    .and_then(|k| k.as_str())
                    .ok_or_else(|| anyhow::anyhow!("binding without key in '{name}'"))?
                    .to_string();
                // `bindings { key, value: ExprValue { value: <cel value> } }`
                let value = b
                    .get("value")
                    .and_then(|v| v.get("value"))
                    .ok_or_else(|| anyhow::anyhow!("binding without value in '{name}'"))?;
                bindings.push((key, value.clone()));
            }
            let check_only = test
                .get("check_only")
                .and_then(|c| c.as_bool())
                .unwrap_or(false);
            let container = test
                .get("container")
                .and_then(|c| c.as_str())
                .map(str::to_string);

            // Result matcher (oneof), with skip reasons for unsupported ones.
            let mut skip: Option<Skip> = None;
            let mut matcher: Option<Matcher> = None;
            if check_only {
                skip = Some(Skip::CheckPhase);
            } else if test.gets("unknown").first().is_some()
                || test.gets("any_unknowns").first().is_some()
            {
                skip = Some(Skip::Unknowns);
            } else if let Some(v) = test.get("value") {
                match extract_cel_value(v) {
                    Ok(value) => matcher = Some(Matcher::Value(value)),
                    Err(reason) => skip = Some(reason),
                }
            } else if let Some(t) = test.get("typed_result") {
                // Check-phase result; compare the inner value leniently.
                match t.get("value").map(extract_cel_value).transpose() {
                    Ok(Some(value)) => matcher = Some(Matcher::Value(value)),
                    Ok(None) => {}
                    Err(reason) => skip = Some(reason),
                }
            } else if test.gets("eval_error").first().is_some()
                || test.gets("any_eval_errors").first().is_some()
            {
                matcher = Some(Matcher::Error);
            }
            tests.push(CelTest {
                name,
                section: section_name.clone(),
                expr,
                bindings,
                container,
                matcher,
                skip,
            });
        }
    }
    Ok(TestFile { tests })
}

// ── runner ───────────────────────────────────────────────────────────────

#[derive(Debug)]
enum Outcome {
    Passed,
    Skipped(Skip),
    Failed(String),
}

fn expects_error(t: &CelTest) -> bool {
    matches!(t.matcher.as_ref(), Some(Matcher::Error))
}

/// Insert a dotted binding into a per-root object tree. `parts` are the
/// intermediate keys; the leaf is stored under the last one. Existing
/// object nodes are merged into; existing leaves are kept (longer prefix
/// wins).
fn insert_dotted(map: &mut BTreeMap<Value, Value>, parts: &[Value], leaf: &Value) {
    match parts.split_first() {
        Some((k, rest)) if rest.is_empty() => {
            map.entry(k.clone()).or_insert_with(|| leaf.clone());
        }
        Some((k, rest)) => {
            if !matches!(map.get(k), Some(Value::Object(_))) {
                map.insert(k.clone(), Value::Object(Rc::new(Object::new())));
            }
            let mut child: BTreeMap<Value, Value> = BTreeMap::new();
            if let Some(Value::Object(o)) = map.get(k) {
                for (ck, cv) in o.iter() {
                    child.insert(ck.clone(), cv.clone());
                }
            }
            insert_dotted(&mut child, rest, leaf);
            map.insert(k.clone(), Value::Object(Rc::new(Object::from(child))));
        }
        None => {}
    }
}

fn run_one(t: &CelTest) -> Outcome {
    if let Some(skip) = &t.skip {
        return Outcome::Skipped(skip.clone());
    }
    if t.container.is_some() {
        return Outcome::Skipped(Skip::Proto);
    }
    let mut ctx: HashMap<String, Value> = HashMap::new();
    // Dotted binding names (e.g. `a.b.c`) are bound as a single variable
    // by the conformance harness; synthesize nested objects so `a.b.c`
    // resolves by ordinary field selection. Longer keys win over shorter
    // prefixes (inserted first, and never overwritten on conflict).
    let mut dotted: Vec<(Vec<Value>, Value)> = Vec::new();
    for (key, val) in &t.bindings {
        match extract_cel_value(val) {
            Ok(value) => {
                if key.contains('.') {
                    let parts: Vec<Value> = key
                        .split('.')
                        .map(|p| Value::String(p.to_string().into()))
                        .collect();
                    dotted.push((parts, value));
                } else {
                    ctx.insert(key.clone(), value);
                }
            }
            Err(reason) => return Outcome::Skipped(reason),
        }
    }
    if !dotted.is_empty() {
        dotted.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let mut trees: BTreeMap<Value, BTreeMap<Value, Value>> = BTreeMap::new();
        for (parts, leaf) in &dotted {
            if let Some((root, rest)) = parts.split_first() {
                insert_dotted(&mut trees.entry(root.clone()).or_default(), rest, leaf);
            }
        }
        for (root, tree) in trees {
            if let Value::String(s) = &root {
                ctx.insert(
                    s.as_ref().to_string(),
                    Value::Object(Rc::new(Object::from(tree))),
                );
            }
        }
    }
    let compiled = match compile_cel(&t.expr) {
        Ok(compiled) => compiled,
        Err(e) => {
            return if expects_error(t) {
                Outcome::Passed
            } else {
                Outcome::Failed(format!("compile: {e}"))
            };
        }
    };
    match compiled.evaluate(ctx, Value::Null) {
        Err(e) => {
            if expects_error(t) {
                Outcome::Passed
            } else {
                Outcome::Failed(format!("runtime: {e}"))
            }
        }
        Ok(v) => match &t.matcher {
            Some(Matcher::Error) => Outcome::Failed("expected an error, got a value".into()),
            Some(Matcher::Value(want)) => {
                if values_match(want, &v) {
                    Outcome::Passed
                } else {
                    Outcome::Failed(format!("expected {want:?}, got {v:?}"))
                }
            }
            None => {
                if v == Value::from(true) {
                    Outcome::Passed
                } else {
                    Outcome::Failed(format!("expected true, got {v:?}"))
                }
            }
        },
    }
}

fn record_missing(missing: &mut BTreeMap<String, u32>, why: &str) {
    // Aggregate `Missing builtin function: cel.<name>` failures (compile or
    // runtime).
    const PREFIX: &str = "Missing builtin function: ";
    let rest = why
        .strip_prefix("compile: ")
        .or_else(|| why.strip_prefix("runtime: "))
        .unwrap_or(why);
    if let Some(name) = rest.strip_prefix(PREFIX) {
        *missing.entry(name.to_string()).or_default() += 1;
    }
}

fn run_cel_tests(tests_dir: &Path, files: &[String]) -> Result<()> {
    println!("CEL TESTSUITE: {}", tests_dir.display());
    // (pass, fail, skip) per file, in alphabetical order.
    let mut status: BTreeMap<String, (u32, u32, u32)> = BTreeMap::new();
    let mut missing_functions: BTreeMap<String, u32> = BTreeMap::new();

    let mut entries: Vec<PathBuf> = std::fs::read_dir(tests_dir)
        .with_context(|| format!("failed to read {}", tests_dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "textproto"))
        .collect();
    entries.sort();

    let mut any = false;
    for path in entries {
        let file_name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !files.is_empty() && !files.iter().any(|f| f == &file_name) {
            continue;
        }
        any = true;
        if CEL_SKIP_FILES.contains(&file_name.as_str()) {
            println!(
                "\x1b[33m{file_name:24} SKIP (out of v1 scope, see CEL-CONFORMANCE.md)\x1b[0m"
            );
            continue;
        }
        let test_file = parse_test_file(&path)?;
        let entry = status.entry(file_name.clone()).or_insert((0, 0, 0));
        for (idx, t) in test_file.tests.iter().enumerate() {
            let label = format!("{}/{}", t.section, t.name);
            print!("{idx:4}: ");
            let label: String = label.chars().take(74).collect();
            print!("{label:74} ");
            match run_one(t) {
                Outcome::Passed => {
                    entry.0 += 1;
                    println!("\x1b[32mPASSED\x1b[0m");
                }
                Outcome::Skipped(reason) => {
                    entry.2 += 1;
                    println!("\x1b[33mSKIPPED ({reason})\x1b[0m");
                }
                Outcome::Failed(why) => {
                    entry.1 += 1;
                    record_missing(&mut missing_functions, &why);
                    println!("\x1b[31mFAILED: {why}\x1b[0m");
                }
            }
        }
    }

    if !any {
        bail!("no matching tests found in {}", tests_dir.display());
    }

    println!("\nCEL TESTSUITE STATUS");
    println!("    {:24}  {:5} {:5} {:5}", "FILE", "PASS", "FAIL", "SKIP");
    let (mut npass, mut nfail, mut nskip) = (0u32, 0u32, 0u32);
    let mut passing = vec![];
    for (dir, (pass, fail, skip)) in &status {
        if *fail == 0 && *pass > 0 {
            println!("\x1b[32m    {dir:24}: {pass:5} {fail:5} {skip:5}\x1b[0m");
            passing.push(dir.clone());
        } else {
            println!("\x1b[31m    {dir:24}: {pass:5} {fail:5} {skip:5}\x1b[0m");
        }
        npass += pass;
        nfail += fail;
        nskip += skip;
    }
    println!();

    std::fs::write(FRESH_PASSING_LIST, passing.join("\n"))?;

    // Diff against the committed supported list.
    if let Ok(committed) = std::fs::read_to_string(PASSING_LIST) {
        let old: BTreeSet<String> = committed.split_whitespace().map(str::to_string).collect();
        let new: BTreeSet<String> = passing.iter().cloned().collect();
        let gained: Vec<&String> = new.difference(&old).collect();
        let lost: Vec<&String> = old.difference(&new).collect();
        if !gained.is_empty() {
            println!("NEWLY PASSING (add to {PASSING_LIST}):");
            for g in &gained {
                println!("  + {g}");
            }
        }
        if !lost.is_empty() {
            println!("\x1b[31mREGRESSED (remove from {PASSING_LIST} or fix):\x1b[0m");
            for l in &lost {
                println!("\x1b[31m  - {l}\x1b[0m");
            }
        }
        if gained.is_empty() && lost.is_empty() {
            println!("pass list unchanged ({PASSING_LIST}); fresh list at {FRESH_PASSING_LIST}");
        }
    } else {
        println!("no committed {PASSING_LIST}; fresh list written to {FRESH_PASSING_LIST}");
    }

    if !missing_functions.is_empty() {
        println!("\nMISSING FUNCTIONS");
        println!("    {:4}  {:42} {}", "", "FUNCTION", "FAILURES");
        let mut ncalls = 0;
        for (idx, (fcn, calls)) in missing_functions.iter().enumerate() {
            println!("\x1b[31m    {:4}: {fcn:42} {calls}\x1b[0m", idx + 1);
            ncalls += calls;
        }
        println!("\x1b[31m    {:4}  {:42} {ncalls}\x1b[0m", "", "TOTAL");
    }

    println!("\n    {:24}: {npass:5} {nfail:5} {nskip:5}", "TOTAL");
    if nfail != 0 {
        bail!("CEL tests failed");
    }

    Ok(())
}

#[derive(clap::Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Path to the CEL spec simple-test suite (defaults to a pinned clone).
    #[arg(long, short)]
    test_suite_path: Option<String>,

    /// Specific test files to run (basenames without `.textproto`).
    files: Vec<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let tests_dir = match cli.test_suite_path {
        Some(p) => p,
        None => {
            let spec_dir = format!("target/cel-spec/branch/{CEL_SPEC_TAG}");
            if Path::new(&spec_dir).exists()
                && !Path::new(Path::new(&spec_dir).join(".git").as_os_str()).exists()
            {
                // A stale/partial checkout (cancelled run, cached build dir)
                // can exist without `.git`; `git clone` refuses non-empty
                // directories, so clear it first.
                std::fs::remove_dir_all(&spec_dir)?;
            }
            std::fs::create_dir_all(&spec_dir)?;
            if !Path::new(Path::new(&spec_dir).join(".git").as_os_str()).exists() {
                let output = match Command::new("git")
                    .arg("clone")
                    .arg(CEL_SPEC_REPO)
                    .arg("--depth")
                    .arg("1")
                    .arg("--single-branch")
                    .arg("--branch")
                    .arg(CEL_SPEC_TAG)
                    .arg(&spec_dir)
                    .output()
                {
                    Ok(o) => o,
                    Err(e) => bail!("failed to execute git clone. {e}"),
                };
                println!("status: {}", output.status);
                io::stdout().write_all(&output.stdout).unwrap();
                io::stderr().write_all(&output.stderr).unwrap();
                if !output.status.success() {
                    bail!("failed to clone the cel-spec repository");
                }
            }
            format!("{spec_dir}/tests/simple/testdata")
        }
    };

    run_cel_tests(Path::new(&tests_dir), &cli.files)
}
