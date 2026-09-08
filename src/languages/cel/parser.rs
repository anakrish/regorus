// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL parser: recursive descent over the CEL token stream.
//!
//! Grammar (per the CEL language definition §1.1/§1.5):
//!
//! ```text
//! expr           := ternary
//! ternary        := or ('?' expr ':' expr)?
//! or             := and ('||' and)*
//! and            := in_op ('&&' in_op)*
//! in_op          := comparison ('in' comparison)*
//! comparison     := additive (('<'|'<='|'>'|'>='|'=='|'!=') additive)?
//! additive       := multiplicative (('+'|'-') multiplicative)*
//! multiplicative := unary (('*'|'/'|'%') unary)*
//! unary          := ('-'|'!') unary | postfix
//! postfix        := primary ('.' IDENT | '[' expr ']' | '(' args ')')*
//! primary        := literal | IDENT | '(' expr ')' | list | map
//! ```
//!
//! Macros (`has`, `all`, `exists`, `exists_one`, `map`, `filter`) are
//! desugared during parsing.
//
// This module is a hand-written recursive-descent parser: it necessarily
// performs index-based token access and line/column arithmetic. The crate's
// global denies for these lints are relaxed here (matching the targeted
// allows used by the other language compilers where they cannot be avoided).
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::shadow_unrelated
)]

use crate::lexer::{CelTokenKind, Lexer, Source, Span, Token, TokenKind};
use crate::Value;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;

use super::ast::{CelBinaryOp, CelExpr, CelUnaryOp, LiteralKind, MacroKind};
use super::error::CelError;

/// Maximum nesting depth (parentheses, sub-expressions).
const MAX_DEPTH: usize = 32;
/// Maximum number of elements in a list/map literal.
/// The conformance corpus requires literals of up to 32 elements/entries
/// (and 12 nesting levels); anything larger is a parse error, which also
/// bounds the pressure a single literal can put on the program's tables.
const MAX_LITERAL_ELEMENTS: usize = 32;
/// Maximum number of arguments in a function call.
const MAX_CALL_ARGS: usize = 12;

/// Parse a CEL expression from source text.
pub fn parse_cel(source: Source) -> Result<CelExpr, CelError> {
    let mut parser = Parser::new(source)?;
    parser.parse()
}

struct Parser {
    source: Source,
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(source: Source) -> Result<Self, CelError> {
        let mut lexer = Lexer::new(&source);
        lexer.set_enable_cel_tokens(true);
        let mut tokens = Vec::new();
        loop {
            let tok = lexer
                .next_token()
                .map_err(|e| CelError::Parse(e.to_string()))?;
            let eof = matches!(tok.0, TokenKind::Eof);
            tokens.push(tok);
            if eof {
                break;
            }
        }
        Ok(Self {
            source,
            tokens,
            pos: 0,
            depth: 0,
        })
    }

    fn parse(&mut self) -> Result<CelExpr, CelError> {
        let expr = self.expr()?;
        if !self.at_end() {
            let t = self.peek();
            return Err(CelError::Parse(format!(
                "unexpected token `{}`: {}",
                t.1.text(),
                t.1.message("syntax", "unexpected token after end of expression")
            )));
        }
        Ok(expr)
    }

    // ── token stream ────────────────────────────────────────────────

    fn at_end(&self) -> bool {
        matches!(
            self.tokens.get(self.pos).map(|t| &t.0),
            Some(TokenKind::Eof)
        )
    }

    fn peek(&self) -> &Token {
        // The token stream always ends with an Eof token; clamp to it.
        self.tokens
            .get(self.pos)
            .unwrap_or(self.tokens.last().unwrap())
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().0
    }

    fn peek_symbol(&self, text: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Symbol) && self.peek().1.text() == text
    }

    fn peek_cel(&self, kind: CelTokenKind) -> bool {
        matches!(self.peek_kind(), TokenKind::Cel(k) if *k == kind)
    }

    fn next(&mut self) -> Token {
        let tok = self.peek().clone();
        if !matches!(tok.0, TokenKind::Eof) {
            self.pos += 1;
        }
        tok
    }

    fn expect_symbol(&mut self, text: &str) -> Result<Span, CelError> {
        if self.peek_symbol(text) {
            Ok(self.next().1)
        } else {
            let t = self.peek();
            Err(CelError::Parse(format!(
                "expected `{text}`, got `{}`: {}",
                t.1.text(),
                t.1.message("syntax", "unexpected token")
            )))
        }
    }

    #[allow(clippy::unused_self)]
    fn err(&self, span: &Span, msg: &str) -> CelError {
        CelError::Parse(span.message("syntax", msg))
    }

    /// Build a span covering `start..=end` tokens' character range.
    fn span_between(&self, start: &Span, end: &Span) -> Span {
        Span {
            source: self.source.clone(),
            line: start.line,
            col: start.col,
            start: start.start,
            end: end.end,
        }
    }

    // ── grammar ─────────────────────────────────────────────────────

    fn expr(&mut self) -> Result<CelExpr, CelError> {
        self.ternary()
    }

    fn ternary(&mut self) -> Result<CelExpr, CelError> {
        let start = self.peek().1.clone();
        let condition = self.or()?;
        if self.peek_symbol("?") {
            let q = self.next().1;
            self.bump_depth("conditional expression")?;
            let if_true = self.expr()?;
            self.depth = self.depth.saturating_sub(1);
            let _ = self
                .expect_symbol(":")
                .map_err(|_| self.err(&q, "expected `:` in conditional expression"))?;
            let if_false = self.expr()?;
            let span = self.span_between(&start, if_false.span());
            Ok(CelExpr::Ternary {
                condition: Box::new(condition),
                if_true: Box::new(if_true),
                if_false: Box::new(if_false),
                span,
            })
        } else {
            Ok(condition)
        }
    }

    fn or(&mut self) -> Result<CelExpr, CelError> {
        self.chain_logical(CelTokenKind::Or, CelBinaryOp::Or, |p| p.and())
    }

    fn and(&mut self) -> Result<CelExpr, CelError> {
        self.chain_logical(CelTokenKind::And, CelBinaryOp::And, |p| p.in_op())
    }

    fn chain_logical(
        &mut self,
        tok: CelTokenKind,
        op: CelBinaryOp,
        next: impl Fn(&mut Self) -> Result<CelExpr, CelError>,
    ) -> Result<CelExpr, CelError> {
        let mut lhs = next(self)?;
        loop {
            if !self.peek_cel(tok) {
                break;
            }
            let op_span = self.next().1;
            let rhs = next(self)?;
            let span = self.span_between(lhs.span(), rhs.span());
            lhs = CelExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
            let _ = op_span;
        }
        Ok(lhs)
    }

    fn in_op(&mut self) -> Result<CelExpr, CelError> {
        let mut lhs = self.comparison()?;
        loop {
            if !(matches!(self.peek_kind(), TokenKind::Ident) && self.peek().1.text() == "in") {
                break;
            }
            self.next();
            let container = self.comparison()?;
            let span = self.span_between(lhs.span(), container.span());
            lhs = CelExpr::In {
                subject: Box::new(lhs),
                container: Box::new(container),
                span,
            };
        }
        Ok(lhs)
    }

    const COMPARISONS: [(&str, CelBinaryOp); 6] = [
        ("==", CelBinaryOp::Eq),
        ("!=", CelBinaryOp::Ne),
        ("<", CelBinaryOp::Lt),
        ("<=", CelBinaryOp::Le),
        (">", CelBinaryOp::Gt),
        (">=", CelBinaryOp::Ge),
    ];

    fn comparison(&mut self) -> Result<CelExpr, CelError> {
        let lhs = self.additive()?;
        for (text, op) in Self::COMPARISONS {
            if !self.peek_symbol(text) {
                continue;
            }
            self.next();
            let rhs = self.additive()?;
            // Non-associative: `a < b < c` is an error per the spec.
            if Self::COMPARISONS.iter().any(|(t, _)| self.peek_symbol(t)) {
                return Err(self.err(&self.peek().1, "comparison operators cannot be chained"));
            }
            let span = self.span_between(lhs.span(), rhs.span());
            return Ok(CelExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            });
        }
        Ok(lhs)
    }

    fn additive(&mut self) -> Result<CelExpr, CelError> {
        self.chain_arith(&[("+", CelBinaryOp::Add), ("-", CelBinaryOp::Sub)], |p| {
            p.multiplicative()
        })
    }

    fn multiplicative(&mut self) -> Result<CelExpr, CelError> {
        self.chain_arith(
            &[
                ("*", CelBinaryOp::Mul),
                ("/", CelBinaryOp::Div),
                ("%", CelBinaryOp::Mod),
            ],
            |p| p.unary(),
        )
    }

    fn chain_arith(
        &mut self,
        ops: &[(&str, CelBinaryOp)],
        next: impl Fn(&mut Self) -> Result<CelExpr, CelError>,
    ) -> Result<CelExpr, CelError> {
        let mut lhs = next(self)?;
        loop {
            let op = ops.iter().find(|(t, _)| self.peek_symbol(t)).copied();
            let Some((_, op)) = op else {
                break;
            };
            self.next();
            let rhs = next(self)?;
            let span = self.span_between(lhs.span(), rhs.span());
            lhs = CelExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn unary(&mut self) -> Result<CelExpr, CelError> {
        if self.peek_symbol("-") {
            let minus = self.next().1;
            // CEL lexes a `-` immediately before a (non-uint) number as a
            // *signed literal*: `-9223372036854775808` is the int64 minimum,
            // which unary negation of a positive literal could never
            // produce. A `-` before a uint suffix stays unary negation
            // (`-42u` is a no-such-overload error).
            let num = self.peek();
            if matches!(num.0, TokenKind::Number) && !is_uint_suffix(num.1.text()) {
                let num_tok = self.next().1;
                let value = parse_cel_number(&format!("-{}", num_tok.text()))
                    .map_err(|e| self.err(&num_tok, &format!("invalid number: {e}")))?;
                let span = self.span_between(&minus, &num_tok);
                return Ok(CelExpr::Literal(LiteralKind::Number(value), span));
            }
            let operand = self.unary()?;
            let span = self.span_between(&minus, operand.span());
            return Ok(CelExpr::Unary {
                op: CelUnaryOp::Neg,
                operand: Box::new(operand),
                span,
            });
        }
        if self.peek_cel(CelTokenKind::Not) {
            let start = self.next().1;
            let operand = self.unary()?;
            let span = self.span_between(&start, operand.span());
            return Ok(CelExpr::Unary {
                op: CelUnaryOp::Not,
                operand: Box::new(operand),
                span,
            });
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<CelExpr, CelError> {
        let mut current = self.primary()?;
        loop {
            if self.peek_symbol(".") {
                self.next();
                let field_tok = self.next();
                let name = match field_tok.0 {
                    TokenKind::Ident => field_tok.1.text().to_string(),
                    // Backtick-quoted field name (`` m.`/api/v1` ``); the
                    // span covers the raw content, which we decode like a
                    // string literal.
                    TokenKind::RawString => {
                        decode_cel_string(&self.source, &field_tok.1, field_tok.1.text())?
                    }
                    _ => return Err(self.err(&field_tok.1, "expected field name after `.`")),
                };
                if self.peek_symbol("(") {
                    // `e.name(...)` — a macro desugars; otherwise CEL has no
                    // methods, so this is a call where the subject becomes
                    // the first argument (standard-environment builtins take
                    // their subject as an argument).
                    let args = self.call_args()?;
                    if let Some(kind) = macro_kind(&name) {
                        current = self.build_macro(kind, current, name, args, &field_tok.1)?;
                    } else {
                        let mut all = Vec::with_capacity(args.len() + 1);
                        let span = self.span_between(current.span(), &field_tok.1);
                        all.push(current);
                        all.extend(args);
                        current = CelExpr::Call {
                            function: name,
                            args: all,
                            span,
                        };
                    }
                } else {
                    current = extend_field(current, name, &field_tok.1);
                }
            } else if self.peek_symbol("[") {
                self.next();
                self.bump_depth("index expression")?;
                let index = self.expr()?;
                self.depth = self.depth.saturating_sub(1);
                let close = self.expect_symbol("]")?;
                current = extend_index(current, index, &close);
            } else if self.peek_symbol("(") {
                // `name(args)` — primary must be a plain identifier.
                let CelExpr::Ident(name, span) = current else {
                    return Err(self.err(current.span(), "function call requires an identifier"));
                };
                let args = self.call_args()?;
                if name == "has" {
                    if args.len() != 1 {
                        return Err(self.err(args[0].span(), "has() takes exactly 1 argument"));
                    }
                    current = build_has(args.into_iter().next().unwrap(), &span)?;
                } else if let Some(m) = build_global_macro(
                    &name,
                    &args,
                    &self.span_between(&span, &self.peek_prev_span()),
                ) {
                    // Global macro form: `all(x in e, p)` → `e.all(x, p)`.
                    current = m;
                } else {
                    current = CelExpr::Call {
                        function: name,
                        args,
                        span: self.span_between(&span, &self.peek_prev_span()),
                    };
                }
            } else {
                break;
            }
        }
        Ok(current)
    }

    fn call_args(&mut self) -> Result<Vec<CelExpr>, CelError> {
        self.expect_symbol("(")?;
        let mut args = Vec::new();
        if self.peek_symbol(")") {
            self.next();
            return Ok(args);
        }
        loop {
            self.bump_depth("function call arguments")?;
            let arg = self.expr()?;
            self.depth = self.depth.saturating_sub(1);
            args.push(arg);
            if self.peek_symbol(",") {
                if args.len() >= MAX_CALL_ARGS {
                    return Err(self.err(&self.peek().1, "too many arguments"));
                }
                self.next();
                continue;
            }
            self.expect_symbol(")")?;
            return Ok(args);
        }
    }

    fn primary(&mut self) -> Result<CelExpr, CelError> {
        let tok = self.peek().clone();
        match &tok.0 {
            TokenKind::Ident => {
                self.next();
                let text = tok.1.text();
                if is_reserved(text) && !matches!(text, "true" | "false" | "null" | "in") {
                    return Err(self.err(&tok.1, "reserved keyword"));
                }
                Ok(match text {
                    "true" => CelExpr::Literal(LiteralKind::Bool(true), tok.1),
                    "false" => CelExpr::Literal(LiteralKind::Bool(false), tok.1),
                    "null" => CelExpr::Literal(LiteralKind::Null, tok.1),
                    _ => CelExpr::Ident(text.to_string(), tok.1),
                })
            }
            TokenKind::Number => {
                self.next();
                let value = parse_cel_number(tok.1.text()).map_err(|e| {
                    CelError::Parse(format!(
                        "{}: {e}",
                        tok.1.message("syntax", "invalid number")
                    ))
                })?;
                Ok(CelExpr::Literal(LiteralKind::Number(value), tok.1))
            }
            TokenKind::String => {
                self.next();
                let value = decode_cel_string(&self.source, &tok.1, tok.1.text())?;
                Ok(CelExpr::Literal(LiteralKind::String(value), tok.1))
            }
            TokenKind::Symbol if tok.1.text() == "(" => {
                self.next();
                self.bump_depth("parenthesized expression")?;
                let inner = self.expr()?;
                self.depth = self.depth.saturating_sub(1);
                self.expect_symbol(")")?;
                // Parentheses are transparent: the inner expression (with its
                // own span) is returned directly.
                Ok(inner)
            }
            TokenKind::Symbol if tok.1.text() == "[" || tok.1.text() == "{" => {
                let is_map = tok.1.text() == "{";
                let close = if is_map { "}" } else { "]" };
                let start = self.next().1;
                self.bump_depth(if is_map {
                    "map literal"
                } else {
                    "list literal"
                })?;
                if self.peek_symbol(close) {
                    let _ = self.next();
                    self.depth = self.depth.saturating_sub(1);
                    let span = self.span_between(&start, &start);
                    return Ok(if is_map {
                        CelExpr::Map {
                            pairs: Vec::new(),
                            span,
                        }
                    } else {
                        CelExpr::List {
                            elements: Vec::new(),
                            span,
                        }
                    });
                }
                let first = self.expr()?;
                if is_map {
                    // Map literal or map comprehension: `first : value ...`
                    if !self.peek_symbol(":") {
                        return Err(self.err(&self.peek_span(), "expected `:` after map key"));
                    }
                    self.next();
                    let value = self.expr()?;
                    if self.peek_symbol("|") {
                        // Map comprehension: `{key: value | var in target (, pred)*}`
                        return self.comprehension(&start, first, Some(value), close);
                    }
                    let mut pairs = vec![(first, value)];
                    if self.peek_symbol(",") {
                        loop {
                            self.next();
                            let key = self.expr()?;
                            self.expect_symbol(":")?;
                            let value = self.expr()?;
                            pairs.push((key, value));
                            if self.peek_symbol(",") {
                                if pairs.len() >= MAX_LITERAL_ELEMENTS {
                                    return Err(self.err(&self.peek().1, "too many map entries"));
                                }
                                continue;
                            }
                            break;
                        }
                    }
                    self.depth = self.depth.saturating_sub(1);
                    let end = self.expect_symbol(close)?;
                    return Ok(CelExpr::Map {
                        pairs,
                        span: self.span_between(&start, &end),
                    });
                }
                if self.peek_symbol("|") {
                    // List comprehension: `[result | var in target (, pred)*]`
                    return self.comprehension(&start, first, None, close);
                }
                // List literal: `first, ...`
                let mut elements = vec![first];
                if self.peek_symbol(",") {
                    loop {
                        self.next();
                        let elem = self.expr()?;
                        elements.push(elem);
                        if self.peek_symbol(",") {
                            if elements.len() >= MAX_LITERAL_ELEMENTS {
                                return Err(self.err(&self.peek().1, "too many list elements"));
                            }
                            continue;
                        }
                        break;
                    }
                }
                self.depth = self.depth.saturating_sub(1);
                let end = self.expect_symbol(close)?;
                Ok(CelExpr::List {
                    elements,
                    span: self.span_between(&start, &end),
                })
            }
            _ => Err(self.err(
                &tok.1,
                &format!("expected an expression, got `{}`", tok.1.text()),
            )),
        }
    }

    /// Comprehension loop following `|`: `var in target (, pred)* close`.
    /// `result` is the list result expression, or the map key expression
    /// (`value` then holds the map value expression).
    fn comprehension(
        &mut self,
        start: &Span,
        result: CelExpr,
        value: Option<CelExpr>,
        close: &str,
    ) -> Result<CelExpr, CelError> {
        self.next(); // `|`
        let var_tok = self.next();
        let TokenKind::Ident = var_tok.0 else {
            return Err(self.err(&var_tok.1, "expected loop variable after `|`"));
        };
        if !(matches!(self.peek_kind(), TokenKind::Ident) && self.peek().1.text() == "in") {
            return Err(self.err(&self.peek_span(), "expected `in` in comprehension"));
        }
        self.next();
        let target = self.expr()?;
        let mut predicates = Vec::new();
        while self.peek_symbol(",") {
            if predicates.len() >= MAX_LITERAL_ELEMENTS {
                return Err(self.err(&self.peek_span(), "too many comprehension predicates"));
            }
            self.next();
            predicates.push(self.expr()?);
        }
        let end = self.expect_symbol(close)?;
        self.depth = self.depth.saturating_sub(1);
        Ok(CelExpr::Comprehension {
            iter_var: var_tok.1.text().to_string(),
            iter_target: Box::new(target),
            result: Box::new(result),
            value: value.map(Box::new),
            predicates,
            span: self.span_between(start, &end),
        })
    }

    fn bump_depth(&mut self, _what: &str) -> Result<(), CelError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(CelError::Parse(format!(
                "maximum nesting depth of {MAX_DEPTH} exceeded"
            )));
        }
        Ok(())
    }

    /// Span of the last consumed token.
    fn peek_prev_span(&self) -> Span {
        self.tokens
            .get(self.pos.saturating_sub(1))
            .map(|t| t.1.clone())
            .unwrap_or_else(|| self.tokens.last().unwrap().1.clone())
    }

    /// Span of the token currently being peeked.
    fn peek_span(&self) -> Span {
        self.peek().1.clone()
    }

    // ── macro desugaring ────────────────────────────────────────────────

    fn build_macro(
        &mut self,
        kind: MacroKind,
        target: CelExpr,
        name: String,
        args: Vec<CelExpr>,
        field_span: &Span,
    ) -> Result<CelExpr, CelError> {
        let is_map = matches!(kind, MacroKind::Map);
        let (min_args, max_args) = if is_map { (2, 3) } else { (2, 2) };
        if !(min_args..=max_args).contains(&args.len()) {
            return Err(self.err(
                field_span,
                &format!("{name}() takes {min_args} or {max_args} arguments"),
            ));
        }
        // First argument must be a simple identifier (the loop variable).
        let CelExpr::Ident(iter_var, _) = &args[0] else {
            return Err(self.err(args[0].span(), "first macro argument must be an identifier"));
        };
        let (filter, body) = match (kind, args.len()) {
            (MacroKind::Map, 2) => (None, args[1].clone()),
            (MacroKind::Map, 3) => (Some(args[1].clone()), args[2].clone()),
            _ => (None, args[1].clone()),
        };
        let span = self.span_between(target.span(), field_span);
        Ok(CelExpr::Macro {
            kind,
            target: Box::new(target),
            iter_var: iter_var.clone(),
            body: Box::new(body),
            filter: filter.map(Box::new),
            span,
        })
    }
}

/// `has(e.f)`, `has(e.f.g)`, or `has(e[k])`.
fn build_has(arg: CelExpr, span: &Span) -> Result<CelExpr, CelError> {
    let (target, fields, index) = match arg {
        CelExpr::Field { target, fields, .. } => (target, fields, None),
        CelExpr::Index {
            target, indices, ..
        } if indices.len() == 1 => (
            target,
            Vec::new(),
            Some(Box::new(indices.into_iter().next().unwrap())),
        ),
        _ => {
            return Err(CelError::Parse(span.message(
                "syntax",
                "has() argument must be a field or index expression",
            )))
        }
    };
    Ok(CelExpr::Has {
        target,
        fields,
        index,
        span: span.clone(),
    })
}

/// Fold a field name into an existing expression's field chain.
fn extend_field(current: CelExpr, field: String, _span: &Span) -> CelExpr {
    match current {
        CelExpr::Field {
            target,
            fields,
            span,
        } => {
            let mut fields = fields;
            fields.push(field);
            CelExpr::Field {
                target,
                fields,
                span,
            }
        }
        other => {
            let span = other.span().clone();
            CelExpr::Field {
                target: Box::new(other),
                fields: vec![field],
                span,
            }
        }
    }
}

/// Fold an index expression into an existing expression's index chain.
fn extend_index(current: CelExpr, index: CelExpr, close: &Span) -> CelExpr {
    match current {
        CelExpr::Index {
            target,
            indices,
            span,
        } => {
            let mut indices = indices;
            indices.push(index);
            CelExpr::Index {
                target,
                indices,
                span,
            }
        }
        other => {
            let (source, line, col, start) = {
                let s = other.span();
                (s.source.clone(), s.line, s.col, s.start)
            };
            CelExpr::Index {
                target: Box::new(other),
                indices: vec![index],
                span: Span {
                    source,
                    line,
                    col,
                    start,
                    end: close.end,
                },
            }
        }
    }
}

/// The CEL macro kind for a function name, if any.
fn macro_kind(name: &str) -> Option<MacroKind> {
    match name {
        "all" => Some(MacroKind::All),
        "exists" => Some(MacroKind::Exists),
        "exists_one" => Some(MacroKind::ExistsOne),
        "map" => Some(MacroKind::Map),
        "filter" => Some(MacroKind::Filter),
        _ => None,
    }
}

/// Desugar the global macro form `all(x in e, p)` into a `Macro` whose
/// target is the container. Returns `None` unless the arguments match the
/// macro shape (first argument `ident in container`, then the body and, for
/// `map`, an optional filter).
fn build_global_macro(name: &str, args: &[CelExpr], span: &Span) -> Option<CelExpr> {
    let kind = macro_kind(name)?;
    let [first, rest @ ..] = args else {
        return None;
    };
    let CelExpr::In {
        subject, container, ..
    } = first
    else {
        return None;
    };
    let CelExpr::Ident(iter_var, _) = subject.as_ref() else {
        return None;
    };
    let (filter, body) = match (kind, rest.len()) {
        (MacroKind::Map, 1) => (None, rest[0].clone()),
        (MacroKind::Map, 2) => (Some(rest[0].clone()), rest[1].clone()),
        (_, 1) => (None, rest[0].clone()),
        _ => return None,
    };
    Some(CelExpr::Macro {
        kind,
        target: container.clone(),
        iter_var: iter_var.clone(),
        body: Box::new(body),
        filter: filter.map(Box::new),
        span: span.clone(),
    })
}

/// CEL reserved keywords (cannot be identifiers).
///
/// Minimal set: only tokens with syntactic meaning. Type names (`int`,
/// `string`, ...) and macro names (`all`, `exists`, `has`, `map`, ...) are
/// ordinary identifiers in CEL and may shadow context variables.
const RESERVED: &[&str] = &["true", "false", "null", "in"];

fn is_reserved(name: &str) -> bool {
    RESERVED.contains(&name)
}

/// Whether a number token's raw text carries a `u`/`U` uint suffix.
fn is_uint_suffix(raw: &str) -> bool {
    raw.ends_with('u') || raw.ends_with('U')
}

/// Parse a CEL number literal (raw token text) into a [`Value`].
///
/// Handles: decimal int/float (with `_` separators), `0x` hex (with `_`),
/// an optional leading `-` (signed literals), and the trailing `u`/`U` uint
/// suffix. Range errors are reported per the CEL spec (int literals are
/// 64-bit signed, uint 64-bit unsigned; a signed magnitude may reach
/// `-9223372036854775808`).
pub fn parse_cel_number(raw: &str) -> Result<Value, String> {
    let text: String = raw.chars().filter(|c| *c != '_').collect();
    let is_uint = is_uint_suffix(&text);
    let text: &str = text
        .strip_suffix('u')
        .or_else(|| text.strip_suffix('U'))
        .unwrap_or(&text);

    let neg = text.starts_with('-');
    let digits = text.strip_prefix('-').unwrap_or(text);

    if digits.starts_with("0x") || digits.starts_with("0X") {
        let hex_digits = &digits[2..];
        if hex_digits.is_empty() {
            return Err("empty hex literal".into());
        }
        let v = u64::from_str_radix(hex_digits, 16)
            .map_err(|_| "hex literal out of range".to_string())?;
        return hex_literal_value(v, is_uint, neg);
    }

    let is_float = digits.contains('.') || digits.contains('e') || digits.contains('E');
    if is_float {
        if is_uint {
            return Err("uint suffix is not allowed on float literals".into());
        }
        let v: f64 = digits
            .parse()
            .map_err(|_| "invalid float literal".to_string())?;
        return Ok(Value::Number(if neg { -v } else { v }.into()));
    }

    // Decimal integer.
    if is_uint {
        if neg {
            return Err("uint suffix is not allowed on negative literals".into());
        }
        let v = digits
            .parse::<u64>()
            .map_err(|_| "uint literal out of range (max 18446744073709551615)".to_string())?;
        return Ok(Value::Number(v.into()));
    }
    if neg {
        // Parse the magnitude as u64: a signed literal may be exactly the
        // int64 minimum (-9223372036854775808), whose magnitude does not fit
        // in i64.
        let m = digits
            .parse::<u64>()
            .map_err(|_| "int literal out of range".to_string())?;
        if m <= i64::MAX as u64 {
            return Ok(Value::Number((-(m as i64)).into()));
        }
        if m == (i64::MAX as u64) + 1 {
            return Ok(Value::Number((i64::MIN).into()));
        }
        return Err("int literal out of range".into());
    }
    let v = digits
        .parse::<i64>()
        .map_err(|_| "int literal out of range (max 9223372036854775807)".to_string())?;
    Ok(Value::Number(v.into()))
}

/// A hex literal: with the `u` suffix it is a uint (any magnitude up to
/// u64::MAX); otherwise it is an int and must fit in i64 (a signed
/// magnitude may reach the int64 minimum).
fn hex_literal_value(v: u64, is_uint: bool, neg: bool) -> Result<Value, String> {
    let max_magnitude = (i64::MAX as u64) + 1; // 9223372036854775808
    if is_uint {
        if neg {
            return Err("uint suffix is not allowed on negative literals".into());
        }
        return Ok(Value::Number(v.into()));
    }
    if neg {
        if v <= i64::MAX as u64 {
            return Ok(Value::Number((-(v as i64)).into()));
        }
        if v == max_magnitude {
            return Ok(Value::Number((i64::MIN).into()));
        }
        return Err("hex literal out of range".into());
    }
    if v <= i64::MAX as u64 {
        Ok(Value::Number((v as i64).into()))
    } else {
        Err("hex literal out of range".into())
    }
}

/// Decode a CEL string literal (raw content between the quotes) into the
/// value it represents. Inspects the prefix in the source to determine the
/// raw/bytes flags and quote character.
pub fn decode_cel_string(source: &Source, span: &Span, raw: &str) -> Result<String, CelError> {
    // Determine prefix (b/r flags and quote char) from the source text
    // immediately before the content span.
    let contents = source.contents();
    let start = span.start as usize;
    let before: String = contents
        .get(start.saturating_sub(4)..start)
        .unwrap_or("")
        .chars()
        .rev()
        .take_while(|c| matches!(c, 'b' | 'B' | 'r' | 'R' | '"' | '\''))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let raw_str = before.contains('r') || before.contains('R');
    let bytes = before.contains('b') || before.contains('B');
    if bytes {
        return Err(CelError::Parse(
            "bytes literals are not supported yet".into(),
        ));
    }

    if raw_str {
        // Raw strings: content is literal (no escape processing).
        return Ok(raw.to_string());
    }

    // Non-raw: process CEL escape sequences.
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(CelError::Parse(
                "dangling backslash at end of string".into(),
            ));
        };
        match esc {
            'a' => out.push('\u{0007}'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\u{000B}'),
            '\\' => out.push('\\'),
            '?' => out.push('?'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '`' => out.push('`'),
            'x' | 'X' => {
                let cp = read_hex(&mut chars, 2)?;
                push_code_point(&mut out, cp)?;
            }
            'u' => {
                let cp = read_hex(&mut chars, 4)?;
                push_code_point(&mut out, cp)?;
            }
            'U' => {
                let cp = read_hex(&mut chars, 8)?;
                push_code_point(&mut out, cp)?;
            }
            '0'..='3' => {
                // Octal: two more octal digits (000-377).
                let d1 = chars
                    .next()
                    .ok_or(CelError::Parse("truncated octal escape".into()))?;
                let d2 = chars
                    .next()
                    .ok_or(CelError::Parse("truncated octal escape".into()))?;
                if !('0'..='7').contains(&d1) || !('0'..='7').contains(&d2) {
                    return Err(CelError::Parse("invalid octal escape".into()));
                }
                let v = u32::from_str_radix(&format!("{esc}{d1}{d2}"), 8)
                    .map_err(|_| CelError::Parse("invalid octal escape".into()))?;
                push_code_point(&mut out, v)?;
            }
            _ => return Err(CelError::Parse(format!("invalid escape sequence \\{esc}"))),
        }
    }
    Ok(out)
}

fn read_hex(chars: &mut core::iter::Peekable<core::str::Chars>, n: usize) -> Result<u32, CelError> {
    let mut cp: u32 = 0;
    for _ in 0..n {
        let Some(h) = chars.next() else {
            return Err(CelError::Parse("truncated hex escape".into()));
        };
        let Some(d) = h.to_digit(16) else {
            return Err(CelError::Parse(format!("invalid hex escape digit `{h}`")));
        };
        cp = cp.saturating_mul(16).saturating_add(d);
    }
    Ok(cp)
}

fn push_code_point(out: &mut String, cp: u32) -> Result<(), CelError> {
    if (0xD800..=0xDFFF).contains(&cp) {
        return Err(CelError::Parse(format!(
            "invalid Unicode surrogate code point {cp:#x}"
        )));
    }
    let Some(c) = char::from_u32(cp) else {
        return Err(CelError::Parse(format!("invalid code point {cp:#x}")));
    };
    out.push(c);
    Ok(())
}
