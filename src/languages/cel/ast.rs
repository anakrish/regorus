// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL expression AST.
//!
//! The AST is the output of the CEL parser and the input of the RVM compiler.
//! Every node carries a source span for precise error reporting.

use crate::lexer::Span;
use crate::Value;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// A parsed CEL expression tree.
#[derive(Debug, Clone)]
pub enum CelExpr {
    /// Typed literal, validated at parse time.
    Literal(LiteralKind, Span),
    /// Variable reference (resolved against the evaluation context).
    Ident(String, Span),
    /// `List(Vec<CelExpr>, Span)` list literal `[a, b, c]`.
    List { elements: Vec<CelExpr>, span: Span },
    /// Map literal `{k: v, ...}`.
    Map {
        pairs: Vec<(CelExpr, CelExpr)>,
        span: Span,
    },
    /// Unary operator (`-e`, `!e`).
    Unary {
        op: CelUnaryOp,
        operand: Box<CelExpr>,
        span: Span,
    },
    /// Binary operator.
    Binary {
        op: CelBinaryOp,
        lhs: Box<CelExpr>,
        rhs: Box<CelExpr>,
        span: Span,
    },
    /// Field selection chain `a.f.g` (target plus one or more fields).
    Field {
        target: Box<CelExpr>,
        fields: Vec<String>,
        span: Span,
    },
    /// Index expression chain `a[i][j]` (target plus one or more indices).
    Index {
        target: Box<CelExpr>,
        indices: Vec<CelExpr>,
        span: Span,
    },
    /// Function call `f(args...)`.
    Call {
        function: String,
        args: Vec<CelExpr>,
        span: Span,
    },
    /// `in` operator `x in y`.
    In {
        subject: Box<CelExpr>,
        container: Box<CelExpr>,
        span: Span,
    },
    /// `c ? a : b` (strictly lazy).
    Ternary {
        condition: Box<CelExpr>,
        if_true: Box<CelExpr>,
        if_false: Box<CelExpr>,
        span: Span,
    },
    /// `has(a.f)` / `has(a.f.g)` / `has(a[k])`.
    Has {
        target: Box<CelExpr>,
        fields: Vec<String>,
        index: Option<Box<CelExpr>>,
        span: Span,
    },
    /// List comprehension `[t | x in e, p, ...]` or map comprehension
    /// `{k: v | x in e, p, ...}`.
    Comprehension {
        /// Single loop variable (v1).
        iter_var: String,
        iter_target: Box<CelExpr>,
        /// List result expression, or the map key expression.
        result: Box<CelExpr>,
        /// Map value expression (map comprehensions only).
        value: Option<Box<CelExpr>>,
        /// Guard predicates; the element is yielded only if all hold.
        predicates: Vec<CelExpr>,
        span: Span,
    },
    /// Desugared macro: `e.all(x, p)`, `e.exists(x, p)`, `e.exists_one(x, p)`,
    /// `e.map(x, t)`, `e.map(x, p, t)`, `e.filter(x, p)`.
    Macro {
        kind: MacroKind,
        target: Box<CelExpr>,
        iter_var: String,
        /// The macro body: predicate (all/exists/exists_one/filter) or the
        /// result expression (map).
        body: Box<CelExpr>,
        /// For `map(x, p, t)`: the filter predicate; `None` for
        /// `map(x, t)`.
        filter: Option<Box<CelExpr>>,
        span: Span,
    },
}

impl CelExpr {
    /// The source span of this node.
    pub const fn span(&self) -> &Span {
        match self {
            CelExpr::Literal(_, span)
            | CelExpr::Ident(_, span)
            | CelExpr::List { span, .. }
            | CelExpr::Map { span, .. }
            | CelExpr::Unary { span, .. }
            | CelExpr::Binary { span, .. }
            | CelExpr::Field { span, .. }
            | CelExpr::Index { span, .. }
            | CelExpr::Call { span, .. }
            | CelExpr::In { span, .. }
            | CelExpr::Ternary { span, .. }
            | CelExpr::Has { span, .. }
            | CelExpr::Comprehension { span, .. }
            | CelExpr::Macro { span, .. } => span,
        }
    }
}

/// Literal kinds.
#[derive(Debug, Clone)]
pub enum LiteralKind {
    /// `true` / `false`.
    Bool(bool),
    /// `null`.
    Null,
    /// int / uint / float literal (range-checked at parse time).
    Number(Value),
    /// Decoded string value.
    String(String),
}

/// CEL unary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CelUnaryOp {
    /// Unary negation `-e` (numeric).
    Neg,
    /// Logical negation `!e` (boolean).
    Not,
}

/// CEL binary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CelBinaryOp {
    /// `+` (numeric add or list/map concatenation, by operand type).
    Add,
    /// `-`.
    Sub,
    /// `*`.
    Mul,
    /// `/` (truncating for integers, IEEE-754 for floats).
    Div,
    /// `%` (remainder, sign of the dividend).
    Mod,
    /// `<`.
    Lt,
    /// `<=`.
    Le,
    /// `>`.
    Gt,
    /// `>=`.
    Ge,
    /// `==`.
    Eq,
    /// `!=`.
    Ne,
    /// `&&` (error-absorbing, short-circuiting).
    And,
    /// `||` (error-absorbing, short-circuiting).
    Or,
}

/// CEL macro kinds (desugared in the parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroKind {
    /// `e.all(x, p)` — all elements satisfy `p`.
    All,
    /// `e.exists(x, p)` — some element satisfies `p`.
    Exists,
    /// `e.exists_one(x, p)` — exactly one element satisfies `p`.
    ExistsOne,
    /// `e.map(x, t)` / `e.map(x, p, t)` — transform (and optionally filter).
    Map,
    /// `e.filter(x, p)` — keep elements satisfying `p`.
    Filter,
}
