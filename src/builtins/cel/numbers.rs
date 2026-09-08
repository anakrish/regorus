// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL numeric, comparison, and logical builtins.
//!
//! All builtins return `Ok(Value::Undefined)` on semantic failure (the CEL
//! value-based error model). Integer arithmetic is 64-bit *checked*: overflow
//! produces `Undefined` (CEL's `int_overflow` error) rather than wrapping.

use crate::ast::{Expr, Ref};
use crate::lexer::Span;
use crate::number::Number;
use crate::value::Value;
use crate::Map as BuiltinsMap;
use crate::Rc;

use alloc::string::{String, ToString as _};

use super::{
    as_f64, as_i64, as_u64, heterogeneous_eq, num_class, numeric_cmp, BuiltinFcn, NumClass,
};

use core::cmp::Ordering;

use anyhow::Result;

pub fn register(m: &mut BuiltinsMap<&'static str, BuiltinFcn>) {
    m.insert("cel.add", (add, 2));
    m.insert("cel.sub", (sub, 2));
    m.insert("cel.mul", (mul, 2));
    m.insert("cel.div", (div, 2));
    m.insert("cel.mod", (mod_, 2));
    m.insert("cel.neg", (neg, 1));
    m.insert("cel.eq", (eq, 2));
    m.insert("cel.ne", (ne, 2));
    m.insert("cel.lt", (lt, 2));
    m.insert("cel.le", (le, 2));
    m.insert("cel.gt", (gt, 2));
    m.insert("cel.ge", (ge, 2));
    m.insert("cel.and", (and, 2));
    m.insert("cel.or", (or, 2));
    m.insert("cel.not", (not, 1));
    m.insert("cel.to_bool", (to_bool, 1));
    m.insert("cel.select", (select, 2));
    m.insert("cel.missing", (missing, 1));
}

/// VM fast-path entry for `Instruction::CelBinary`: dispatch to the same
/// operator cores as the `cel.*` builtins, without the builtin-call
/// machinery (no program clone, no arg vec, no undefined scan, no
/// dummy-expr handling).
///
/// Callers must replicate the `execute_builtin_call` pre-check first: any
/// `Undefined` operand short-circuits to `Undefined` without evaluating.
pub fn cel_binary_op(op: crate::rvm::instructions::CelBinaryOp, l: &Value, r: &Value) -> Value {
    use crate::rvm::instructions::CelBinaryOp as O;
    match op {
        O::Add => add_impl(l, r),
        O::Sub => sub_impl(l, r),
        O::Mul => mul_impl(l, r),
        O::Div => div_impl(l, r),
        O::Mod => mod_impl(l, r),
        O::Eq => eq_impl(l, r),
        O::Ne => ne_impl(l, r),
        O::Lt => lt_impl(l, r),
        O::Le => le_impl(l, r),
        O::Gt => gt_impl(l, r),
        O::Ge => ge_impl(l, r),
    }
}

/// Semantic failure: the CEL error value.
fn fail() -> Value {
    Value::Undefined
}

/// `missing(name)` (compiler-internal): runtime failure placeholder for a
/// call to a function that is not a known builtin. CEL reports unresolved
/// calls at *evaluation* time, so `&&`/`||` error absorption can still
/// apply (`f_unknown(17) || true` -> `true`).
fn missing(_s: &Span, _p: &[Ref<Expr>], _a: &[Value], _strict: bool) -> Result<Value> {
    Ok(fail())
}

// ── arithmetic ──────────────────────────────────────────────────────────

/// Add two values: numeric add (per class), string concat, list concat, or
/// map merge.
fn add(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(add_impl(&a[0], &a[1]))
}

/// Core of `l + r` (shared by the `cel.add` builtin and the `CelBinary`
/// VM fast path). Returns the CEL error value on failure.
fn add_impl(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(_), Some(_)) => add_numeric(l, r),
        (None, None) => match (l, r) {
            (Value::String(ls), Value::String(rs)) => {
                let mut out: String = ls.as_ref().to_string();
                out.push_str(rs);
                Value::String(out.into())
            }
            (Value::Array(ll), Value::Array(rr)) => {
                let mut out = crate::value::Array::new();
                out.extend(ll.iter().cloned());
                out.extend(rr.iter().cloned());
                out.into_value()
            }
            (Value::Object(lm), Value::Object(rm)) => merge_maps_impl(lm, rm),
            _ => fail(),
        },
        _ => fail(), // mixed numeric / non-numeric
    }
}

/// Merge two maps; key collisions are a CEL error.
pub fn merge_maps_impl(lm: &crate::value::Object, rm: &crate::value::Object) -> Value {
    let mut out = lm.clone();
    for (k, v) in rm.iter() {
        if out.get(k).is_some() {
            return fail();
        }
        out.insert(k.clone(), v.clone());
    }
    Value::Object(Rc::new(out))
}

/// `Number`-aware add: (int,int), (uint,uint), (double,double) only.
fn add_numeric(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(NumClass::Int), Some(NumClass::Int)) => match (as_i64(l), as_i64(r)) {
            (Some(a), Some(b)) => match a.checked_add(b) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(), // BigInt operand
        },
        (Some(NumClass::UInt), Some(NumClass::UInt)) => match (as_u64(l), as_u64(r)) {
            (Some(a), Some(b)) => match a.checked_add(b) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::Float), Some(NumClass::Float)) => match (as_f64(l), as_f64(r)) {
            (Some(a), Some(b)) => Value::Number(Number::from(a + b)),
            _ => fail(),
        },
        _ => fail(), // mixed int/uint is not a valid CEL overload
    }
}

fn sub(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(sub_impl(&a[0], &a[1]))
}

/// Core of `l - r` (same class only; checked).
fn sub_impl(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(NumClass::Int), Some(NumClass::Int)) => match (as_i64(l), as_i64(r)) {
            (Some(x), Some(y)) => match x.checked_sub(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::UInt), Some(NumClass::UInt)) => match (as_u64(l), as_u64(r)) {
            (Some(x), Some(y)) => match x.checked_sub(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::Float), Some(NumClass::Float)) => match (as_f64(l), as_f64(r)) {
            (Some(x), Some(y)) => Value::Number(Number::from(x - y)),
            _ => fail(),
        },
        _ => fail(),
    }
}

fn mul(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(mul_impl(&a[0], &a[1]))
}

/// Core of `l * r` (same class only; checked).
fn mul_impl(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(NumClass::Int), Some(NumClass::Int)) => match (as_i64(l), as_i64(r)) {
            (Some(x), Some(y)) => match x.checked_mul(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::UInt), Some(NumClass::UInt)) => match (as_u64(l), as_u64(r)) {
            (Some(x), Some(y)) => match x.checked_mul(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::Float), Some(NumClass::Float)) => match (as_f64(l), as_f64(r)) {
            (Some(x), Some(y)) => Value::Number(Number::from(x * y)),
            _ => fail(),
        },
        _ => fail(),
    }
}

/// Division: truncating for integers (toward zero), IEEE-754 for doubles.
/// `0` divisor and `INT64_MIN / -1` are errors.
fn div(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(div_impl(&a[0], &a[1]))
}

/// Core of `l / r` (same class only; checked).
fn div_impl(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(NumClass::Int), Some(NumClass::Int)) => match (as_i64(l), as_i64(r)) {
            (Some(x), Some(y)) => match x.checked_div(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::UInt), Some(NumClass::UInt)) => match (as_u64(l), as_u64(r)) {
            (Some(x), Some(y)) => match x.checked_div(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::Float), Some(NumClass::Float)) => match (as_f64(l), as_f64(r)) {
            (Some(x), Some(y)) => Value::Number(Number::from(x / y)),
            _ => fail(),
        },
        _ => fail(),
    }
}

/// Remainder: sign of the dividend (Go/CEL semantics — identical to Rust's
/// `%` for integers). `0` divisor is an error.
fn mod_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(mod_impl(&a[0], &a[1]))
}

/// Core of `l % r` (integer-only per the CEL spec; checked).
fn mod_impl(l: &Value, r: &Value) -> Value {
    match (num_class(l), num_class(r)) {
        (Some(NumClass::Int), Some(NumClass::Int)) => match (as_i64(l), as_i64(r)) {
            (Some(x), Some(y)) => match x.checked_rem(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        (Some(NumClass::UInt), Some(NumClass::UInt)) => match (as_u64(l), as_u64(r)) {
            (Some(x), Some(y)) => match x.checked_rem(y) {
                Some(v) => Value::Number(Number::from(v)),
                None => fail(),
            },
            _ => fail(),
        },
        // `%` is integer-only per the CEL spec: no double or mixed operands.
        _ => fail(),
    }
}

/// Unary negation. `-0u` is `0u`; any other negative uint is an error;
/// `-INT64_MIN` is an overflow error.
fn neg(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let v = &a[0];
    Ok(match num_class(v) {
        Some(NumClass::Int) => match as_i64(v) {
            Some(x) => match x.checked_neg() {
                Some(y) => Value::Number(Number::from(y)),
                None => fail(),
            },
            None => fail(),
        },
        Some(NumClass::UInt) => match as_u64(v) {
            Some(0) => Value::Number(Number::from(0_u64)),
            Some(_) => fail(),
            None => fail(),
        },
        Some(NumClass::Float) => match as_f64(v) {
            Some(x) => Value::Number(Number::from(-x)),
            None => fail(),
        },
        None => fail(),
    })
}

// ── comparison ──────────────────────────────────────────────────────────

fn ordered_result(cmp: Option<Ordering>, predicate: impl Fn(Ordering) -> bool) -> Value {
    match cmp {
        Some(o) => Value::Bool(predicate(o)),
        None => fail(),
    }
}

/// CEL ordering over the value kinds that support it: numbers on the CEL
/// number line, strings by lexicographic (UTF-8 byte) order. Returns `None`
/// for everything else (type error).
fn ordered_cmp(l: &Value, r: &Value) -> Option<Ordering> {
    numeric_cmp(l, r).or_else(|| match (l, r) {
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        // CEL orders booleans (false < true) for the comparison operators.
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    })
}

fn eq(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(eq_impl(&a[0], &a[1]))
}

/// Core of `l == r` (heterogeneous CEL equality).
fn eq_impl(l: &Value, r: &Value) -> Value {
    Value::Bool(heterogeneous_eq(l, r))
}

fn ne(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(ne_impl(&a[0], &a[1]))
}

/// Core of `l != r`.
fn ne_impl(l: &Value, r: &Value) -> Value {
    Value::Bool(!heterogeneous_eq(l, r))
}

fn lt(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(lt_impl(&a[0], &a[1]))
}

/// Core of `l < r` (CEL-ordered operands only).
fn lt_impl(l: &Value, r: &Value) -> Value {
    ordered_result(ordered_cmp(l, r), |o| o == Ordering::Less)
}

fn le(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(le_impl(&a[0], &a[1]))
}

/// Core of `l <= r`.
fn le_impl(l: &Value, r: &Value) -> Value {
    ordered_result(ordered_cmp(l, r), |o| o != Ordering::Greater)
}

fn gt(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(gt_impl(&a[0], &a[1]))
}

/// Core of `l > r`.
fn gt_impl(l: &Value, r: &Value) -> Value {
    ordered_result(ordered_cmp(l, r), |o| o == Ordering::Greater)
}

fn ge(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(ge_impl(&a[0], &a[1]))
}

/// Core of `l >= r`.
fn ge_impl(l: &Value, r: &Value) -> Value {
    ordered_result(ordered_cmp(l, r), |o| o != Ordering::Less)
}

// ── logical ─────────────────────────────────────────────────────────────

/// Error-absorbing logical AND. The compiler coalesces `Undefined` (the CEL
/// error value) to `Null` in *both* operands, because the VM otherwise
/// short-circuits the whole builtin on an `Undefined` argument. Per the CEL
/// spec the operators are *commutative*: a `false` on either side decides
/// the result and the other side's error is ignored; otherwise any error
/// propagates. (A literal `null` operand is equally a non-boolean error.)
fn and(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Bool(false), _) | (_, Value::Bool(false)) => Value::Bool(false),
        (Value::Null, _) | (_, Value::Null) => fail(),
        (Value::Bool(x), Value::Bool(y)) => Value::Bool(*x && *y),
        _ => fail(),
    })
}

/// Error-absorbing logical OR: a `true` on either side decides the result
/// and the other side's error is ignored; otherwise any error propagates
/// (`x || true` -> true, `error || false` -> error; see [`and`]).
fn or(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Bool(true), _) | (_, Value::Bool(true)) => Value::Bool(true),
        (Value::Null, _) | (_, Value::Null) => fail(),
        (Value::Bool(x), Value::Bool(y)) => Value::Bool(*x || *y),
        _ => fail(),
    })
}

fn not(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(x) => Value::Bool(!x),
        _ => fail(),
    })
}

/// Convert to boolean; only booleans convert (CEL has no implicit
/// truthiness). Used as the guard predicate for lazy control flow.
fn to_bool(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(_) => a[0].clone(),
        _ => fail(),
    })
}

/// Conditional selection with error propagation: `true` passes the second
/// argument through untouched (value *or* error); `false` or an errored
/// condition is an error. Used to turn comprehension/quantifier targets
/// into CEL errors without altering the result itself.
fn select(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(true) => a[1].clone(),
        _ => fail(),
    })
}
