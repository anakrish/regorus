// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL (Common Expression Language) builtins.
//!
//! Every `cel.*` builtin implements CEL's *value-based error model*: a
//! semantic failure (bad operand type, overflow, division by zero, …)
//! returns `Ok(Value::Undefined)` rather than `Err`. `Undefined` then
//! propagates through the RVM's existing operator/argument machinery,
//! which is exactly CEL's error-propagation semantics.
//!
//! `pattern_type_mismatch` and `as_conversions` are allowed here:
//! builtins destructure `&Value` arguments with value patterns (the
//! established style for this crate's builtins) and rely on explicit, checked
//! `i64`/`u64`/`f64` domain conversions per CEL's numeric model.

#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::pattern_type_mismatch,
    clippy::as_conversions
)]

use crate::number::Number;
use crate::value::Value;
use crate::Map as BuiltinsMap;
use core::cmp::Ordering;

use super::BuiltinFcn;

mod collections;
mod convert;
mod numbers;
mod strings;

pub(crate) use collections::{cel_in_op, cel_unary_op};
/// VM fast path for the `Instruction::CelBinary` opcode: evaluates the 11
/// pure CEL binary operators with the same cores as the `cel.*` builtins,
/// skipping the builtin-call machinery.
pub(crate) use numbers::cel_binary_op;
pub(crate) use strings::cel_string_op;

/// Register all CEL builtins.
pub fn register(m: &mut BuiltinsMap<&'static str, BuiltinFcn>) {
    numbers::register(m);
    collections::register(m);
    strings::register(m);
    convert::register(m);
}

/// The static type of a CEL numeric operand.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NumClass {
    Int,
    UInt,
    Float,
}

/// The CEL numeric class of a value, if numeric.
///
/// `Number::BigInt` (a "huge dyn number" from other languages) is treated as
/// `Int` for comparison purposes; 64-bit arithmetic builtins reject it.
pub(crate) fn num_class(v: &Value) -> Option<NumClass> {
    match v {
        Value::Number(n) => Some(match n {
            Number::Int(_) => NumClass::Int,
            Number::UInt(_) => NumClass::UInt,
            Number::Float(_) => NumClass::Float,
            Number::BigInt(_) => NumClass::Int,
        }),
        _ => None,
    }
}

/// Compare two CEL numeric values on the CEL number line.
///
/// Returns `None` if either side is not numeric. `int`/`uint` compare exactly
/// (via `i128`); any `double` operand moves the comparison to `f64`
/// (precision loss above 2^53 is accepted, per CEL's use of IEEE-754
/// doubles). `NaN` orders *above* `+inf` and is not equal to anything
/// (including itself), per the CEL spec.
pub(crate) fn numeric_cmp(l: &Value, r: &Value) -> Option<Ordering> {
    let (lc, rc) = (num_class(l)?, num_class(r)?);
    match (lc, rc) {
        (NumClass::Float, _) | (_, NumClass::Float) => {
            let lf = as_f64(l)?;
            let rf = as_f64(r)?;
            Some(nan_ordered_cmp(lf, rf))
        }
        (NumClass::Int, NumClass::Int) => {
            let (li, ri) = (as_i64(l)?, as_i64(r)?);
            Some(li.cmp(&ri))
        }
        (NumClass::UInt, NumClass::UInt) => {
            let (lu, ru) = (as_u64(l)?, as_u64(r)?);
            Some(lu.cmp(&ru))
        }
        (NumClass::Int, NumClass::UInt) => {
            let li = as_i64(l)? as i128;
            let ru = as_u64(r)? as i128;
            Some(li.cmp(&ru))
        }
        (NumClass::UInt, NumClass::Int) => {
            let lu = as_u64(l)? as i128;
            let ri = as_i64(r)? as i128;
            Some(lu.cmp(&ri))
        }
    }
}

/// Total ordering on `f64` with `NaN` greater than `+inf`.
fn nan_ordered_cmp(l: f64, r: f64) -> Ordering {
    match (l.is_nan(), r.is_nan()) {
        (true, true) => Ordering::Equal, // NaN == NaN on the *number line*; equality still reports false (see heterogeneous_eq).
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => l.partial_cmp(&r).unwrap_or(Ordering::Equal),
    }
}

/// Extract an `i64` from a number (rejecting `BigInt` and non-ints).
pub(crate) fn as_i64(n: &Value) -> Option<i64> {
    match n {
        Value::Number(Number::Int(v)) => Some(*v),
        _ => None,
    }
}

/// Extract a `u64` from a number (rejecting `BigInt` and non-uints).
pub(crate) fn as_u64(n: &Value) -> Option<u64> {
    match n {
        Value::Number(Number::UInt(v)) => Some(*v),
        _ => None,
    }
}

/// Extract an `f64` from a number (integers are converted exactly when they
/// fit; `BigInt` is rejected).
pub(crate) fn as_f64(n: &Value) -> Option<f64> {
    match n {
        Value::Number(Number::Float(v)) => Some(*v),
        Value::Number(Number::Int(v)) => Some(*v as f64),
        Value::Number(Number::UInt(v)) => Some(*v as f64),
        _ => None,
    }
}

/// Whether a value is a `double` NaN.
pub(crate) fn is_nan(v: &Value) -> bool {
    matches!(v, Value::Number(Number::Float(f)) if f.is_nan())
}

/// Heterogeneous CEL equality: `1 == 1.0 == 1u`, `NaN != NaN`, list/map
/// structural equality, and `false` for mismatched types (never an error).
pub(crate) fn heterogeneous_eq(l: &Value, r: &Value) -> bool {
    match (l, r) {
        (Value::Number(_), Value::Number(_)) => {
            // Per the CEL spec, NaN compares unequal to everything, including
            // itself: `NaN == NaN` is false and `NaN != NaN` is true.
            if is_nan(l) || is_nan(r) {
                return false;
            }
            matches!(numeric_cmp(l, r), Some(Ordering::Equal))
        }
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Null, Value::Null) => true,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| heterogeneous_eq(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).map(|bv| heterogeneous_eq(v, bv)).unwrap_or(false))
        }
        _ => false,
    }
}
