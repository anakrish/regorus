// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL collection builtins: `in`, `size`, map/list accessors and builders.

use crate::ast::{Expr, Ref};
use crate::lexer::Span;
use crate::number::Number;
use crate::value::{Array, Object, Value};
use crate::Map as BuiltinsMap;
use crate::Rc;

use super::{as_i64, as_u64, heterogeneous_eq, num_class, BuiltinFcn, NumClass};

use anyhow::Result;

pub fn register(m: &mut BuiltinsMap<&'static str, BuiltinFcn>) {
    m.insert("cel.in", (in_, 2));
    m.insert("cel.size", (size, 1));
    m.insert("cel.is_iterable", (is_iterable, 1));
    m.insert("cel.get", (get, 2));
    m.insert("cel.append", (append, 2));
    m.insert("cel.list_extend", (list_extend, 2));
    m.insert("cel.isEmpty", (is_empty, 1));
    m.insert("cel.subList", (sub_list, 3));
    m.insert("cel.values", (values, 1));
    m.insert("cel.merge", (merge, 2));
    m.insert("cel.index", (index, 1));
    m.insert("cel.range", (range, 2));
    m.insert("cel.range1", (range1, 1));
    m.insert("cel.list_create", (list_create, 0));
    m.insert("cel.map_create", (map_create, 0));
    m.insert("cel.entry", (entry, 3));
    m.insert("cel.index_op", (index_op, 2));
    m.insert("cel.all_fold", (all_fold, 2));
    m.insert("cel.all_finish", (all_finish, 1));
    m.insert("cel.exists_fold", (exists_fold, 2));
    m.insert("cel.exists_finish", (exists_finish, 1));
    m.insert("cel.exists_one_fold", (exists_one_fold, 2));
    m.insert("cel.exists_one_finish", (exists_one_finish, 1));
    m.insert("cel.filter_fold", (filter_fold, 2));
    m.insert("cel.filter_finish", (filter_finish, 2));
}

fn fail() -> Value {
    Value::Undefined
}

/// A non-negative `u64` as a CEL `int` (falling back to `uint` when it
/// overflows `i64`). CEL builtins that report counts or generate index
/// sequences must return `int`, not `uint`, so that e.g. `size(x) + 1`
/// composes with int literals.
fn to_int(u: u64) -> Number {
    if u <= i64::MAX as u64 {
        Number::Int(u as i64)
    } else {
        Number::UInt(u)
    }
}

/// `x in y`: membership in a list (CEL equality on any element), key
/// presence in a map, or set membership.
fn in_(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (x, y) = (&a[0], &a[1]);
    Ok(match y {
        Value::Array(list) => Value::Bool(list.iter().any(|e| heterogeneous_eq(x, e))),
        Value::Object(map) => Value::Bool(map.get(x).is_some()),
        Value::Set(set) => Value::Bool(set.contains(x)),
        _ => fail(),
    })
}

/// `size(x)`: code points for strings, element count for lists/sets/maps.
fn size(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::String(s) => Value::Number(to_int(s.chars().count() as u64)),
        Value::Array(l) => Value::Number(to_int(l.len() as u64)),
        Value::Set(s) => Value::Number(to_int(s.len() as u64)),
        Value::Object(m) => Value::Number(to_int(m.len() as u64)),
        _ => fail(),
    })
}

/// CEL 1-argument operators evaluated directly by the RVM `CelUnary`
/// fast-path instruction (mirrors `size`/`is_empty` above, including the
/// `Undefined`-on-unsupported-operand result).
pub fn cel_unary_op(op: crate::rvm::instructions::CelUnaryOp, a: &Value) -> Result<Value> {
    use crate::rvm::instructions::CelUnaryOp;
    match op {
        CelUnaryOp::Size => match a {
            Value::String(s) => Ok(Value::Number(to_int(s.chars().count() as u64))),
            Value::Array(l) => Ok(Value::Number(to_int(l.len() as u64))),
            Value::Set(s) => Ok(Value::Number(to_int(s.len() as u64))),
            Value::Object(m) => Ok(Value::Number(to_int(m.len() as u64))),
            _ => Ok(fail()),
        },
        CelUnaryOp::IsEmpty => match a {
            Value::String(s) => Ok(Value::Bool(s.is_empty())),
            Value::Array(l) => Ok(Value::Bool(l.is_empty())),
            Value::Set(s) => Ok(Value::Bool(s.is_empty())),
            Value::Object(m) => Ok(Value::Bool(m.is_empty())),
            _ => Ok(fail()),
        },
    }
}

/// CEL `in` evaluated directly by the RVM `CelIn` fast-path instruction
/// (mirrors `in_` above, including the `Undefined`-on-non-container result).
pub fn cel_in_op(key: &Value, container: &Value) -> Result<Value> {
    Ok(match container {
        Value::Array(list) => Value::Bool(list.iter().any(|e| heterogeneous_eq(key, e))),
        Value::Object(map) => Value::Bool(map.get(key).is_some()),
        Value::Set(set) => Value::Bool(set.contains(key)),
        _ => fail(),
    })
}

/// `is_iterable(x)`: true for lists/maps/sets; the CEL error value for any
/// other operand. Used to turn "macro/comprehension over a scalar" into a
/// CEL error rather than a silent empty/false result.
fn is_iterable(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Array(_) | Value::Object(_) | Value::Set(_) => Value::Bool(true),
        _ => fail(),
    })
}

/// `entry(c, k, v)` (compiler-internal): the loop-variable value for one
/// iteration of a comprehension/quantifier over `c` — the entry key for
/// maps, the element otherwise. Per the CEL spec, the iteration variable of
/// a map is the key.
fn entry(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Object(_) => a[1].clone(),
        _ => a[2].clone(),
    })
}

/// `get(m, k)` / `get(l, i)`: map lookup (missing key → `null`), list
/// lookup by non-negative integer index (out of range → error).
fn get(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (c, k) = (&a[0], &a[1]);
    Ok(match (c, k) {
        (Value::Object(map), key) => map.get(key).cloned().unwrap_or(Value::Null),
        (Value::Array(list), key) => {
            let idx = match num_class(key) {
                Some(NumClass::Int) => as_i64(key).and_then(|i| u64::try_from(i).ok()),
                Some(NumClass::UInt) => as_u64(key),
                _ => None,
            };
            match idx {
                Some(i) => list.get(i as usize).cloned().unwrap_or(fail()),
                None => fail(),
            }
        }
        _ => fail(),
    })
}

/// `append(l, x)`: a new list with `x` appended (the input is not mutated).
fn append(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    match &a[0] {
        Value::Array(list) => {
            let mut out = Array::new();
            out.extend(list.iter().cloned());
            out.push(a[1].clone());
            Ok(out.into_value())
        }
        _ => Ok(fail()),
    }
}

/// `list_extend(l, r)`: a new list with all of `r` appended to `l`.
/// Internal: builds long list literals in 8-argument chunks without the
/// O(n^2) cost of appending one element at a time.
fn list_extend(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    match (&a[0], &a[1]) {
        (Value::Array(left), Value::Array(right)) => {
            let mut out = Array::new();
            out.extend(left.iter().cloned());
            out.extend(right.iter().cloned());
            Ok(out.into_value())
        }
        _ => Ok(fail()),
    }
}

/// `isEmpty(x)`: zero-size list/map/string.
fn is_empty(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::String(s) => Value::Bool(s.is_empty()),
        Value::Array(l) => Value::Bool(l.is_empty()),
        Value::Set(s) => Value::Bool(s.is_empty()),
        Value::Object(m) => Value::Bool(m.is_empty()),
        _ => fail(),
    })
}

/// `subList(l, from, to)`: both endpoints non-negative; `from > len` or
/// `from > to` is an error; `to > len` is clamped to `len`.
fn sub_list(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (list, from, to) = (&a[0], &a[1], &a[2]);
    let (from, to) = match (as_nonneg_int(from), as_nonneg_int(to)) {
        (Some(f), Some(t)) => (f, t),
        _ => return Ok(fail()),
    };
    match list {
        Value::Array(l) => {
            let len = l.len() as u64;
            if from > len || from > to {
                return Ok(fail());
            }
            let to = to.min(len);
            let out: Array = l
                .iter()
                .skip(from as usize)
                .take((to - from) as usize)
                .cloned()
                .collect();
            Ok(out.into_value())
        }
        _ => Ok(fail()),
    }
}

/// `values(m)`: list of the map's values (key order).
fn values(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Object(m) => {
            let out: Array = m.iter().map(|(_, v)| v.clone()).collect();
            out.into_value()
        }
        _ => fail(),
    })
}

/// `merge(m1, m2, ...)`: union of maps; a key present in more than one
/// operand is an error.
fn merge(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    if a.is_empty() || !a.iter().all(|v| matches!(v, Value::Object(_))) {
        return Ok(fail());
    }
    let mut out = Object::new();
    for m in a.iter().filter_map(|v| v.as_object().ok()) {
        for (k, v) in m.iter() {
            if out.get(k).is_some() {
                return Ok(fail());
            }
            out.insert(k.clone(), v.clone());
        }
    }
    Ok(Value::Object(Rc::new(out)))
}

/// `index(l)`: list of indices.
fn index(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Array(l) => {
            let out: Array = (0..l.len())
                .map(|i| Value::Number(to_int(i as u64)))
                .collect();
            out.into_value()
        }
        _ => fail(),
    })
}

/// `range(from, to)`: `[from, from+1, ..., to-1]`; `from > to` is an error.
/// The 3-argument (step) overload is not supported in v1.
fn range(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let (from, to) = (as_nonneg_int(&a[0]), as_nonneg_int(&a[1]));
    Ok(match (from, to) {
        (Some(f), Some(t)) if f <= t => {
            let out: Array = (f..t).map(|i| Value::Number(to_int(i))).collect();
            out.into_value()
        }
        _ => fail(),
    })
}

/// `range(upper)`: the list `[0, 1, ..., upper-1]`.
fn range1(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let to = as_nonneg_int(&a[0]);
    Ok(match to {
        Some(t) => {
            let out: Array = (0..t).map(|i| Value::Number(to_int(i))).collect();
            out.into_value()
        }
        None => fail(),
    })
}

/// `create_list(e1, e2, ...)`: a new list from the arguments.
fn list_create(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    let out: Array = a.iter().cloned().collect();
    Ok(out.into_value())
}

/// `create_map(k1, v1, k2, v2, ...)`: a new map from key/value argument
/// pairs; duplicate keys are an error.
fn map_create(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    if !a.len().is_multiple_of(2) {
        return Ok(fail());
    }
    let mut out = Object::new();
    for pair in a.as_chunks::<2>().0 {
        let (k, v) = (&pair[0], &pair[1]);
        // CEL map keys: `int`, `uint`, `bool`, or `string` only.
        let key_ok = match k {
            Value::Bool(_) | Value::String(_) => true,
            Value::Number(n) => matches!(n, Number::Int(_) | Number::UInt(_)),
            _ => false,
        };
        if !key_ok || out.get(k).is_some() {
            return Ok(fail());
        }
        out.insert(k.clone(), v.clone());
    }
    Ok(Value::Object(Rc::new(out)))
}

/// A non-negative integer (int or uint) as `u64`.
fn as_nonneg_int(v: &Value) -> Option<u64> {
    match num_class(v) {
        Some(NumClass::Int) => as_i64(v).and_then(|i| u64::try_from(i).ok()),
        Some(NumClass::UInt) => as_u64(v),
        _ => None,
    }
}

// ── indexing and macro-fold states (compiler-internal) ──────────────────

/// `m[k]` / `l[i]` — CEL indexing with the spec's key-type rules: map keys
/// must be `int`, `uint`, `bool`, or `string` (`null` and `double` keys are
/// an error); list indices must be non-negative `int`/`uint`.
fn index_op(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Object(map) => match &a[1] {
            // A double key is accepted only as an integral value, looked
            // up under its `int` then `uint` form (`{3u: 3.0}[3.0]` ->
            // `3.0`); any other `double` or `null` key is an error.
            Value::Number(Number::Float(f)) if f.is_finite() && f.fract() == 0.0 => {
                match (*f >= i64::MIN as f64 && *f < i64::MAX as f64).then_some(*f as i64) {
                    Some(i) => match map.get(&Value::Number(Number::from(i))) {
                        Some(v) => v.clone(),
                        None => match u64::try_from(i) {
                            Ok(u) => match map.get(&Value::Number(Number::UInt(u))) {
                                Some(v) => v.clone(),
                                None => fail(),
                            },
                            Err(_) => fail(),
                        },
                    },
                    None => fail(),
                }
            }
            Value::Null | Value::Number(Number::Float(_)) => fail(),
            k => match map.get(k) {
                Some(v) => v.clone(),
                None => fail(),
            },
        },
        Value::Array(list) => {
            // List indices: non-negative `int`/`uint`; an integral `double`
            // is accepted as well (`[7, 8, 9][0.0]` -> `7`).
            let idx: Option<usize> = match &a[1] {
                Value::Number(Number::Int(i)) => usize::try_from(*i).ok(),
                Value::Number(Number::UInt(u)) => usize::try_from(*u).ok(),
                Value::Number(Number::Float(f)) if f.is_finite() && f.fract() == 0.0 => {
                    usize::try_from(*f as i64).ok()
                }
                _ => None,
            };
            match idx.and_then(|i| list.get(i)) {
                Some(v) => v.clone(),
                None => fail(),
            }
        }
        _ => fail(),
    })
}

/// `all` macro fold: combines the running state with one (coalesced)
/// predicate result. Precedence: `false` > error(`Null`) > `true`.
fn all_fold(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Bool(false), _) | (_, Value::Bool(false)) => Value::Bool(false),
        (Value::Null, _) | (_, Value::Null) => Value::Null,
        _ => Value::Bool(true),
    })
}

/// `all` fold finalization: `true` -> true, `false` -> false, error -> error.
fn all_finish(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(true) => Value::Bool(true),
        Value::Bool(false) => Value::Bool(false),
        _ => fail(),
    })
}

/// `exists` macro fold: precedence `true` > error(`Null`) > `false`.
fn exists_fold(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Bool(true), _) | (_, Value::Bool(true)) => Value::Bool(true),
        (Value::Null, _) | (_, Value::Null) => Value::Null,
        _ => Value::Bool(false),
    })
}

/// `exists` fold finalization: `true` -> true, `false` -> false, error -> error.
fn exists_finish(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Bool(true) => Value::Bool(true),
        Value::Bool(false) => Value::Bool(false),
        _ => fail(),
    })
}

/// `exists_one` macro fold: counts `true` predicates (0/1/2 = "two or
/// more"); any predicate error wins (error -> `Null`).
fn exists_one_fold(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Null, _) | (_, Value::Null) => Value::Null,
        (_, Value::Bool(true)) => match as_i64(&a[0]) {
            Some(0) => Value::Number(Number::from(1_i64)),
            _ => Value::Number(Number::from(2_i64)),
        },
        _ => a[0].clone(),
    })
}

/// `exists_one` fold finalization: exactly one `true` -> true, zero or two
/// or more -> false, error -> error.
fn exists_one_finish(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match as_i64(&a[0]) {
        Some(1) => Value::Bool(true),
        Some(0) | Some(2) => Value::Bool(false),
        _ => fail(),
    })
}

/// `filter` macro fold: once any predicate errors, the state stays errored
/// (`Null`); `false`/`true` results leave the state unchanged.
fn filter_fold(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match (&a[0], &a[1]) {
        (Value::Null, _) | (_, Value::Null) => Value::Null,
        _ => a[0].clone(),
    })
}

/// `filter` fold finalization: errored state -> error, otherwise the
/// comprehension result.
fn filter_finish(_s: &Span, _p: &[Ref<Expr>], a: &[Value], _strict: bool) -> Result<Value> {
    Ok(match &a[0] {
        Value::Null | Value::Undefined => fail(),
        _ => a[1].clone(),
    })
}
