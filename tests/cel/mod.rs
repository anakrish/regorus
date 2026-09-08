// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL smoke tests: literals, operators, numbers, control flow,
//! collections, comprehensions, macros, and builtin functions.

use regorus::cel::{compile_cel, normalize_numbers};
use regorus::{Rc, Value};
use std::collections::HashMap;

type Ctx = HashMap<String, Value>;

/// A list value from integer literals.
fn list(items: &[i64]) -> Value {
    Value::from(items.iter().map(|i| Value::from(*i)).collect::<Vec<_>>())
}

/// An object value from (string key, int value) pairs.
fn obj(pairs: &[(&str, i64)]) -> Value {
    let mut o = regorus::value::Object::new();
    for (k, v) in pairs {
        o.insert(Value::from(*k), Value::from(*v));
    }
    Value::Object(Rc::new(o))
}

/// An object value from (int key, int value) pairs.
fn int_obj(pairs: &[(i64, i64)]) -> Value {
    let mut o = regorus::value::Object::new();
    for (k, v) in pairs {
        o.insert(Value::from(*k), Value::from(*v));
    }
    Value::Object(Rc::new(o))
}

fn ok(expr: &str) -> Value {
    let prog =
        compile_cel(expr).unwrap_or_else(|e| panic!("parse/compile failed for `{expr}`: {e}"));
    prog.evaluate(Ctx::new(), Value::Null)
        .unwrap_or_else(|e| panic!("runtime error for `{expr}`: {e}"))
}

fn err(expr: &str) {
    let res = match compile_cel(expr) {
        Ok(prog) => prog.evaluate(Ctx::new(), Value::Null),
        Err(e) => Err(e),
    };
    assert!(res.is_err(), "`{expr}` should be a CEL error, got {res:?}");
}

fn with_ctx(expr: &str, ctx: &Ctx) -> Value {
    let prog =
        compile_cel(expr).unwrap_or_else(|e| panic!("parse/compile failed for `{expr}`: {e}"));
    prog.evaluate(ctx.clone(), Value::Null)
        .unwrap_or_else(|e| panic!("runtime error for `{expr}`: {e}"))
}

/// Evaluate with an empty context and a non-null `input` value.
fn with_input(expr: &str, input: &Value) -> Value {
    let prog =
        compile_cel(expr).unwrap_or_else(|e| panic!("parse/compile failed for `{expr}`: {e}"));
    prog.evaluate(Ctx::new(), input.clone())
        .unwrap_or_else(|e| panic!("runtime error for `{expr}`: {e}"))
}

fn ctx(pairs: &[(&str, Value)]) -> Ctx {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

#[test]
fn literals() {
    assert_eq!(ok("true"), Value::from(true));
    assert_eq!(ok("false"), Value::from(false));
    assert_eq!(ok("null"), Value::Null);
    assert_eq!(ok("123"), Value::from(123));
    assert_eq!(ok("-42"), Value::from(-42));
    assert_eq!(ok("254u"), Value::from(254u64));
    assert_eq!(ok("0x10"), Value::from(16));
    assert_eq!(ok("0xFF_FFu"), Value::from(65535u64));
    assert_eq!(ok("1_000"), Value::from(1000));
    assert_eq!(ok(".5"), Value::from(0.5f64));
    assert_eq!(ok("3.5"), Value::from(3.5f64));
    assert_eq!(ok("1e3"), Value::from(1000.0f64));
    assert_eq!(ok("2.5e2"), Value::from(250.0f64));
    assert_eq!(ok("-0.5"), Value::from(-0.5f64));
    assert_eq!(ok("\"hello\""), Value::from("hello"));
    assert_eq!(ok("'single'"), Value::from("single"));
    assert_eq!(ok("\"a\\nb\""), Value::from("a\nb"));
    assert_eq!(ok("\"\\x41\\u0042\""), Value::from("AB"));
    assert_eq!(ok("\"\\101\""), Value::from("A"));
    assert_eq!(ok(r#"r"a\nb""#), Value::from("a\\nb"));
    assert_eq!(ok("\"\""), Value::from(""));
    // The int64 minimum is a signed literal, not a negation.
    assert_eq!(ok("-9223372036854775808"), Value::from(i64::MIN));
    // Signed / suffixed hex.
    assert_eq!(ok("0x55555555"), Value::from(1431655765));
    assert_eq!(ok("-0x55555555"), Value::from(-1431655765));
    assert_eq!(ok("0x55555555u"), Value::from(1431655765u64));
}

#[test]
fn number_semantics() {
    // Truncating integer division (toward zero).
    assert_eq!(ok("7 / 2"), Value::from(3));
    assert_eq!(ok("-7 / 2"), Value::from(-3));
    assert_eq!(ok("-20 / 2"), Value::from(-10));
    // Remainder keeps the dividend's sign.
    assert_eq!(ok("43 % -5"), Value::from(3));
    assert_eq!(ok("-42 % -5"), Value::from(-2));
    assert_eq!(ok("-3 % 5"), Value::from(-3));
    assert_eq!(ok("3 % 2"), Value::from(1));
    assert_eq!(ok("6u % 3u"), Value::from(0u64));
    // Float arithmetic.
    assert_eq!(ok("7.0 / 2.0"), Value::from(3.5f64));
    assert_eq!(ok("2.5 + 0.25"), Value::from(2.75f64));
    // Heterogeneous comparisons on the number line.
    assert_eq!(ok("1 == 1.0"), Value::from(true));
    assert_eq!(ok("1u == 1"), Value::from(true));
    assert_eq!(ok("1 < 1.5"), Value::from(true));
    assert_eq!(ok("2u < 3"), Value::from(true));
    assert_eq!(ok("1 <= 1.0"), Value::from(true));
    assert_eq!(ok("1.5 > 1"), Value::from(true));
    // Same-type-only arithmetic overloads.
    err("1 + 1u");
    err("1 + 2.0");
    err("2.5 * 2");
    // Division/modulus by zero and the int64 overflow edge.
    err("15 / 0");
    err("34 % 0");
    err("-9223372036854775808 / -1");
    err("-9223372036854775808 - 1");
    err("-(-9223372036854775808)");
    // Overflow.
    err("9223372036854775807 + 1");
    err("18446744073709551615u + 1u");
    // Out-of-range literals.
    err("18446744073709551616u");
    err("9223372036854775808");
    err("0x8000000000000000");
    // Negation.
    assert_eq!(ok("-21 == -3 * 7"), Value::from(true));
    assert_eq!(ok("-(5)"), Value::from(-5));
    assert_eq!(ok("-(-42)"), Value::from(42));
    err("-false");
    err("-42u");
    // Precedence.
    assert_eq!(ok("2 + 3 * 4"), Value::from(14));
    assert_eq!(ok("(2 + 3) * 4"), Value::from(20));
    assert_eq!(ok("1 + 1 == 2"), Value::from(true));
    assert_eq!(ok("10 - 2 - 3"), Value::from(5));
    assert_eq!(ok("1 - -5"), Value::from(6));
}

#[test]
fn logical_and_control_flow() {
    assert_eq!(ok("!true"), Value::from(false));
    assert_eq!(ok("!(1 > 2)"), Value::from(true));
    assert_eq!(ok("true && 1 > 0"), Value::from(true));
    assert_eq!(ok("1 > 0 && 2 > 1"), Value::from(true));
    assert_eq!(ok("1 > 2 || 2 > 1"), Value::from(true));
    // Error absorption: the deciding side wins.
    assert_eq!(ok("false && (1 / 0) > 0"), Value::from(false));
    assert_eq!(ok("true || (1 / 0) > 0"), Value::from(true));
    // The erroring side still errors when it decides the outcome.
    err("true && (1 / 0) > 0");
    err("false || (1 / 0) > 0");
    // Ternary.
    assert_eq!(ok("1 > 0 ? \"yes\" : \"no\""), Value::from("yes"));
    assert_eq!(ok("1 > 2 ? \"yes\" : \"no\""), Value::from("no"));
    assert_eq!(ok("true ? 1 : 2"), Value::from(1));
    assert_eq!(ok("false ? 1 : 2"), Value::from(2));
    assert_eq!(ok("true ? 1 : 1 / 0"), Value::from(1)); // lazy: b not evaluated
    assert_eq!(ok("false ? 1 / 0 : 2"), Value::from(2)); // lazy: a not evaluated
    err("1 ? 1 : 2"); // condition must be bool
                      // Nested ternaries (selected paths).
    assert_eq!(ok("true ? (true ? 1 : 2) : 3"), Value::from(1));
    assert_eq!(ok("true ? (false ? 1 : 2) : 3"), Value::from(2));
    // Chained comparisons are not a thing.
    err("1 < 2 < 3");
    // `has` composed with control flow (branch bodies referencing rules).
    assert_eq!(
        with_ctx("has(m.a) ? 1 : 2", &ctx(&[("m", obj(&[("a", 1)]))])),
        Value::from(1)
    );
    assert_eq!(
        with_ctx("false ? has(m.b) : 42", &ctx(&[("m", obj(&[("a", 1)]))])),
        Value::from(42)
    );
}

#[test]
fn strings() {
    assert_eq!(ok("\"a\" + \"b\""), Value::from("ab"));
    assert_eq!(ok("size(\"hello\")"), Value::from(5));
    assert_eq!(ok("\"hello\".size()"), Value::from(5));
    assert_eq!(ok("\"a\" < \"b\""), Value::from(true));
    assert_eq!(ok("\"abc\" == \"abc\""), Value::from(true));
    assert_eq!(ok("\"abc\" != \"abd\""), Value::from(true));
    assert_eq!(ok("isEmpty(\"\")"), Value::from(true));
    assert_eq!(ok("isEmpty(\"x\")"), Value::from(false));
    assert_eq!(ok("concat(\"a\", \"b\", \"c\")"), Value::from("abc"));
    assert_eq!(ok("upper(\"aB\")"), Value::from("AB"));
    assert_eq!(ok("lower(\"aB\")"), Value::from("ab"));
    assert_eq!(ok("trim(\"  x  \")"), Value::from("x"));
    assert_eq!(
        ok("split(\"a,b\", \",\")"),
        Value::from(vec![Value::from("a"), Value::from("b")])
    );
    assert_eq!(ok("replace(\"aaa\", \"a\", \"b\")"), Value::from("bbb"));
    assert_eq!(ok("contains(\"hello\", \"ell\")"), Value::from(true));
    assert_eq!(ok("\"hello\".contains(\"ell\")"), Value::from(true));
    assert_eq!(ok("\"abc\".startsWith(\"a\")"), Value::from(true));
    assert_eq!(ok("\"abc\".endsWith(\"c\")"), Value::from(true));
    err("upper(1)");
}

#[test]
fn macro_map_target_binds_keys() {
    // Per the CEL spec, the iteration variable of a map target is the key.
    assert_eq!(ok("{1: 2}.all(k, k == 1)"), Value::from(true));
    assert_eq!(
        ok("{'a': 1, 'b': 2}.all(key, key != 'b')"),
        Value::from(false)
    );
    assert_eq!(
        ok("{'x': 'foo', 'y': 'bar'}.exists(key, key.startsWith('z'))"),
        Value::from(false)
    );
    assert_eq!(
        ok("{'a': 'hello', 'aa': 'hellohello'}.exists_one(k, k.startsWith('a'))"),
        Value::from(false)
    );
    assert_eq!(
        ok("{1: 10, 2: 20}.filter(k, k > 1)"),
        Value::from(vec![Value::from(2)])
    );
    assert_eq!(
        ok("[x | x in {\"a\": 1, \"b\": 2}]"),
        Value::from(vec![Value::from("a"), Value::from("b")])
    );
}

#[test]
fn collections() {
    assert_eq!(ok("[1, 2, 3]"), list(&[1, 2, 3]));
    assert_eq!(ok("[]"), Value::from(Vec::<Value>::new()));
    assert_eq!(
        ok("[-1, 2, 3.5] + [4]"),
        Value::from(vec![
            Value::from(-1),
            Value::from(2),
            Value::from(3.5f64),
            Value::from(4)
        ])
    );
    assert_eq!(ok("size([1, 2, 3])"), Value::from(3));
    assert_eq!(ok("[1, [2, [3]]].size()"), Value::from(2));
    assert_eq!(ok("isEmpty([])"), Value::from(true));
    assert_eq!(ok("[1, 2][1]"), Value::from(2));
    assert_eq!(ok("[[1, 2], [3, 4]][1][0]"), Value::from(3));
    err("[1, 2][5]");
    err("[1, 2][-1]");
    assert_eq!(ok("append([1, 2], 3)"), list(&[1, 2, 3]));
    assert_eq!(ok("[1, 2] + [3]"), list(&[1, 2, 3]));
    // Maps.
    assert_eq!(ok("{1: \"a\", 2: \"b\"}[1]"), Value::from("a"));
    assert_eq!(ok("size({1: \"a\", 2: \"b\"})"), Value::from(2));
    err("{1: \"a\"}[9]");
    assert_eq!(ok("merge({1: 2}, {3: 4})"), int_obj(&[(1, 2), (3, 4)]));
    err("merge({1: 2}, {1: 3})");
    // `in`.
    assert_eq!(ok("2 in [1, 2, 3]"), Value::from(true));
    assert_eq!(ok("5 in [1, 2, 3]"), Value::from(false));
    assert_eq!(ok("\"a\" in {\"a\": 1, \"b\": 2}"), Value::from(true));
    err("2 in 5");
    // `range` overloads.
    assert_eq!(ok("range(3)"), list(&[0, 1, 2]));
    assert_eq!(ok("range(1, 4)"), list(&[1, 2, 3]));
    err("range(3, 1)");
    // `values` over a map.
    assert_eq!(ok("size(values({\"a\": 1, \"b\": 2}))"), Value::from(2));
    // `subList`.
    assert_eq!(ok("subList([10, 20, 30, 40], 1, 3)"), list(&[20, 30]));
    // `isEmpty` over a map.
    assert_eq!(ok("isEmpty({})"), Value::from(true));
    assert_eq!(ok("isEmpty({1: 2})"), Value::from(false));
    // `get` on a map (missing key is `null`, not an error).
    assert_eq!(ok("get({\"a\": 1}, \"b\")"), Value::Null);
    assert_eq!(ok("get({\"a\": 1}, \"a\")"), Value::from(1));
}

#[test]
fn builtin_returns_int() {
    // `size` and `range` return `int` (not `uint`), so their results compose
    // with int literals, int variables, and other int results.
    assert_eq!(ok("type(size(\"ab\"))"), Value::from("int"));
    assert_eq!(ok("size(\"ab\") + 1"), Value::from(3));
    assert_eq!(ok("size([1, 2, 3]) + 1"), Value::from(4));
    assert_eq!(ok("1 + size([1, 2, 3])"), Value::from(4));
    assert_eq!(ok("size([1, 2, 3]) + size([4, 5])"), Value::from(5));
    assert_eq!(ok("range(3) + [3]"), list(&[0, 1, 2, 3]));
    assert_eq!(ok("range(3).map(v, v * 2)"), list(&[0, 2, 4]));
    // size(int) is a type error; size(uint-result) arithmetic with a uint is
    // likewise an error now that size is int-typed.
    err("size(1) + 1");
    err("size([1]) + 1u");
}

#[test]
fn comments() {
    // Besides `#`, the CEL spec's `//` line and `/* */` block comments are
    // accepted.
    assert_eq!(ok("1 + 2 // trailing comment"), Value::from(3));
    assert_eq!(ok("1 + /* inline */ 2"), Value::from(3));
    assert_eq!(ok("/* multi\nline */ 1 + 2"), Value::from(3));
    assert_eq!(ok("1 + 2\n//# rego-style"), Value::from(3));
    // Division must not be confused with comment syntax.
    assert_eq!(ok("7 / 2"), Value::from(3));
    assert_eq!(ok("6 / 2 /* x */ + 1"), Value::from(4));
}

#[test]
fn comprehensions_and_macros() {
    assert_eq!(ok("[x * 2 | x in [1, 2, 3]]"), list(&[2, 4, 6]));
    assert_eq!(ok("[x | x in [1, 2, 3, 4], x % 2 == 0]"), list(&[2, 4]));
    assert_eq!(ok("[x | x in []]"), Value::from(Vec::<Value>::new()));
    assert_eq!(ok("{x: 1 | x in [1, 2]}"), int_obj(&[(1, 1), (2, 1)]));
    assert_eq!(
        ok("{x: x * 10 | x in [1, 2]}"),
        int_obj(&[(1, 10), (2, 20)])
    );
    // Quantifiers.
    assert_eq!(ok("all(x in [1, 2, 3], x > 0)"), Value::from(true));
    assert_eq!(ok("all(x in [1, -2, 3], x > 0)"), Value::from(false));
    assert_eq!(ok("all(x in [], x > 0)"), Value::from(true)); // vacuous
    assert_eq!(ok("exists(x in [1, 2, 3], x > 2)"), Value::from(true));
    assert_eq!(ok("exists(x in [1, 2, 3], x > 5)"), Value::from(false));
    assert_eq!(ok("exists(x in [], x > 0)"), Value::from(false));
    assert_eq!(ok("exists_one(x in [1, 2, 3], x > 2)"), Value::from(true));
    assert_eq!(ok("exists_one(x in [1, 2, 3], x > 1)"), Value::from(false));
    err("all(x in 5, x > 0)");
    // Method-style sugar.
    assert_eq!(ok("[1, 2, 3].all(x, x > 0)"), Value::from(true));
    assert_eq!(ok("[1, -2, 3].exists(x, x < 0)"), Value::from(true));
    assert_eq!(ok("[1, 2].exists_one(x, x > 1)"), Value::from(true));
    // map() transform.
    assert_eq!(ok("[1, 2, 3].map(x, x + 1)"), list(&[2, 3, 4]));
    // Context variables inside macro bodies.
    assert_eq!(
        with_ctx(
            "all(x in items, x > threshold)",
            &ctx(&[("items", list(&[3, 4, 5])), ("threshold", Value::from(2)),])
        ),
        Value::from(true)
    );
}

#[test]
fn variables_and_access() {
    assert_eq!(
        with_ctx("x + 1", &ctx(&[("x", Value::from(5))])),
        Value::from(6)
    );
    assert_eq!(
        with_ctx("x.y", &ctx(&[("x", obj(&[("y", 3)]))])),
        Value::from(3)
    );
    assert_eq!(
        with_ctx("xs[0]", &ctx(&[("xs", list(&[10, 20]))])),
        Value::from(10)
    );
    // Missing members are CEL errors (Undefined propagation).
    let res = compile_cel("missing.thing")
        .unwrap()
        .evaluate(Ctx::new(), Value::Null);
    assert!(res.is_err());
    // has() presence checks.
    assert_eq!(
        with_ctx("has(m.a)", &ctx(&[("m", obj(&[("a", 1)]))])),
        Value::from(true)
    );
    assert_eq!(
        with_ctx("has(m.b)", &ctx(&[("m", obj(&[("a", 1)]))])),
        Value::from(false)
    );
    // has() is true for a present field whose value is `null`.
    {
        let mut o = regorus::value::Object::new();
        o.insert(Value::from("c"), Value::Null);
        assert_eq!(
            with_ctx("has(m.c)", &ctx(&[("m", Value::Object(Rc::new(o)))])),
            Value::from(true)
        );
    }
}

#[test]
fn conversions_and_type() {
    assert_eq!(ok("type(1)"), Value::from("int"));
    assert_eq!(ok("type(1u)"), Value::from("uint"));
    assert_eq!(ok("type(1.5)"), Value::from("double"));
    assert_eq!(ok("type(true)"), Value::from("bool"));
    assert_eq!(ok("type(\"a\")"), Value::from("string"));
    assert_eq!(ok("type([1])"), Value::from("list"));
    assert_eq!(ok("type({1: 2})"), Value::from("map"));
    assert_eq!(ok("type(null)"), Value::from("null_value"));
    assert_eq!(ok("int(\"12\")"), Value::from(12));
    assert_eq!(ok("uint(\"7\")"), Value::from(7u64));
    assert_eq!(ok("double(\"2.5\")"), Value::from(2.5f64));
    assert_eq!(ok("string(42)"), Value::from("42"));
    assert_eq!(ok("string(2.5)"), Value::from("2.5"));
    assert_eq!(ok("string(true)"), Value::from("true"));
    assert_eq!(ok("bool(\"true\")"), Value::from(true));
    err("int(\"12a\")");
    err("bool(\"yes\")");
    err("string([1])");
    // Numeric conversion edges.
    assert_eq!(ok("int(1.5)"), Value::from(1));
    assert_eq!(ok("int(1u)"), Value::from(1));
    assert_eq!(ok("string(1u)"), Value::from("1"));
    assert_eq!(ok("uint(3.0)"), Value::from(3u64));
    err("int(1.0 / 0.0)");
    err("uint(-1)");
}

#[test]
fn nan_and_equality() {
    // Per the CEL spec, NaN compares unequal to everything, including itself.
    assert_eq!(ok("double(\"nan\") == double(\"nan\")"), Value::from(false));
    assert_eq!(ok("double(\"nan\") != double(\"nan\")"), Value::from(true));
    assert_eq!(ok("1 == double(\"nan\")"), Value::from(false));
    assert_eq!(ok("1 != double(\"nan\")"), Value::from(true));
    assert_eq!(ok("1.0 == 1.0"), Value::from(true));
    assert_eq!(ok("double(\"inf\") > 1e300"), Value::from(true));
    assert_eq!(ok("1.0 / 0.0"), Value::from(f64::INFINITY));
}

#[test]
fn input_binding() {
    // `input` is bound to the VM input value (not a context variable).
    let input = obj(&[("x", 5), ("y", 7)]);
    assert_eq!(with_input("input.x + input.y", &input), Value::from(12));
    assert_eq!(with_input("size(input)", &input), Value::from(2));
    assert_eq!(with_input("has(input.z) ? 1 : 2", &input), Value::from(2));
    // List input with macros and indexing.
    let arr = list(&[1, 2, 3]);
    assert_eq!(
        with_input("input.map(v, v * 10)", &arr),
        list(&[10, 20, 30])
    );
    assert_eq!(with_input("input[0] + input[2]", &arr), Value::from(4));
    assert_eq!(with_input("input.all(v, v > 0)", &arr), Value::from(true));
}

#[test]
fn test_normalize_numbers() {
    // A `type()` probe: heterogeneous equality can't tell int from uint.
    fn type_of(v: Value) -> Value {
        let prog = compile_cel("type(x)").unwrap();
        let mut m: HashMap<String, Value> = HashMap::new();
        m.insert("x".to_string(), v);
        prog.evaluate(m, Value::Null).unwrap()
    }

    // Unsigned ints that fit in i64 become `int`.
    assert_eq!(
        type_of(normalize_numbers(Value::from(1u64))),
        Value::from("int")
    );
    // Unsigned ints beyond i64::MAX stay `uint`.
    assert_eq!(
        type_of(normalize_numbers(Value::from(u64::MAX))),
        Value::from("uint")
    );
    // Already-signed ints are untouched; non-numbers are untouched.
    assert_eq!(
        type_of(normalize_numbers(Value::from(-5))),
        Value::from("int")
    );
    assert_eq!(normalize_numbers(Value::from("s")), Value::from("s"));

    // Nested arrays/objects are normalized recursively (from JSON, where
    // non-negative integers arrive as unsigned).
    let v = Value::from_json_str(r#"{"m": {"x": 42}, "arr": [1, 2]}"#).unwrap();
    let norm = normalize_numbers(v);
    let prog = compile_cel("m.x + 1 == 43 && arr[0] + 1 == 2").unwrap();
    let m: Ctx = norm
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, val)| {
            let name = match k {
                Value::String(s) => s.to_string(),
                other => other.to_string(),
            };
            (name, val.clone())
        })
        .collect();
    assert_eq!(prog.evaluate(m, Value::Null).unwrap(), Value::from(true));
}
