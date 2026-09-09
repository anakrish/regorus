// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(feature = "cel-core")]

//! Differential tests: the CEL fast evaluator vs the RVM execution path.
//!
//! Both paths run the same compiled `Program` (same compiler, value model,
//! and builtins), so any divergence is a bug in the fast evaluator. The
//! corpus covers every instruction family the CEL compiler emits:
//! CelBinary/CelString/CelUnary/CelIn, ChainedIndex, ArrayCreate,
//! BuiltinCall (range/list/map/merge/get/to_bool/and/or/...), Coalesce,
//! Guard/LoopStart/LoopNext (quantifiers), Comprehension* (builders), and
//! FunctionCall/RuleReturn (ternary / `has`).

use regorus::cel::compile_cel;
use regorus::value::{Object, Value};
use std::collections::HashMap;

use regorus::Rc;

fn rich_context() -> HashMap<String, Value> {
    let mut m: HashMap<String, Value> = HashMap::new();
    let nested: Object = [
        (
            Value::from("q"),
            Value::Object(Rc::new(
                [
                    (Value::from("r"), Value::from(5)),
                    (Value::from("missing_ok"), Value::from("x")),
                ]
                .into_iter()
                .collect(),
            )),
        ),
        (Value::from("num"), Value::from(41)),
    ]
    .into_iter()
    .collect();
    let other: Object = [(
        Value::from("u"),
        Value::Object(Rc::new(
            [(
                Value::from("v"),
                Value::Object(Rc::new(
                    [(Value::from("w"), Value::from(7))].into_iter().collect(),
                )),
            )]
            .into_iter()
            .collect(),
        )),
    )]
    .into_iter()
    .collect();
    m.insert("p".into(), Value::Object(Rc::new(nested)));
    m.insert("t".into(), Value::Object(Rc::new(other)));
    m.insert(
        "m".into(),
        Value::Object(Rc::new(
            [
                (Value::from("k"), Value::from(1)),
                (Value::from("s"), Value::from("v")),
            ]
            .into_iter()
            .collect(),
        )),
    );
    m.insert("s".into(), Value::from("cel-test"));
    m.insert(
        "xs".into(),
        Value::Array(Rc::new(
            vec![
                Value::from(1),
                Value::from(2),
                Value::from(3),
                Value::from(10),
            ]
            .into(),
        )),
    );
    m.insert("b".into(), Value::from(true));
    m.insert("n".into(), Value::Null);
    m.insert("pi".into(), Value::from(3.5_f64));
    m
}

/// (expression, context, input) test case.
#[derive(Debug)]
struct Case {
    expr: &'static str,
    ctx: &'static str,
    input: Option<fn() -> Value>,
}

fn empty_ctx() -> HashMap<String, Value> {
    HashMap::new()
}

fn rich_ctx() -> HashMap<String, Value> {
    rich_context()
}

fn input_value() -> Value {
    let obj: Object = [
        (
            Value::from("a"),
            Value::Object(Rc::new(
                [(Value::from("b"), Value::from(10))].into_iter().collect(),
            )),
        ),
        (Value::from("c"), Value::from(3)),
    ]
    .into_iter()
    .collect();
    Value::Object(Rc::new(obj))
}

static CASES: &[Case] = &[
    // --- scalar arithmetic (CelBinary) ---
    Case {
        expr: "x1 + x2",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "x1 - x2",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "x1 * x2",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "x1 / x4",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "10 % 7",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "x1 / 0",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "1 < 2 && 2 <= 2",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "1 > 2 || 2 >= 2",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "1 == 1.0",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "1 != 2",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "-pi + 1",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "pi * 2 == 7.0",
        ctx: "rich",
        input: None,
    },
    // --- strings (CelString + concat) ---
    Case {
        expr: "s.startsWith(\"cel\") && s.contains(\"-\") && s.size() > 3",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "s.endsWith(\"t\") || n.size() == 0",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "concat(s, \"-\", s, \"-\", s, \"-\", s)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "1.startsWith(\"a\")",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "\"a\" + 1",
        ctx: "empty",
        input: None,
    },
    // --- unary (CelUnary) ---
    Case {
        expr: "xs.size()",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "m.size()",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "s.isEmpty()",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "n.size()",
        ctx: "rich",
        input: None,
    },
    // --- `in` (CelIn) ---
    Case {
        expr: "\"k\" in m",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "\"nope\" in m",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "10 in xs",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "99 in xs",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "1 in s",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "\"a\" in [\"a\", \"b\"]",
        ctx: "empty",
        input: None,
    },
    // --- chained index (ChainedIndex) ---
    Case {
        expr: "p.q.r",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "t.u.v.w",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "p.q.r + t.u.v.w",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "p.q.r + t.u.v.w + (\"k\" in m ? 1 : 0)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "p.q.missing + 1",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "p.nope.q",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "n.q.r",
        ctx: "rich",
        input: None,
    },
    // --- ternary (FunctionCall/RuleReturn) ---
    Case {
        expr: "b ? 1 : 2",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "(!b) ? 1 : 2",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "1 ? 2 : 3",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "n ? 2 : 3",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "b ? (b ? 10 : 20) : (b ? 30 : 40)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "1 / 0 > 0 ? 1 : 2",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "b ? xs.size() : m.size()",
        ctx: "rich",
        input: None,
    },
    // --- `has` ---
    Case {
        expr: "has(p.q.r)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "has(p.q.nope)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "has(n.q)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "has(p.q.r) ? p.q.r : 0",
        ctx: "rich",
        input: None,
    },
    // --- logical short-circuit + coalesce ---
    Case {
        expr: "false && 1 / 0 > 0",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "true || 1 / 0 > 0",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "1 / 0 > 0 && true",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "n == null",
        ctx: "rich",
        input: None,
    },
    // --- list literals + concat (ArrayCreate + list_extend) ---
    Case {
        expr: "[1, 2, 3] + xs",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[1, 2, 3][1]",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "[1, 2, 3][10]",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "xs[0] + xs[3]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "xs[-1]",
        ctx: "rich",
        input: None,
    },
    // --- map literal + get ---
    Case {
        expr: "{\"a\": 1, \"b\": 2}.b",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "get(m, \"k\")",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "get(m, \"nope\")",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "get(xs, 2)",
        ctx: "rich",
        input: None,
    },
    // --- input access ---
    Case {
        expr: "input.a.b + input.c",
        ctx: "rich",
        input: Some(input_value),
    },
    Case {
        expr: "has(input.a) ? input.a.b : 0",
        ctx: "rich",
        input: Some(input_value),
    },
    Case {
        expr: "input.missing + 1",
        ctx: "empty",
        input: Some(input_value),
    },
    // --- list comprehensions (ComprehensionBegin/Yield/End) ---
    Case {
        expr: "[x | x in xs, x > 1]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[x | x in xs, x > 100]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[x * 2 | x in xs]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[x | x in xs, x / 0 > 0]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[x | x in [], x > 1]",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "[x | x in n, x > 1]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[p.q.r | x in xs]",
        ctx: "rich",
        input: None,
    },
    // --- map comprehensions ---
    Case {
        expr: "{x: x * 2 | x in xs}",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "{k: x | x in xs, k in m}",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "{x: x | x in m}",
        ctx: "rich",
        input: None,
    },
    // --- quantifiers (LoopStart/LoopNext) ---
    Case {
        expr: "xs.all(x, x > 0)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "xs.all(x, x > 1)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "xs.exists(x, x > 2)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "xs.exists(x, x > 100)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[] .all(x, x > 1)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "xs.all(x, x / 0 > 0)",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "m.all(k, k == \"k\" || k == \"s\")",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "xs.all(x, x > 0) && xs.exists(x, x > 9)",
        ctx: "rich",
        input: None,
    },
    // --- range + comprehension combos ---
    Case {
        expr: "[x | x in range(16), x % 2 == 0]",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "range(10).all(x, x >= 0)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "range(10).exists(x, x > 8)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "{i: i * 2 | i in range(4)}.size()",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "xs.all(x, xs.exists(y, y > x))", // nested quantifiers
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "range(4).all(i, range(4).exists(j, j == i))",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "[x | x in xs, xs.exists(y, y > x)]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[[x] | x in xs]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "[k | k in m, k == \"s\"]",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "has(input.a.b) ? (has(input.a.c) ? 1 : 2) : 3",
        ctx: "rich",
        input: Some(input_value),
    },
    // --- conversions / other builtins ---
    Case {
        expr: "int(3.9)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "double(4)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "string(42)",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "bool(\"1\")",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "int(\"7\")",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "int(\"7x\")",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "type(1) == \"int\"",
        ctx: "empty",
        input: None,
    },
    Case {
        expr: "type(xs) == \"list<int\"",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "merge(m, {\"z\": 9}).z",
        ctx: "rich",
        input: None,
    },
    Case {
        expr: "list([1, 2]) + list([3])",
        ctx: "empty",
        input: None,
    },
];
fn get_context(ctx: &str) -> HashMap<String, Value> {
    match ctx {
        "rich" => rich_ctx(),
        _ => empty_ctx(),
    }
}

fn both_error<E: core::fmt::Debug>(a: &Result<Value, E>, b: &Result<Value, E>) -> bool {
    a.is_err() && b.is_err()
}

/// Run one case through both evaluators and require identical outcomes
/// (same value, or both errors).
fn run_case(case: &Case) -> Result<(), String> {
    let prog = compile_cel(case.expr).map_err(|e| format!("compile({case:?}): {e}"))?;
    let ctx = get_context(case.ctx);
    let input = match case.input {
        Some(f) => f(),
        None => Value::Null,
    };

    let rego = prog.evaluate(ctx.clone(), input.clone());
    let fast = prog.evaluate_fast(ctx, input);

    match (&rego, &fast) {
        (Ok(a), Ok(b)) if a == b => Ok(()),
        (a, b) if both_error(a, b) => Ok(()),
        (a, b) => Err(format!(
            "mismatch for {:?} (ctx={:?}): rego={a:?} fast={b:?}",
            case.expr, case.ctx
        )),
    }
}

#[test]
fn cel_fast_differential_corpus() {
    let mut failures: Vec<String> = Vec::new();
    for case in CASES {
        if let Err(e) = run_case(case) {
            failures.push(e);
        }
    }
    assert!(
        failures.is_empty(),
        "fast evaluator diverged from RVM on {} case(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn cel_fast_differential_all_contexts() {
    // Every expression must agree with the RVM in BOTH an empty context (all
    // variables Undefined) and the rich context.
    let mut failures: Vec<String> = Vec::new();
    for ctx_name in ["empty", "rich"] {
        for case in CASES {
            if let Err(e) = run_case(&Case {
                expr: case.expr,
                ctx: ctx_name,
                input: case.input,
            }) {
                failures.push(e);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "fast evaluator diverged across contexts on {} case(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
