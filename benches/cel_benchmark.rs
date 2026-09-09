// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL (Common Expression Language) benchmarks covering the CEL frontend
//! and the RVM execution of compiled CEL programs.
//!
//! | Group                    | What it measures                                       |
//! |--------------------------|--------------------------------------------------------|
//! | `compilation`            | `compile_cel`: parse + compile source → RVM `Program`  |
//! | `cold/{case}`            | Cold RVM: new RegoVM + load + set + execute per iter   |
//! | `hot/{case}`             | Hot RVM: VM reused, set + execute per iter             |
//! | `cold_fast/{case}`       | Cold fast: new fast evaluator + set + evaluate per iter|
//! | `hot_fast/{case}`        | Hot fast: fast evaluator reused, set + evaluate per iter|
//! | `input/{case}`           | Cold RVM: resource access on `input` (new VM per iter) |
//! | `input_cold_fast/{case}` | Cold fast: `input` access (new evaluator per iter)     |
//! | `input_fast/{case}`      | Hot fast: `input` access (evaluator reused)            |
//! | `serialization`          | `Program` binary serialize / deserialize + size stats  |
//!
//! The timed path drives the executors directly (`RegoVM` / fast evaluator)
//! with pre-built `Value`s — the same shape as `benches/rvm_benchmark.rs` —
//! so the public `CelProgram::evaluate` wrapper (map→object conversion,
//! error mapping) is excluded from the measured cost. Per-iteration inputs
//! are pre-built values (Rc-bump rebind via `set_input`); document parsing
//! (`Value::from_json_str`) is caller-side data preparation and is
//! deliberately out of scope — this benchmark measures the engine/evaluator,
//! not end-to-end request latency.
//!
//! Expressions are fixed, named CEL snippets drawn from the spec corpus
//! families (arithmetic, strings, comprehensions, quantifiers, maps,
//! nested field selection).
//!
//! # Running subsets
//!
//! ```sh
//! cargo bench --features cel-full --bench cel_benchmark             # everything
//! cargo bench --features cel-full --bench cel_benchmark -- cold     # all cold eval
//! cargo bench --features cel-full --bench cel_benchmark -- compil   # compilation only
//! cargo bench --features cel-full --bench cel_benchmark -- compreh  # one expression
//! ```

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use regorus::cel::{compile_cel, CelProgram};
use regorus::rvm::program::Program;
use regorus::rvm::vm::RegoVM;
use regorus::value::Object;
use regorus::{Rc, Value};
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;

/// Named benchmark expressions. `expr` is compiled once per group; the
/// shared context supplies every variable any of them references.
const BENCH_EXPRESSIONS: &[(&str, &str)] = &[
    (
        "var_load",
        "x1",
    ),
    (
        "var_add",
        "x1 + x2",
    ),
    (
        "arithmetic",
        "x1 + x2 * 2 - x3 / x4 + 10 % 7",
    ),
    (
        "string_ops",
        "s.startsWith(\"cel\") && s.contains(\"-\") && s.size() > 3",
    ),
    (
        "string_concat",
        "concat(s, \"-\", s, \"-\", s, \"-\", s)",
    ),
    (
        "comprehension",
        "[x | x in range(1024), x % 2 == 0]",
    ),
    (
        "quantifier",
        "range(1024).all(x, x % 2 >= 0) && range(1024).exists(x, x > 900)",
    ),
    (
        "map_ops",
        "{i: i * 2 | i in range(256)}.size() + get(m, \"k\")",
    ),
    (
        "nested_fields",
        "p.q.r + t.u.v.w + (\"k\" in m ? 1 : 0)",
    ),
    (
        "large_literal",
        "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32] + range(256)",
    ),
];

/// The shared context for every expression (see `BENCH_EXPRESSIONS`).
fn build_context() -> HashMap<String, Value> {
    fn obj(pairs: &[(&str, Value)]) -> Value {
        let mut m: BTreeMap<Value, Value> = BTreeMap::new();
        for (k, v) in pairs {
            m.insert(Value::String(k.to_string().into()), v.clone());
        }
        Value::Object(Rc::new(Object::from(m)))
    }
    let mut c: HashMap<String, Value> = HashMap::new();
    c.insert("x1".into(), 10.into());
    c.insert("x2".into(), 3.into());
    c.insert("x3".into(), 8.into());
    c.insert("x4".into(), 2.into());
    c.insert("s".into(), "cel-bench".into());
    c.insert("m".into(), obj(&[("k", 42.into())]));
    c.insert("p".into(), obj(&[("q", obj(&[("r", 10.into())]))]));
    c.insert(
        "t".into(),
        obj(&[("u", obj(&[("v", obj(&[("w", 20.into())]))]))]),
    );
    c
}

/// Context as a VM context value (object keyed by variable name).
fn context_value(context: &HashMap<String, Value>) -> Value {
    let m: BTreeMap<Value, Value> = context
        .iter()
        .map(|(k, v)| (Value::String(k.clone().into()), v.clone()))
        .collect();
    Value::Object(Rc::new(Object::from(m)))
}

/// Pre-compile every expression once (compilation is measured separately).
fn compile_all() -> Vec<(&'static str, CelProgram)> {
    BENCH_EXPRESSIONS
        .iter()
        .map(|(name, expr)| (*name, compile_cel(expr).unwrap()))
        .collect()
}

// ---------------------------------------------------------------------------
// Compilation — parse + compile source → RVM Program
// ---------------------------------------------------------------------------

fn bench_compilation(c: &mut Criterion) {
    let mut group = c.benchmark_group("compilation");
    for (name, expr) in BENCH_EXPRESSIONS {
        group.bench_with_input(BenchmarkId::new("cel_to_rvm", name), expr, |b, expr| {
            b.iter(|| black_box(compile_cel(black_box(expr)).unwrap()));
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Cold evaluation — direct RVM, new VM per iteration
//
// Same shape as `benches/rvm_benchmark.rs` cold: a fresh `RegoVM` per
// iteration drives the compiled program; the pre-built context value is
// re-bound per iteration (Rc bump).
// ---------------------------------------------------------------------------

fn bench_cold(c: &mut Criterion) {
    let programs = compile_all();
    let context = build_context();
    let context_value = context_value(&context);
    let mut group = c.benchmark_group("cold");
    for (name, program) in &programs {
        let entry_point_pc = program
            .program
            .get_entry_point("main")
            .expect("main entry point");
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| {
                let mut vm = RegoVM::new();
                vm.load_program(black_box(program.program.clone()));
                vm.set_strict_builtin_errors(false);
                vm.set_context(black_box(context_value.clone()));
                vm.set_input(black_box(Value::Null));
                black_box(vm.execute_entry_point_at(entry_point_pc).unwrap())
            })
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Hot evaluation — VM reused across iterations
//
// The VM is created once with the loaded program; a warm-up execution fills
// the register window pool. Each iteration only rebinds context + input.
// ---------------------------------------------------------------------------

fn bench_hot(c: &mut Criterion) {
    let programs = compile_all();
    let context_value = context_value(&build_context());
    let mut group = c.benchmark_group("hot");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            let mut vm = RegoVM::new();
            vm.load_program(black_box(program.program.clone()));
            vm.set_strict_builtin_errors(false);
            // Entry-point PC resolved once (mirrors the public API's cached
            // entry point — no per-iteration name lookup).
            let entry_point_pc = program
                .program
                .get_entry_point("main")
                .expect("main entry point");
            // Warm up: fill register window pools.
            vm.set_context(context_value.clone());
            vm.set_input(Value::Null);
            vm.execute_entry_point_at(entry_point_pc)
                .expect("warm-up failed");

            b.iter(|| {
                vm.set_context(black_box(context_value.clone()));
                vm.set_input(black_box(Value::Null));
                black_box(vm.execute_entry_point_at(entry_point_pc).unwrap())
            })
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Cold evaluation, fast path — direct fast evaluator, new evaluator per
// iteration (mirrors `bench_cold`'s shape)
// ---------------------------------------------------------------------------

fn bench_cold_fast(c: &mut Criterion) {
    let programs = compile_all();
    let context = build_context();
    let context_value = context_value(&context);
    let mut group = c.benchmark_group("cold_fast");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| {
                let mut ev = program.fast_evaluator();
                ev.set_context_value(black_box(context_value.clone()));
                ev.set_input(black_box(Value::Null));
                black_box(ev.evaluate().unwrap())
            })
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Hot evaluation, fast path — evaluator reused across iterations
//
// Mirrors `bench_hot`: the evaluator is created once; each iteration only
// rebinds context + input (the fast evaluator's per-evaluation reset is
// bounded stack clears, so this is the representative hot-path shape).
// ---------------------------------------------------------------------------

fn bench_hot_fast(c: &mut Criterion) {
    let programs = compile_all();
    let context_value = context_value(&build_context());
    let mut group = c.benchmark_group("hot_fast");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            let mut ev = program.fast_evaluator();
            // Warm-up run (fills the registers; no pools to warm in the
            // fast evaluator).
            ev.set_context_value(context_value.clone());
            ev.set_input(Value::Null);
            ev.evaluate().expect("warm-up failed");

            b.iter(|| {
                // `Rc`-bumped context (same object pointer): matches the
                // `hot` group's per-iteration rebind cost.
                ev.set_context_value(black_box(context_value.clone()));
                ev.set_input(black_box(Value::Null));
                black_box(ev.evaluate().unwrap())
            })
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Serialization — binary roundtrip + size stats
// ---------------------------------------------------------------------------

fn bench_serialization(c: &mut Criterion) {
    let programs = compile_all();

    eprintln!();
    eprintln!(
        "{:<16} {:>8} {:>8} {:>10}",
        "expression", "instrs", "lits", "bytes"
    );
    eprintln!("{}", "-".repeat(48));

    let mut group = c.benchmark_group("serialization");
    for (name, program) in &programs {
        let serialized = program
            .program
            .serialize_binary()
            .expect("serialize failed");
        eprintln!(
            "{:<16} {:>8} {:>8} {:>10}",
            name,
            program.program.instructions.len(),
            program.program.literals.len(),
            serialized.len()
        );
        let byte_len = serialized.len() as u64;

        group.throughput(Throughput::Bytes(byte_len));
        group.bench_function(BenchmarkId::new("serialize", name), |b| {
            b.iter(|| black_box(program.program.serialize_binary().unwrap()))
        });

        group.throughput(Throughput::Bytes(byte_len));
        group.bench_function(BenchmarkId::new("deserialize", name), |b| {
            b.iter(|| black_box(Program::deserialize_binary(black_box(&serialized)).unwrap()))
        });
    }
    group.finish();
}

// ---------------------------------------------------------------------------
// Input resource access — policies evaluate `input.*` (LoadInput +
// ChainedIndex over the input value), which the context-variable cases
// never touch.
// ---------------------------------------------------------------------------

const INPUT_EXPRESSIONS: &[(&str, &str)] = &[
    ("input_load", "input.a"),
    ("input_deep", "input.a.b.c.d.e"),
    ("input_mixed", "input.a.b.c.d.e + input.d.e.size() > 1"),
];

/// The shared input resource: a 5-level nested object plus a list field.
fn input_value() -> Value {
    let deep: Object = [(
        Value::from("c"),
        Value::Object(Rc::new(
            [
                (
                    Value::from("d"),
                    Value::Object(Rc::new(
                        [(Value::from("e"), Value::from(5))].into_iter().collect(),
                    )),
                ),
                (Value::from("f"), Value::from(6)),
            ]
            .into_iter()
            .collect(),
        )),
    )]
    .into_iter()
    .collect();
    let b_obj: Object = [(Value::from("b"), Value::Object(Rc::new(deep)))]
        .into_iter()
        .collect();
    let list: Object = [(
        Value::from("e"),
        Value::Array(Rc::new(vec![Value::from(1), Value::from(2)].into())),
    )]
    .into_iter()
    .collect();
    let obj: Object = [
        (Value::from("a"), Value::Object(Rc::new(b_obj))),
        (Value::from("d"), Value::Object(Rc::new(list))),
    ]
    .into_iter()
    .collect();
    Value::Object(Rc::new(obj))
}

fn bench_input(c: &mut Criterion) {
    let programs: Vec<(&str, CelProgram)> = INPUT_EXPRESSIONS
        .iter()
        .map(|(n, e)| (*n, compile_cel(e).unwrap()))
        .collect();
    let input = input_value();
    let empty_obj = Value::Object(Rc::new(Object::from(BTreeMap::<Value, Value>::new())));

    // Cold: direct RVM, new VM per iteration; the input value is re-bound
    // per iteration (Rc bump) exactly like a real request-scoped evaluation.
    let mut group = c.benchmark_group("input");
    for (name, program) in &programs {
        let entry_point_pc = program
            .program
            .get_entry_point("main")
            .expect("main entry point");
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| {
                let mut vm = RegoVM::new();
                vm.load_program(black_box(program.program.clone()));
                vm.set_strict_builtin_errors(false);
                vm.set_context(black_box(empty_obj.clone()));
                vm.set_input(black_box(input.clone()));
                black_box(vm.execute_entry_point_at(entry_point_pc).unwrap())
            })
        });
    }
    group.finish();

    // Cold fast: direct fast evaluator per iteration — fresh evaluator
    // (program clone + builtin pre-resolution) like a cold RVM call, but
    // the tight dispatch loop.
    let mut group = c.benchmark_group("input_cold_fast");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| {
                let mut ev = program.fast_evaluator();
                ev.set_context_value(black_box(empty_obj.clone()));
                ev.set_input(black_box(input.clone()));
                black_box(ev.evaluate().unwrap())
            })
        });
    }
    group.finish();

    // Hot: reusable fast evaluator; the input value is re-bound per iteration
    // (Rc bump), matching the request-scoped hot shape.
    let mut group = c.benchmark_group("input_fast");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            let mut ev = program.fast_evaluator();
            ev.set_context_value(empty_obj.clone());
            ev.set_input(input.clone());
            ev.evaluate().expect("warm-up failed");

            b.iter(|| {
                ev.set_input(black_box(input.clone()));
                black_box(ev.evaluate().unwrap())
            })
        });
    }
    group.finish();
}

criterion_group!(
    cel_benches,
    bench_compilation,
    bench_cold,
    bench_hot,
    bench_cold_fast,
    bench_hot_fast,
    bench_input,
    bench_serialization,
);

criterion_main!(cel_benches);
