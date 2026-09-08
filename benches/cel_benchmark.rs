// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL (Common Expression Language) benchmarks covering the CEL frontend
//! and the RVM execution of compiled CEL programs.
//!
//! | Group            | What it measures                                              |
//! |------------------|---------------------------------------------------------------|
//! | `compilation`    | `compile_cel`: parse + compile source → RVM `Program`         |
//! | `cold`           | Public API `CelProgram::evaluate`: new VM per iteration       |
//! | `hot`            | VM reused; per-iteration `set_context` + `set_input` + exec   |
//! | `serialization`  | `Program` binary serialize / deserialize + size stats table   |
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
// Cold evaluation — public API, new VM per iteration
// ---------------------------------------------------------------------------

fn bench_cold(c: &mut Criterion) {
    let programs = compile_all();
    let context = build_context();
    let mut group = c.benchmark_group("cold");
    for (name, program) in &programs {
        group.bench_function(BenchmarkId::new("evaluate", name), |b| {
            b.iter(|| {
                black_box(
                    program
                        .evaluate(black_box(context.clone()), black_box(Value::Null))
                        .unwrap(),
                )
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

criterion_group!(
    cel_benches,
    bench_compilation,
    bench_cold,
    bench_hot,
    bench_serialization,
);

criterion_main!(cel_benches);
