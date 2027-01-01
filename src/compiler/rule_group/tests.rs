// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Differential tests: RVM with rule grouping vs RVM without vs interpreter.

extern crate std;

use super::{rewrite, PREFIX};
use crate::ast::Ref;
use crate::languages::rego::compiler::Compiler;
use crate::lexer::Source;
use crate::parser::Parser;
use crate::rvm::program::Program;
use crate::rvm::vm::{ExecutionMode, RegoVM};
use crate::{Engine, Rc, Value};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::sync::Arc;
#[cfg(feature = "bench-rule-group-lower")]
use alloc::vec;
use alloc::vec::Vec;

const ENTRY: &str = "data.t.allow";

struct Compiled {
    program: Arc<Program>,
    report: Vec<String>,
}

/// Policies starting with this line are loaded by a Rego v0 engine.
const V0: &str = "# rego-v0\n";

fn new_engine(policies: &[(&str, &str)]) -> Engine {
    let mut engine = Engine::new();
    engine.set_rego_v0(policies.iter().any(|(_, p)| p.starts_with(V0)));
    engine
}

/// Decision plans may use fewer instructions for ungrouped rules than grouping
/// does, so the grouping tests measure programs without them, and compare each
/// with the same program [`with_decision_plans`].
#[cfg(feature = "bench-fold-inline")]
fn without_decision_plans(program: Arc<Program>) -> Arc<Program> {
    let mut program = (*program).clone();
    program.derived.decision_plans.clear();
    Arc::new(program)
}

#[cfg(not(feature = "bench-fold-inline"))]
const fn without_decision_plans(program: Arc<Program>) -> Arc<Program> {
    program
}

#[cfg(feature = "bench-rule-group-lower")]
fn with_decision_plans(program: &Program) -> Arc<Program> {
    let mut program = program.clone();
    program.initialize_derived_plans();
    Arc::new(program)
}

fn compile(policy: &str, group: bool) -> Compiled {
    compile_modules(&[("t.rego", policy)], group)
}

fn compile_modules(policies: &[(&str, &str)], group: bool) -> Compiled {
    let mut engine = new_engine(policies);
    for &(name, policy) in policies {
        engine
            .add_policy(name.to_string(), policy.to_string())
            .unwrap();
    }
    engine.set_rule_grouping(group);
    let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
    #[cfg(feature = "bench-rule-group-lower")]
    if group {
        let (program, report) = Compiler::compile_lowered_with_report(&compiled, &[ENTRY], &[]);
        assert!(
            !report.iter().any(|l| l.contains("fall")),
            "lowering fell back: {report:#?}"
        );
        return Compiled {
            program: without_decision_plans(program.unwrap()),
            report,
        };
    }
    let report = engine.rule_grouping_report().to_vec();
    let program = Compiler::compile_from_policy(&compiled, &[ENTRY]).unwrap();
    Compiled {
        program: without_decision_plans(program),
        report,
    }
}

const LOWER: bool = cfg!(feature = "bench-rule-group-lower");

fn is_grouped(report: &[String]) -> bool {
    report
        .iter()
        .any(|l| l.contains(": grouped ") || l.contains(": lowered "))
}

/// Number of `CallRule` instructions (the entry point has one).
#[cfg(feature = "bench-rule-group-lower")]
fn call_rules(program: &Program) -> usize {
    program
        .instructions
        .iter()
        .filter(|i| matches!(i, crate::rvm::Instruction::CallRule { .. }))
        .count()
}

/// Results of both execution modes.
fn run_modes(
    program: &Arc<Program>,
    data: &Value,
    input: &Value,
    strict: bool,
) -> [Result<Value, String>; 2] {
    [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable].map(|mode| {
        let mut vm = RegoVM::new();
        vm.set_strict_builtin_errors(strict);
        vm.load_program(program.clone());
        vm.set_data(data.clone()).unwrap();
        vm.set_input(input.clone());
        vm.set_execution_mode(mode);
        kind(vm.execute().map_err(|e| e.to_string()))
    })
}

fn run(program: &Arc<Program>, data: &Value, input: &Value, strict: bool) -> Result<Value, String> {
    let mut results = Vec::new();
    for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
        let mut vm = RegoVM::new();
        vm.set_strict_builtin_errors(strict);
        vm.load_program(program.clone());
        vm.set_data(data.clone()).unwrap();
        vm.set_input(input.clone());
        vm.set_execution_mode(mode);
        results.push(vm.execute().map_err(|e| e.to_string()));
    }
    let second = results.pop().unwrap();
    let first = results.pop().unwrap();
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "execution modes disagree: {first:?} {second:?} input={input}"
    );
    if let (Ok(a), Ok(b)) = (&first, &second) {
        assert_eq!(a, b, "execution modes disagree");
    }
    first
}

/// Instructions `program` needs to succeed (the smallest instruction limit
/// that is not exceeded), or `None` when it fails with another error.
#[cfg(feature = "bench-rule-group-lower")]
fn cost(program: &Arc<Program>, data: &Value, input: &Value, mode: ExecutionMode) -> Option<usize> {
    let run_with = |limit: usize| {
        let mut vm = RegoVM::new();
        vm.set_max_instructions(limit);
        vm.load_program(program.clone());
        vm.set_data(data.clone()).unwrap();
        vm.set_input(input.clone());
        vm.set_execution_mode(mode);
        vm.execute()
    };
    run_with(1_000_000).ok()?;
    let (mut lo, mut hi) = (0_usize, 1_000_000_usize);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if matches!(
            run_with(mid),
            Err(crate::rvm::vm::VmError::InstructionLimitExceeded { .. })
        ) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Some(lo)
}

#[cfg(feature = "bench-rule-group-lower")]
fn run_limited(
    program: &Arc<Program>,
    data: &Value,
    input: &Value,
    mode: ExecutionMode,
    limit: usize,
) -> Result<Value, crate::rvm::vm::VmError> {
    let mut vm = RegoVM::new();
    vm.set_max_instructions(limit);
    vm.load_program(program.clone());
    vm.set_data(data.clone()).unwrap();
    vm.set_input(input.clone());
    vm.set_execution_mode(mode);
    vm.execute()
}

/// For one instruction limit: decision plans give the same result when the
/// original instructions succeed, and otherwise fail with the same kind of
/// error. Where the original exceeds the limit, they can also get further (they
/// need fewer instructions), to the outcome it has with a higher limit.
#[cfg(feature = "bench-rule-group-lower")]
fn assert_plans_agree(
    original: &Arc<Program>,
    planned: &Arc<Program>,
    data: &Value,
    input: &Value,
    mode: ExecutionMode,
    limit: usize,
) {
    use crate::rvm::vm::VmError;
    let a = run_limited(original, data, input, mode, limit);
    let b = run_limited(planned, data, input, mode, limit);
    let agree = match (&a, &b) {
        (Ok(x), Ok(y)) => x == y,
        (Err(x), Err(y)) => core::mem::discriminant(x) == core::mem::discriminant(y),
        (Err(VmError::InstructionLimitExceeded { .. }), later) => {
            *later == run_limited(original, data, input, mode, 1_000_000)
        }
        _ => false,
    };
    assert!(
        agree,
        "decision plans changed the result: limit={limit} {mode:?} input={input} data={data}\noff={a:?}\non={b:?}"
    );
}

fn interp(policy: &str, data: &Value, input: &Value) -> Result<Value, String> {
    let mut engine = new_engine(&[("t.rego", policy)]);
    engine
        .add_policy("t.rego".to_string(), policy.to_string())
        .unwrap();
    engine.add_data(data.clone()).unwrap();
    engine.set_input(input.clone());
    engine
        .eval_rule(ENTRY.to_string())
        .map_err(|e| e.to_string())
}

/// Deterministic pseudo-random generator (no external crates).
struct Lcg(u64);

impl Lcg {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
}

/// Build inputs from `(path, candidate JSON values)`; `"MISSING"` omits the field.
fn gen_inputs(fields: &[(&str, &[&str])], n: usize, seed: u64) -> Vec<Value> {
    let mut rng = Lcg(seed);
    let mut out = Vec::new();
    for _ in 0..n {
        let mut input = Value::new_object();
        for &(path, values) in fields {
            let v = values[rng.pick(values.len())];
            if v == "MISSING" {
                continue;
            }
            set_path(&mut input, path, Value::from_json_str(v).unwrap());
        }
        out.push(input);
    }
    out
}

fn set_path(target: &mut Value, path: &str, leaf: Value) {
    let mut cur = target;
    let parts: Vec<&str> = path.split('.').collect();
    for (i, p) in parts.iter().enumerate() {
        let obj = cur.as_object_mut().unwrap();
        let key = Value::from(*p);
        if i + 1 == parts.len() {
            obj.insert(key, leaf);
            return;
        }
        if obj.get(&key).is_none() {
            obj.insert(key.clone(), Value::new_object());
        }
        cur = obj.get_mut(&key).unwrap();
    }
}

#[derive(Default)]
struct Stats {
    checked: usize,
    true_results: usize,
    errors: usize,
}

/// An error without its position, which differs between the programs.
fn kind(result: Result<Value, String>) -> Result<Value, String> {
    result.map_err(|e| {
        let end = e
            .find(" (pc=")
            .or_else(|| e.find(" at pc"))
            .unwrap_or(e.len());
        e.get(..end).unwrap_or_default().to_string()
    })
}

/// `program` after a JSON and after a binary round trip.
fn round_trips(program: &Program) -> [Arc<Program>; 2] {
    use crate::rvm::program::DeserializationResult;
    let json = Program::deserialize_json(&program.serialize_json().unwrap()).unwrap();
    let bytes = program.serialize_binary().unwrap();
    let DeserializationResult::Complete(binary) = Program::deserialize_binary(&bytes).unwrap()
    else {
        panic!("incomplete program");
    };
    [Arc::new(json), Arc::new(binary)]
}

/// Compare grouping on vs off (and the interpreter) on all `datas x inputs`.
fn differential(policy: &str, datas: &[Value], inputs: &[Value], expect_grouped: bool) -> Stats {
    differential_opt(policy, datas, inputs, Some(expect_grouped))
}

/// [`differential`] without (`None`) or with an expectation on grouping.
fn differential_opt(
    policy: &str,
    datas: &[Value],
    inputs: &[Value],
    expect_grouped: Option<bool>,
) -> Stats {
    let off = compile(policy, false);
    let on = compile(policy, true);
    assert!(off.report.is_empty());
    assert!(
        !on.report.iter().any(|l| l.contains("fallback")),
        "rewrite fell back: {:#?}",
        on.report
    );
    assert_eq!(
        is_grouped(&on.report),
        expect_grouped.unwrap_or(is_grouped(&on.report)),
        "unexpected grouping report: {:#?}",
        on.report
    );
    let mut stats = Stats::default();
    #[cfg(feature = "bench-rule-group-lower")]
    let planned = [&off.program, &on.program].map(|program| with_decision_plans(program));
    // Lowering never needs more instructions than the original program (the
    // text rewrite calls helper functions, so it has no such guarantee).
    #[cfg(feature = "bench-rule-group-lower")]
    for data in datas.iter() {
        for input in inputs.iter() {
            for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                let Some(c_off) = cost(&off.program, data, input, mode) else {
                    continue;
                };
                let c_on = cost(&on.program, data, input, mode).unwrap_or(usize::MAX);
                for (planned, (original, cost)) in planned
                    .iter()
                    .zip([(&off.program, c_off), (&on.program, c_on)])
                {
                    assert_eq!(
                        run_limited(planned, data, input, mode, cost),
                        run_limited(original, data, input, mode, cost),
                        "decision plans need more than {cost} instructions ({mode:?})\ninput={input}\ndata={data}"
                    );
                }
                assert!(
                    c_on <= c_off,
                    "grouped program needs {c_on} instructions, original {c_off} ({mode:?})\ninput={input}\ndata={data}\n{:#?}",
                    on.report
                );
            }
        }
    }
    let (off_loaded, on_loaded) = (round_trips(&off.program), round_trips(&on.program));
    for data in datas {
        for input in inputs {
            for strict in [false, true] {
                // Results and error kinds are the same in both modes.
                let a = run_modes(&off.program, data, input, strict);
                let b = run_modes(&on.program, data, input, strict);
                assert_eq!(
                    a, b,
                    "grouping changed the result (strict={strict})\ninput={input}\ndata={data}"
                );
                stats.checked += 1;
                match a[0] {
                    Ok(ref v) => stats.true_results += usize::from(*v == Value::from(true)),
                    Err(_) => stats.errors += 1,
                }
                for (format, (off, on)) in ["json", "binary"]
                    .iter()
                    .zip(off_loaded.iter().zip(&on_loaded))
                {
                    // Loaded programs have decision plans.
                    for program in [off, on] {
                        let original = without_decision_plans(program.clone());
                        assert_eq!(
                            run_modes(program, data, input, strict),
                            run_modes(&original, data, input, strict),
                            "decision plans changed the result after a {format} round trip (strict={strict})\ninput={input}\ndata={data}"
                        );
                    }
                    assert_eq!(
                        run_modes(off, data, input, strict),
                        run_modes(on, data, input, strict),
                        "grouping changed the result after a {format} round trip (strict={strict})\ninput={input}\ndata={data}"
                    );
                }
            }
        }
    }
    stats
}

fn parse(policy: &str) -> Ref<crate::ast::Module> {
    let source = Source::from_contents("t.rego".to_string(), policy.to_string()).unwrap();
    Ref::new(Parser::new(&source).unwrap().parse().unwrap())
}

/// Assert that `rewrite` leaves the module unchanged and reports `reason`.
fn assert_bails(policy: &str, reason: &str) {
    let out = rewrite(&[parse(policy)]);
    assert!(
        out.modules.is_empty(),
        "module was rewritten: {:#?}",
        out.modules
    );
    assert!(
        out.report.iter().any(|l| l.contains(reason)),
        "missing reason `{reason}` in {:#?}",
        out.report
    );
}

fn rewritten(policy: &str) -> String {
    let out = rewrite(&[parse(policy)]);
    let (_, text) = out.modules.into_iter().next().expect("module rewritten");
    // The generated text must parse on its own.
    let _ = parse(&text);
    text
}

fn empty_data() -> Vec<Value> {
    alloc::vec![Value::new_object()]
}

// ---------------------------------------------------------------- P1 Form A

const ACL: &str = r#"package t
import rego.v1
default allow := false
allow if input.p == "u0"
allow if input.p == `u1`
allow if input.p == 1
allow if input.p == "u\"3"
allow if input.p == 2.0
allow if input.q == "other"
"#;

#[test]
fn p1_in_place_set() {
    let text = rewritten(ACL);
    assert!(text.contains("input.p in {"), "{text}");
    // The non-matching definition is left untouched.
    assert!(text.contains(r#"allow if input.q == "other""#), "{text}");
    let inputs = gen_inputs(
        &[
            (
                "p",
                &[
                    r#""u0""#,
                    r#""u1""#,
                    r#""u\"3""#,
                    "1",
                    "1.0",
                    "2",
                    "2.0",
                    "3",
                    r#""x""#,
                    "null",
                    "true",
                    "[1]",
                    r#"{"a":1}"#,
                    "MISSING",
                ],
            ),
            ("q", &[r#""other""#, "MISSING", "1"]),
        ],
        120,
        1,
    );
    let s = differential(ACL, &empty_data(), &inputs, true);
    assert!(s.true_results > 0 && s.true_results < s.checked);
}

// ------------------------------------------------------- P1 Form B + P3

/// Arithmetic before (`false`) or after the discriminator `input.c.n`.
fn large_context_policy(disc_first: bool) -> String {
    let mut p = String::from("package t\nimport rego.v1\ndefault allow := false\n");
    for k in 0..6 {
        let disc = format!("  input.c.n == \"{k}\"\n");
        let (first, last) = if disc_first {
            (disc.as_str(), "")
        } else {
            ("", disc.as_str())
        };
        p.push_str(&format!(
            "allow if {{\n  input.action == `Action::\"read\"`\n{first}  input.c.a + {k} < 100\n  input.c.s == \"v\"\n  \"t{t}\" in input.c.tags\n  input.c.b * 2 >= 0\n  input.c.m == \"{k}\"\n{last}}}\n",
            t = k % 3
        ));
    }
    p
}

#[test]
fn p1_table_with_p3_holes() {
    let policy = large_context_policy(true);
    let text = rewritten(&policy);
    assert!(
        text.contains("__rg_k := {") && text.contains("}[input.c.n]"),
        "{text}"
    );
    assert!(text.contains("input.c.a + __rg_k[1] < 100"), "{text}");
    assert!(text.contains("input.c.m == __rg_k[0]"), "{text}");
    // The lookup must not move before arithmetic, which may raise a fatal error.
    let late = large_context_policy(false);
    assert_bails(&late, "arithmetic");
    let inputs = gen_inputs(
        &[
            (
                "action",
                &[
                    r#""Action::\"read\"""#,
                    r#""Action::\"read\"""#,
                    r#""x""#,
                    "MISSING",
                ],
            ),
            (
                "c.n",
                &[
                    r#""1""#, r#""1""#, r#""1""#, r#""5""#, r#""6""#, "1", "MISSING",
                ],
            ),
            (
                "c.m",
                &[r#""1""#, r#""1""#, r#""1""#, r#""5""#, "1", "MISSING"],
            ),
            (
                "c.a",
                &[
                    "0",
                    "0",
                    "50",
                    "95",
                    "99",
                    "-3",
                    "1.5",
                    r#""x""#,
                    "MISSING",
                    "null",
                    "170141183460469231731687303715884105727",
                    "1e308",
                ],
            ),
            (
                "c.b",
                &["1", "1", "-1", "0", r#""x""#, "MISSING", "1e308", "1e308"],
            ),
            ("c.s", &[r#""v""#, r#""v""#, r#""v""#, "MISSING"]),
            (
                "c.tags",
                &[
                    r#"["t0","t1","t2"]"#,
                    r#"["t0","t1","t2"]"#,
                    r#"["t1"]"#,
                    "[]",
                    r#""t1""#,
                    "MISSING",
                ],
            ),
        ],
        600,
        2,
    );
    let s = differential(&policy, &empty_data(), &inputs, true);
    assert!(
        s.true_results > 0 && s.errors > 0,
        "no positive or overflow cases exercised"
    );
    let s = differential(&late, &empty_data(), &inputs, false);
    assert!(s.errors > 0);
}

// ------------------------------------------- P4 + P5, reflexive, probe keys

const GUARD: &str = r#"package t
import rego.v1
default allow := false
in_entity(a, b) if a == b
in_entity(a, b) if data.ancestors[a][b]
allow if {
	in_entity(input.p, "t0")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 0
}
allow if {
	in_entity(input.p, "t0")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 2
}
allow if {
	in_entity(input.p, "t1")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 1
}
allow if {
	in_entity(input.p, "t1")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 0
}
allow if {
	in_entity(input.p, "t2")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 3
}
allow if {
	in_entity(input.p, "t2")
	input.act == "view"
	data.entities[input.r].owner == input.p
	data.entities[input.r].level >= 0
}
"#;

fn ancestor_datas(principal_keys: &[&str], extra: usize) -> Vec<Value> {
    let entities = r#"{
        "d1": {"owner": "u1", "level": 0},
        "d2": {"owner": "u2", "level": 2},
        "d3": {"owner": "t1", "level": 1.0},
        "d4": {"owner": "u1", "level": "x"},
        "d5": {"owner": "u3"},
        "d6": {"owner": "u4", "level": 3}
    }"#;
    let mut big = String::new();
    for i in 0..extra {
        big.push_str(&format!(r#""z{i}": true, "#));
    }
    let keys = |v: &str| {
        principal_keys
            .iter()
            .map(|k| format!(r#""{k}": {v}"#))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let shapes = [
        format!(
            r#"{{"u1": {{{}}}, "u2": {{{big}{}}}, "u3": {{{}}}, "u4": {{{}}}}}"#,
            keys("true"),
            keys("true"),
            keys("false"),
            keys("null")
        ),
        format!(
            r#"{{"u1": {{{}}}, "u2": {{{}}}, "u3": [{}], "u4": "t1"}}"#,
            keys("0"),
            keys(r#""yes""#),
            principal_keys
                .iter()
                .map(|k| format!(r#""{k}""#))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        r#"{"u1": 5, "u2": null, "u3": {}, "u4": true}"#.to_string(),
        r#"[]"#.to_string(),
    ];
    let mut out = Vec::new();
    for anc in shapes {
        let mut data = Value::from_json_str(&format!(
            r#"{{"entities": {entities}, "ancestors": {anc}}}"#
        ))
        .unwrap();
        out.push(data.clone());
        // Sets cannot be written in JSON; add a variant with set-valued ancestors.
        let mut set = Value::new_set();
        for k in principal_keys {
            set.as_set_mut().unwrap().insert(Value::from(*k));
        }
        if let Ok(obj) = data.as_object_mut() {
            if let Some(Value::Object(_)) = obj.get(&Value::from("ancestors")) {
                set_path(&mut data, "ancestors.u1", set.clone());
                out.push(data);
            }
        }
    }
    out.push(Value::from_json_str(&format!(r#"{{"entities": {entities}}}"#)).unwrap());
    out
}

#[test]
fn p4_relation_with_p5_thresholds() {
    let text = rewritten(GUARD);
    assert!(
        text.contains("__rg_x in {"),
        "reflexive arm missing: {text}"
    );
    assert!(text.contains("data.ancestors[__rg_x][__rg_c]"), "{text}");
    assert!(text.contains("level >= 0"), "{text}");
    assert!(
        !text.contains(">= 1") && !text.contains(">= 2") && !text.contains(">= 3"),
        "P5 should keep the weakest threshold: {text}"
    );
    // A comparison that still varies per key would run inside the relation loop.
    let varying = GUARD.replacen(">= 0", ">= 4", 1);
    assert_bails(&varying, "inside a loop");
    let mut datas = ancestor_datas(&["t1"], 0);
    datas.extend(ancestor_datas(&["t0", "t2"], 3));
    let inputs = gen_inputs(
        &[
            (
                "p",
                &[
                    r#""u1""#, r#""u2""#, r#""u3""#, r#""u4""#, r#""t1""#, r#""t0""#, "1",
                    "MISSING",
                ],
            ),
            (
                "r",
                &[
                    r#""d1""#, r#""d2""#, r#""d3""#, r#""d4""#, r#""d5""#, r#""d6""#, r#""dx""#,
                    "MISSING",
                ],
            ),
            ("act", &[r#""view""#, r#""view""#, r#""edit""#]),
        ],
        150,
        3,
    );
    let s = differential(GUARD, &datas, &inputs, true);
    assert!(s.true_results > 0);
}

#[test]
fn cheap_conjuncts_run_before_relation_join() {
    // `input.act`/`input.kind`/`input.tag` move before the (non-erroring)
    // relation join; the comparison (which may raise in strict mode) and the
    // conjunct after it keep their places.
    let policy = GUARD
        .replace(
            "\tinput.act == \"view\"\n",
            "\tinput.act == \"view\"\n\tinput.kind in {\"Doc\", \"Img\"}\n\tinput.tag != \"x\"\n",
        )
        .replace("\n}", "\n\tinput.z == 1\n}");
    let out = rewrite(&[parse(&policy)]);
    assert!(
        out.report
            .iter()
            .any(|l| l.contains("4 cheap conjuncts moved")),
        "{:#?}",
        out.report
    );
    let text = rewritten(&policy);
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("`{needle}` in {text}"))
    };
    let call = at("__rg_allow");
    assert!(
        at("input.act ==") < call && at("input.tag !=") < call,
        "{text}"
    );
    assert!(
        at("level >= 0") > call && at("input.z == 1") > at("level >= 0"),
        "{text}"
    );

    let mut datas = ancestor_datas(&["t1"], 0);
    datas.extend(ancestor_datas(&["t0", "t2"], 3));
    let mut inputs = gen_inputs(
        &[
            (
                "p",
                &[r#""u1""#, r#""u1""#, r#""u2""#, r#""t1""#, "1", "MISSING"],
            ),
            (
                "r",
                &[
                    r#""d4""#, r#""d4""#, r#""d1""#, r#""d3""#, r#""dx""#, "MISSING",
                ],
            ),
            ("act", &[r#""view""#, r#""view""#, r#""edit""#, "MISSING"]),
            (
                "kind",
                &[r#""Doc""#, r#""Img""#, r#""doc""#, "[]", "MISSING"],
            ),
            ("tag", &[r#""y""#, r#""x""#, "null", "MISSING"]),
            ("z", &["1", "1.0", r#""1""#, "MISSING"]),
        ],
        80,
        21,
    );
    inputs.push(
        Value::from_json_str(
            r#"{"p": "u1", "r": "d1", "act": "view", "kind": "Doc", "tag": "y", "z": 1}"#,
        )
        .unwrap(),
    );
    let s = differential(&policy, &datas, &inputs, true);
    // Errors (strict mode) are compared too whenever either side raises one.
    assert!(s.true_results > 0);
}
// ------------------------------------ P4 count-bounded walk with row columns

fn hierarchy_policy(n: usize) -> String {
    let mut p = String::from(
        "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.ancestors[c][p]\n",
    );
    for i in 0..n {
        p.push_str(&format!(
            "allow if {{\n  input.action == \"read\"\n  within(input.p, \"p{}\")\n  within(input.r, \"f{}\")\n  owner := data.entities[input.r].owner\n  within(owner, \"g{i}\")\n}}\n",
            i % 3,
            i % 2
        ));
    }
    p
}

/// Ten owner groups with one more varying constant that is not a relation.
fn owner_policy() -> String {
    let mut p = String::from(
        "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.ancestors[c][p]\n",
    );
    for i in 0..10 {
        p.push_str(&format!(
            "allow if {{\n  input.action == \"read\"\n  owner := data.entities[input.r].owner\n  within(owner, \"g{i}\")\n  input.p == \"p{}\"\n}}\n",
            i % 3
        ));
    }
    p
}

#[test]
fn p4_count_bounded_with_columns() {
    // Relations as row columns would nest helper calls: text grouping leaves
    // them alone.
    assert_bails(&hierarchy_policy(10), "nest calls deeper");
    let policy = owner_policy();
    let text = rewritten(&policy);
    assert!(text.contains("count(__rg_a) <= 10"), "{text}");
    assert!(text.contains("count(__rg_a) > 10"), "{text}");
    assert!(
        text.contains("some __rg_row in {"),
        "reflexive arm missing: {text}"
    );
    let entities = r#"{"r0": {"owner": "o"}, "r1": {"owner": "g3"}, "r2": {"owner": 7}, "r3": {}}"#;
    let mut datas = Vec::new();
    for anc in [
        // owner with 10 and 11 ancestors (count bound boundary)
        r#"{"o": {"g0": true, "g1": true, "g2": true, "g3": true, "g4": true, "g5": true, "g6": true, "g7": true, "g8": true, "x9": true}, "u": {"p0": true, "p1": true}, "r0": {"f0": true}, "r1": {"f1": true}}"#,
        r#"{"o": {"g0": false, "g1": null, "g2": 0, "g3": true, "g4": true, "g5": true, "g6": true, "g7": true, "g8": true, "x9": true, "x10": true}, "u": {"p2": true}, "r0": {"f1": true}, "r1": {"f0": true}}"#,
        r#"{"o": {"g5": true}, "u": {"p0": false, "p2": true}, "r0": {"f0": true, "f1": true}}"#,
        r#"{"o": ["g5"], "u": "p0", "r0": 3}"#,
        r#"{"o": 5, "u": null}"#,
    ] {
        let data = Value::from_json_str(&format!(
            r#"{{"entities": {entities}, "ancestors": {anc}}}"#
        ))
        .unwrap();
        datas.push(data.clone());
        let mut with_set = data;
        let mut set = Value::new_set();
        for g in ["g2", "g9", "x"] {
            set.as_set_mut().unwrap().insert(Value::from(g));
        }
        set_path(&mut with_set, "ancestors.o", set);
        datas.push(with_set);
    }
    let inputs = gen_inputs(
        &[
            ("action", &[r#""read""#, r#""read""#, r#""write""#]),
            (
                "p",
                &[r#""u""#, r#""p0""#, r#""p1""#, r#""p2""#, "1", "MISSING"],
            ),
            (
                "r",
                &[
                    r#""r0""#, r#""r1""#, r#""r2""#, r#""r3""#, r#""f0""#, "MISSING",
                ],
            ),
        ],
        120,
        4,
    );
    let s = differential(&policy, &datas, &inputs, true);
    assert!(s.true_results > 0);
    let s = differential(&hierarchy_policy(10), &datas, &inputs, LOWER);
    assert!(s.true_results > 0);
}

// ------------------------------------------------- conflicts and defaults

#[test]
fn conflicts_between_values_are_preserved() {
    let mut p = String::from("package t\nimport rego.v1\n");
    for c in ["a", "b", "c", "d"] {
        p.push_str(&format!("allow := 1 if input.p == \"{c}\"\n"));
    }
    for c in ["d", "e", "f", "g"] {
        p.push_str(&format!("allow := 2 if input.p == \"{c}\"\n"));
    }
    let text = rewritten(&p);
    assert!(
        text.contains("allow := 1 if") && text.contains("allow := 2 if"),
        "{text}"
    );
    let inputs = gen_inputs(
        &[("p", &[r#""a""#, r#""d""#, r#""e""#, r#""z""#, "MISSING"])],
        30,
        5,
    );
    let s = differential(&p, &empty_data(), &inputs, true);
    // Both programs see the conflict on `d` identically (the RVM reports it
    // as undefined, the interpreter as an error).
    assert!(s.checked > 0);
    assert!(interp(
        &p,
        &Value::new_object(),
        &Value::from_json_str(r#"{"p":"d"}"#).unwrap()
    )
    .is_err());
}

#[test]
fn no_default_keeps_undefined() {
    let mut p = String::from("package t\nimport rego.v1\n");
    for c in 0..5 {
        p.push_str(&format!(
            "allow if {{ input.n == \"{c}\"; input.m > {c} }}\n"
        ));
    }
    let inputs = gen_inputs(
        &[
            (
                "n",
                &[r#""0""#, r#""1""#, r#""4""#, r#""9""#, "1", "MISSING"],
            ),
            ("m", &["0", "2", "10", r#""x""#, "MISSING"]),
        ],
        80,
        6,
    );
    differential(&p, &empty_data(), &inputs, true);
}

// ------------------------------------------------------------- bail-outs

#[test]
fn bail_outs_leave_module_unchanged() {
    let rows = |body: &str| {
        let mut p = String::from("package t\nimport rego.v1\ndefault allow := false\n");
        for c in ["a", "b", "c", "d"] {
            p.push_str(&format!("allow if {{ {} }}\n", body.replace("$", c)));
        }
        p
    };
    let cases = [
        (rows(r#"input.p == "$" with input.q as 1"#), "with"),
        (rows(r#"input.p == "$"; print("x")"#), "print"),
        (rows(r#"some x in input.xs; x == "$""#), "some"),
        (rows(r#"data.t.helper == "$""#), "may refer to rules"),
        (rows(r#"startswith(input.p, "$")"#), "not allowlisted"),
        (rows(r#"input.p == "$"; __rg_x := 1"#), PREFIX),
    ];
    for (policy, reason) in &cases {
        assert_bails(policy, reason);
        if *reason == "with" || *reason == "print" {
            continue; // not supported by the RVM
        }
        // and the engine falls back to the original program (lowering has no
        // reserved prefix)
        let inputs = gen_inputs(&[("p", &[r#""a""#, r#""z""#])], 4, 7);
        differential(policy, &empty_data(), &inputs, LOWER && *reason == PREFIX);
    }

    let mut few = String::from("package t\nimport rego.v1\n");
    for c in ["a", "b", "c"] {
        few.push_str(&format!("allow if input.p == \"{c}\"\n"));
    }
    let out = rewrite(&[parse(&few)]);
    assert!(out.modules.is_empty());

    let mut with_else = String::from("package t\nimport rego.v1\n");
    for c in ["a", "b", "c", "d"] {
        with_else.push_str(&format!(
            "allow := 1 if {{ input.p == \"{c}\" }} else := 2\n"
        ));
    }
    assert_bails(&with_else, "else");

    let partial = "package t\nimport rego.v1\nallow contains 1 if input.p == \"a\"\nallow contains 1 if input.p == \"b\"\nallow contains 1 if input.p == \"c\"\nallow contains 1 if input.p == \"d\"\n";
    assert!(rewrite(&[parse(partial)]).modules.is_empty());
}

// ------------------------------------------- lowering (bench-rule-group-lower)

#[cfg(feature = "bench-rule-group-lower")]
mod lowered {
    use super::*;

    fn lowered_differential(policy: &str, datas: &[Value], inputs: &[Value]) -> Stats {
        let on = compile(policy, true);
        assert_eq!(
            call_rules(&on.program),
            1,
            "a helper call remains: {:#?}",
            on.report
        );
        differential(policy, datas, inputs, true)
    }

    const GUARD_IDIOMATIC: &str = r#"package t
import rego.v1
default allow := false
in_entity(a, b) if a == b
in_entity(a, b) if data.ancestors[a][b]
grants := [
  {"team": "t0", "min": 0}, {"team": "t0", "min": 2}, {"team": "t1", "min": 1},
  {"team": "t1", "min": 0}, {"team": "t2", "min": 3}, {"team": "t2", "min": 0},
  {"team": "t3"}
]
allow if {
  input.act == "view"
  doc := data.entities[input.r]
  doc.owner == input.p
  some g in grants
  in_entity(input.p, g.team)
  doc.level >= g.min
}
"#;

    #[test]
    fn idiomatic_some_in_constant_rule() {
        let (_, report) = super::super::plan_lowering(&[parse(GUARD_IDIOMATIC)], &[]);
        assert!(
            report
                .iter()
                .any(|l| l.contains("expanded") && l.contains("P4")),
            "{report:#?}"
        );
        let mut datas = ancestor_datas(&["t1"], 0);
        datas.extend(ancestor_datas(&["t0", "t2", "t3"], 3));
        let inputs = gen_inputs(
            &[
                (
                    "p",
                    &[
                        r#""u1""#, r#""u2""#, r#""u3""#, r#""u4""#, r#""t1""#, r#""t0""#, "1",
                        "MISSING",
                    ],
                ),
                (
                    "r",
                    &[
                        r#""d1""#, r#""d2""#, r#""d3""#, r#""d4""#, r#""d5""#, r#""d6""#,
                        r#""dx""#, "MISSING",
                    ],
                ),
                ("act", &[r#""view""#, r#""view""#, r#""edit""#]),
            ],
            150,
            11,
        );
        let s = lowered_differential(GUARD_IDIOMATIC, &datas, &inputs);
        assert!(s.true_results > 0);
    }

    fn hierarchy_idiomatic(n: usize) -> String {
        let mut p = String::from(
            "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.ancestors[c][p]\ngrants := [\n",
        );
        for i in 0..n {
            p.push_str(&format!(
                "  {{\"group\": \"p{}\", \"folder\": \"f{}\", \"owner_group\": \"g{i}\"}},\n",
                i % 3,
                i % 2
            ));
        }
        p.push_str("]\nallow if {\n  input.action == \"read\"\n  owner := data.entities[input.r].owner\n  some grant in grants\n  within(input.p, grant.group)\n  within(input.r, grant.folder)\n  within(owner, grant.owner_group)\n}\n");
        p
    }

    #[test]
    fn idiomatic_relation_join_with_columns() {
        for n in [4, 10] {
            let policy = hierarchy_idiomatic(n);
            let entities =
                r#"{"r0": {"owner": "o"}, "r1": {"owner": "g3"}, "r2": {"owner": 7}, "r3": {}}"#;
            let mut datas = Vec::new();
            for anc in [
                r#"{"o": {"g0": true, "g1": true, "g2": true, "g3": true, "g4": true, "g5": true, "g6": true, "g7": true, "g8": true, "x9": true}, "u": {"p0": true, "p1": true}, "r0": {"f0": true}, "r1": {"f1": true}}"#,
                r#"{"o": {"g0": false, "g1": null, "g2": 0, "g3": true, "g4": true, "g5": true, "g6": true, "g7": true, "g8": true, "x9": true, "x10": true}, "u": {"p2": true}, "r0": {"f1": true}, "r1": {"f0": true}}"#,
                r#"{"o": {"g3": true}, "u": {"p0": false, "p2": true}, "r0": {"f0": true, "f1": true}}"#,
                r#"{"o": ["g3"], "u": "p0", "r0": 3}"#,
            ] {
                datas.push(
                    Value::from_json_str(&format!(
                        r#"{{"entities": {entities}, "ancestors": {anc}}}"#
                    ))
                    .unwrap(),
                );
            }
            let inputs = gen_inputs(
                &[
                    ("action", &[r#""read""#, r#""read""#, r#""write""#]),
                    (
                        "p",
                        &[r#""u""#, r#""p0""#, r#""p1""#, r#""p2""#, "1", "MISSING"],
                    ),
                    (
                        "r",
                        &[
                            r#""r0""#, r#""r1""#, r#""r2""#, r#""r3""#, r#""f0""#, "MISSING",
                        ],
                    ),
                ],
                120,
                12,
            );
            let s = lowered_differential(&policy, &datas, &inputs);
            assert!(s.true_results > 0, "n={n}");
        }
    }

    #[test]
    fn idiomatic_literal_collection_and_dedup() {
        let set_in = r#"package t
import rego.v1
default allow := false
allow if {
  some c in ["a", "b", 1, 2.0, "e"]
  input.p == c
  input.q > 0
}
"#;
        let inputs = gen_inputs(
            &[
                (
                    "p",
                    &[
                        r#""a""#, r#""e""#, "1", "1.0", "2", r#""z""#, "null", "MISSING",
                    ],
                ),
                ("q", &["1", "0", "MISSING"]),
            ],
            60,
            13,
        );
        lowered_differential(set_in, &empty_data(), &inputs);

        let dup = r#"package t
import rego.v1
default allow := false
allow if {
  input.a + 1 < 10
  input.b == "x"
  input.a + 1 < 10
  input.b == "x"
  y := input.a
  y > 0
}
"#;
        let modules = [parse(dup)];
        let (plans, report) = super::super::plan_lowering(&modules, &[]);
        assert_eq!(plans.len(), 1, "{report:#?}");
        assert_eq!(plans[0].items.len(), 4, "{report:#?}");
        let inputs = gen_inputs(
            &[
                ("a", &["1", "9", "-1", r#""x""#, "1e308", "MISSING"]),
                ("b", &[r#""x""#, r#""y""#, "MISSING"]),
            ],
            60,
            14,
        );
        differential(dup, &empty_data(), &inputs, true);
    }

    #[test]
    fn idiomatic_bail_outs() {
        let base = |coll_def: &str, body: &str| {
            format!(
                "package t\nimport rego.v1\ndefault allow := false\n{coll_def}\nallow if {{\n  some g in grants\n  {body}\n}}\n"
            )
        };
        let cases = [
            // Not a constant collection.
            ("grants := input.gs", "input.p == g.k", "not a constant"),
            // Defined twice (conflict / partial definitions).
            (
                "grants := [{\"k\": \"a\"}]\ngrants := [{\"k\": \"b\"}]",
                "input.p == g.k",
                "not a constant",
            ),
            // Loop variable used under `not`.
            (
                "grants := [{\"k\": \"a\"}, {\"k\": \"b\"}, {\"k\": \"c\"}, {\"k\": \"d\"}]",
                "not input.p == g.k",
                "under `not`",
            ),
            // Dynamic use of the loop variable.
            (
                "grants := [{\"k\": \"a\"}, {\"k\": \"b\"}, {\"k\": \"c\"}, {\"k\": \"d\"}]",
                "input.p == g[input.f]",
                "opaque",
            ),
        ];
        for (def, body, reason) in cases {
            let policy = base(def, body);
            let modules = [parse(&policy)];
            let (lowered, report) = super::super::plan_lowering(&modules, &[]);
            assert!(lowered.is_empty(), "{policy}\n{report:#?}");
            assert!(
                report.iter().any(|l| l.contains(reason)),
                "missing `{reason}`: {report:#?}"
            );
            if !policy.contains("grants := [{\"k\": \"b\"}]") {
                let inputs = gen_inputs(
                    &[
                        ("p", &[r#""a""#, r#""d""#, r#""z""#, "MISSING"]),
                        ("f", &[r#""k""#, "MISSING"]),
                        ("gs", &[r#"[{"k": "a"}]"#, "MISSING"]),
                    ],
                    20,
                    15,
                );
                differential(&policy, &empty_data(), &inputs, false);
            }
        }
    }
}

// ------------------------------------------- review regressions

fn parse_named(name: &str, policy: &str) -> Ref<crate::ast::Module> {
    let source = Source::from_contents(name.to_string(), policy.to_string()).unwrap();
    Ref::new(Parser::new(&source).unwrap().parse().unwrap())
}

fn interp_modules(policies: &[(&str, &str)], data: &Value, input: &Value) -> Result<Value, String> {
    let mut engine = new_engine(policies);
    for &(name, p) in policies {
        engine
            .add_policy(name.to_string(), p.to_string())
            .map_err(|e| e.to_string())?;
    }
    engine.add_data(data.clone()).map_err(|e| e.to_string())?;
    engine.set_input(input.clone());
    engine
        .eval_rule(ENTRY.to_string())
        .map_err(|e| e.to_string())
}

/// Bug 5: a discriminator that may raise must not be moved before guards.
#[test]
fn erroring_discriminator_is_not_moved_first() {
    for disc in ["input.n * 1e308 == {k}", "count(input.n) == {k}"] {
        let mut policy = String::from("package t\nimport rego.v1\ndefault allow := false\n");
        for k in 0..4 {
            let d = disc.replace("{k}", &k.to_string());
            policy.push_str(&format!(
                "allow if {{\n  input.ok == true\n  input.z == \"{}\"\n  {d}\n}}\n",
                k / 2
            ));
        }
        let inputs = gen_inputs(
            &[
                ("ok", &["true", "false", "MISSING"]),
                ("n", &["1e10", "0", "5", r#""ab""#, "[1, 2]", "MISSING"]),
                ("z", &[r#""0""#, r#""1""#, r#""2""#, r#""3""#, "MISSING"]),
            ],
            120,
            31,
        );
        differential_opt(&policy, &empty_data(), &inputs, None);
        let modules = [parse(&policy)];
        let out = rewrite(&modules);
        assert!(out.modules.is_empty(), "{:#?}", out.report);
    }
    // The exact repro.
    let off = compile(
        "package t\nimport rego.v1\ndefault allow := false\nallow if {\n  input.ok == true\n  input.n * 1e308 == 0\n  input.z == 0\n}\n",
        false,
    );
    let input = Value::from_json_str(r#"{"ok": false, "n": 1e10, "z": 0}"#).unwrap();
    assert_eq!(
        run(&off.program, &Value::new_object(), &input, false),
        Ok(Value::from(false))
    );
}

/// Bug 7: per-row conjuncts of a relation join run inside a loop; a call
/// whose arguments may raise does not qualify.
#[test]
fn relation_join_rejects_erroring_call_arguments() {
    let mut policy = String::from(
        "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.ancestors[c][p]\n",
    );
    for i in 0..6 {
        policy.push_str(&format!(
            "allow if {{\n  within(input.p, \"p{}\")\n  within(count(input.z), \"f{}\")\n}}\n",
            i % 3,
            i % 2
        ));
    }
    let modules = [parse(&policy)];
    let out = rewrite(&modules);
    assert!(out.modules.is_empty(), "{:#?}", out.report);
    let data = Value::from_json_str(
        r#"{"ancestors": {"u": {"p0": true, "p1": true}, "2": {"f0": true}}}"#,
    )
    .unwrap();
    let inputs = gen_inputs(
        &[
            ("p", &[r#""u""#, r#""p0""#, r#""p2""#, "MISSING"]),
            ("z", &["5", r#""ab""#, "[1, 2]", "MISSING"]),
        ],
        40,
        32,
    );
    differential_opt(&policy, &[data], &inputs, Some(false));
}

/// Bug 3: helpers of modules of one package must not collide; a reserved
/// prefix in any module disables the text rewrite.
#[test]
fn helper_names_are_unique_across_modules() {
    let module = |tag: &str| {
        let mut p = format!("package t\nimport rego.v1\ndefault allow := false\nin_{tag}(a, b) if a == b\nin_{tag}(a, b) if data.anc[a][b]\n");
        for k in 0..4 {
            p.push_str(&format!("allow if in_{tag}(input.a, \"{tag}{k}\")\n"));
        }
        p
    };
    let (p1, p2) = (module("x"), module("y"));
    let modules = [parse_named("a.rego", &p1), parse_named("b.rego", &p2)];
    let out = rewrite(&modules);
    assert_eq!(out.modules.len(), 2, "{:#?}", out.report);
    let helpers = |text: &str| -> alloc::collections::BTreeSet<String> {
        text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| w.starts_with(&format!("{PREFIX}allow")))
            .map(|w| w.to_string())
            .collect()
    };
    let (t1, t2) = (&out.modules[0].1, &out.modules[1].1);
    let (h1, h2) = (helpers(t1), helpers(t2));
    assert!(!h1.is_empty() && h1.is_disjoint(&h2), "{h1:?} {h2:?}");
    let inputs = gen_inputs(
        &[(
            "a",
            &[
                r#""x0""#, r#""x3""#, r#""y1""#, r#""y2""#, r#""z""#, "MISSING",
            ],
        )],
        60,
        33,
    );
    for input in &inputs {
        let data = Value::new_object();
        assert_eq!(
            interp_modules(&[("a.rego", &p1), ("b.rego", &p2)], &data, input),
            interp_modules(&[("a.rego", t1), ("b.rego", t2)], &data, input),
            "input={input}"
        );
    }
    let reserved = format!("{p2}\n{PREFIX}x := 1\n");
    let modules = [parse_named("a.rego", &p1), parse_named("b.rego", &reserved)];
    let out = rewrite(&modules);
    assert!(out.modules.is_empty(), "{:#?}", out.report);
}

/// Bug 8: functions shadowing `count`/`type_name` in the package.
#[test]
fn builtin_names_shadowed_by_user_functions() {
    // `count` defined in another module of the package is a user function.
    let mut p1 = String::from("package t\nimport rego.v1\ndefault allow := false\n");
    for k in 0..4 {
        p1.push_str(&format!(
            "allow if {{\n  input.a == \"k{k}\"\n  count(input.l) > {k}\n}}\n"
        ));
    }
    let p2 = "package t\nimport rego.v1\ncount(x) := 100\n";
    let modules = [parse_named("a.rego", &p1), parse_named("b.rego", p2)];
    let out = rewrite(&modules);
    assert!(out.modules.is_empty(), "{:#?}", out.report);
    // The generated count-bounded walk must not call a user `type_name`.
    let policy = format!("{}type_name(x) := \"null\"\n", owner_policy());
    let text = rewritten(&policy);
    assert!(
        !text.contains("type_name(__rg_") && !text.contains("count(__rg_"),
        "{text}"
    );
    let data = Value::from_json_str(
        r#"{"entities": {"r0": {"owner": "o"}}, "ancestors": {"o": {"g5": true}, "u": {"p2": true}, "r0": {"f1": true}}}"#,
    )
    .unwrap();
    let inputs = gen_inputs(
        &[
            ("action", &[r#""read""#]),
            ("p", &[r#""u""#, r#""p2""#, "MISSING"]),
            ("r", &[r#""r0""#, "MISSING"]),
        ],
        20,
        34,
    );
    let mut trues = 0;
    for input in &inputs {
        let a = interp_modules(&[("t.rego", &policy)], &data, input);
        assert_eq!(
            a,
            interp_modules(&[("t.rego", &text)], &data, input),
            "input={input}"
        );
        trues += usize::from(a == Ok(Value::from(true)));
    }
    assert!(trues > 0);
}

#[cfg(feature = "bench-rule-group-lower")]
mod lowered_regressions {
    use super::*;

    /// The VM's execution modes disagree on errors inside loops, so compare
    /// grouped vs ungrouped per mode.
    fn per_mode_equal(policy: &str, datas: &[Value], inputs: &[Value]) {
        let (off, on) = (compile(policy, false), compile(policy, true));
        for data in datas {
            for input in inputs {
                for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                    for strict in [false, true] {
                        let exec = |program: &Arc<Program>| {
                            let mut vm = RegoVM::new();
                            vm.set_strict_builtin_errors(strict);
                            vm.load_program(program.clone());
                            vm.set_data(data.clone()).unwrap();
                            vm.set_input(input.clone());
                            vm.set_execution_mode(mode);
                            vm.execute().map_err(|e| e.to_string())
                        };
                        assert_eq!(
                            exec(&off.program),
                            exec(&on.program),
                            "input={input} data={data}"
                        );
                    }
                }
            }
        }
    }

    /// Bug 1: an erroring row of `some v in const` aborts the loop; rows
    /// must not be evaluated independently.
    #[test]
    fn expansion_keeps_loop_errors() {
        let policy = r#"package t
import rego.v1
default allow := false
grants := [{"g":"a","k":"la"},{"g":"b","k":"lb"},{"g":"c","k":"lc"},{"g":"d","k":"ld"}]
allow if {
  some v in grants
  data.limits[v.k] + 1 > 2
  input.p == v.g
}
"#;
        let datas = [
            Value::from_json_str(r#"{"limits":{"la":"oops","lb":5,"lc":5,"ld":5}}"#).unwrap(),
            Value::from_json_str(r#"{"limits":{"la":5,"lb":5,"lc":5,"ld":5}}"#).unwrap(),
        ];
        let inputs = gen_inputs(&[("p", &[r#""a""#, r#""b""#, r#""z""#, "MISSING"])], 12, 41);
        per_mode_equal(policy, &datas, &inputs);
        let strict = r#"package t
import rego.v1
default allow := false
grants := [{"g":"a","k":1},{"g":"b","k":"a"},{"g":"c","k":2},{"g":"d","k":3}]
allow if {
  some v in grants
  input.x > v.k
  input.p == v.g
}
"#;
        let inputs = gen_inputs(
            &[
                ("p", &[r#""a""#, r#""b""#, r#""c""#, "MISSING"]),
                ("x", &[r#""m""#, "5", "0", "MISSING"]),
            ],
            30,
            42,
        );
        per_mode_equal(strict, &empty_data(), &inputs);
        for p in [policy, strict] {
            let modules = [parse(p)];
            let (lowered, report) = super::super::plan_lowering(&modules, &[]);
            assert!(lowered.is_empty(), "{report:#?}");
        }
    }

    /// Bug 2: sets and arrays are different constants.
    #[test]
    fn sets_and_arrays_are_distinct_constants() {
        let column = r#"package t
import rego.v1
default allow := false
grants := [{"a": {"x"}, "g": "1"}, {"a": ["x"], "g": "2"}, {"a": {"x"}, "g": "3"}, {"a": ["x"], "g": "4"}]
allow if {
  some v in grants
  input.p == v.g
  input.q == v.a
}
"#;
        let dedup = r#"package t
import rego.v1
default allow := false
grants := [{"a": ["x"], "b": {"x"}, "g": "1"}, {"a": ["x"], "b": {"x"}, "g": "2"}, {"a": ["x"], "b": {"x"}, "g": "3"}, {"a": ["x"], "b": {"x"}, "g": "4"}]
allow if {
  some v in grants
  input.p == v.g
  input.q == v.a
  input.q == v.b
}
"#;
        let inputs = gen_inputs(
            &[
                ("p", &[r#""1""#, r#""2""#, r#""3""#, r#""4""#, "MISSING"]),
                ("q", &[r#"["x"]"#, r#"["y"]"#, "MISSING"]),
            ],
            40,
            43,
        );
        let s = differential_opt(column, &empty_data(), &inputs, Some(true));
        assert!(s.true_results > 0);
        differential_opt(dedup, &empty_data(), &inputs, None);
    }

    /// Bug 6: `set.member` is the member in the VM, also after a JSON round trip.
    #[test]
    fn set_elements_index_like_the_vm() {
        let inputs = gen_inputs(&[("p", &[r#""a""#, r#""g""#, r#""z""#, "MISSING"])], 16, 44);
        for row in [r#"{"g"}"#, r#"["g"]"#] {
            let policy = format!(
                "package t\nimport rego.v1\ndefault allow := false\ngrants := [{{\"g\": \"a\"}}, {{\"g\": \"b\"}}, {{\"g\": \"c\"}}, {{\"g\": \"d\"}}, {row}]\nallow if {{\n  some v in grants\n  input.p == v.g\n}}\n"
            );
            let s = differential_opt(&policy, &empty_data(), &inputs, Some(true));
            assert!(s.true_results > 0);
        }
    }

    /// Bug 4: an inlined constant rule still conflicts with base data.
    #[test]
    fn inlined_constant_rule_keeps_data_conflicts() {
        let policy = r#"package t
import rego.v1
default allow := false
C := ["a", "b", "c", "d"]
allow if {
  some v in C
  v == input.p
}
"#;
        let data = Value::from_json_str(r#"{"t": {"C": ["zz"]}}"#).unwrap();
        for group in [false, true] {
            let c = compile(policy, group);
            let mut vm = RegoVM::new();
            vm.load_program(c.program.clone());
            assert!(
                vm.set_data(data.clone()).is_err(),
                "group={group}: {:#?}",
                c.report
            );
        }
        let inputs = gen_inputs(&[("p", &[r#""a""#, r#""d""#, r#""z""#, "MISSING"])], 12, 45);
        let s = differential_opt(policy, &empty_data(), &inputs, Some(true));
        assert!(s.true_results > 0);
    }
}

// ------------------------------------------------ second review round

/// `rel` as a relation helper used by four definitions of `allow`.
fn relation_policy(name: &str, conjuncts: &[&str]) -> String {
    let mut p = format!(
        "package t\nimport rego.v1\ndefault allow := false\n{name}(a, b) if a == b\n{name}(a, b) if data.anc[a][b]\n"
    );
    for (i, extra) in conjuncts.iter().enumerate() {
        p.push_str(&format!(
            "allow if {{\n  {name}(input.p, \"g{i}\")\n{extra}}}\n"
        ));
    }
    p
}

/// Bug A: registered host-await builtins take precedence over user functions
/// of the same name, so such calls must not be inlined.
#[test]
fn host_await_names_take_precedence() {
    let policy = relation_policy("rel", &[""; 4]);
    let mut results: Vec<Vec<Result<Value, String>>> = Vec::new();
    for group in [false, true] {
        let mut engine = Engine::new();
        engine
            .add_policy("t.rego".to_string(), policy.clone())
            .unwrap();
        engine.set_rule_grouping(group);
        let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
        let program =
            Compiler::compile_from_policy_with_host_await(&compiled, &[ENTRY], &[("rel", 2)])
                .unwrap();
        let mut out = Vec::new();
        for answer in [Some(true), Some(false), None] {
            for p in ["g1", "none", "g0"] {
                let mut vm = RegoVM::new();
                vm.load_program(program.clone());
                vm.set_data(Value::new_object()).unwrap();
                vm.set_input(Value::from_json_str(&format!(r#"{{"p": "{p}"}}"#)).unwrap());
                vm.set_execution_mode(ExecutionMode::RunToCompletion);
                if let Some(b) = answer {
                    vm.set_host_await_responses([(
                        Value::from("rel"),
                        alloc::vec![Value::from(b); 8],
                    )]);
                }
                out.push(vm.execute().map_err(|e| e.to_string()));
            }
        }
        results.push(out);
    }
    assert_eq!(results.first(), results.get(1));
    #[cfg(feature = "bench-rule-group-lower")]
    {
        let modules = [parse(&policy)];
        assert!(super::plan_lowering(&modules, &["rel"]).0.is_empty());
        assert!(!super::plan_lowering(&modules, &[]).0.is_empty());
    }
}

/// Bug C: a conjunct starting with `(` must not continue the previous one.
#[test]
fn conjunct_starting_with_parenthesis() {
    let mut policy = String::from("package t\nimport rego.v1\ndefault allow := false\n");
    for i in 0..4 {
        policy.push_str(&format!(
            "allow if {{ input.p == \"g{i}\"; input.ok; (input.a == 1) == input.flag }}\n"
        ));
    }
    let inputs = gen_inputs(
        &[
            ("p", &[r#""g0""#, r#""g3""#, r#""zz""#, "MISSING"]),
            ("ok", &["true", "false", "MISSING"]),
            ("a", &["1", "2", "MISSING"]),
            ("flag", &["true", "false", "MISSING"]),
        ],
        60,
        51,
    );
    let s = differential(&policy, &empty_data(), &inputs, true);
    assert!(s.true_results > 0);
}

/// Bug E: interpreter evaluation of a grouped policy (which aborts on errors
/// the RVM absorbs per definition) matches the original.
#[test]
fn interpreter_evaluates_original_rules() {
    let p4 = relation_policy(
        "rel",
        &[
            "  count(input.l) > 0\n  input.a == 0\n",
            "  count(input.l) > 0\n  input.a == 1\n",
            "  count(input.l) > 0\n  input.a == 2\n",
            "  count(input.l) > 0\n  input.a == 0\n",
            "  count(input.l) > 0\n  input.a == 1\n",
        ],
    );
    let mut p1 = String::from("package t\nimport rego.v1\ndefault allow := false\n");
    for i in 0..4 {
        p1.push_str(&format!(
            "allow if {{\n  count(input.l) > 0\n  input.p == \"g{i}\"\n}}\n"
        ));
    }
    let data = Value::from_json_str(r#"{"anc": {}}"#).unwrap();
    for policy in [&p4, &p1] {
        for input in [
            r#"{"p": "zz", "l": 5, "a": 0}"#,
            r#"{"p": "g1", "l": 5, "a": 1}"#,
            r#"{"p": "g1", "l": [1], "a": 1}"#,
            r#"{"p": "zz", "l": [1], "a": 0}"#,
        ] {
            let input = Value::from_json_str(input).unwrap();
            let mut results = Vec::new();
            for group in [false, true] {
                let mut engine = Engine::new();
                engine
                    .add_policy("t.rego".to_string(), policy.clone())
                    .unwrap();
                engine.add_data(data.clone()).unwrap();
                engine.set_rule_grouping(group);
                let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
                results.push(
                    compiled
                        .eval_with_input(input.clone())
                        .map_err(|e| e.to_string()),
                );
            }
            assert_eq!(results.first(), results.get(1), "input={input}\n{policy}");
        }
        let inputs = gen_inputs(
            &[
                ("p", &[r#""g0""#, r#""g1""#, r#""zz""#, "MISSING"]),
                ("l", &["5", "[1]", "MISSING"]),
                ("a", &["0", "1", "2"]),
            ],
            40,
            52,
        );
        differential(policy, &[data.clone()], &inputs, true);
    }
}

#[cfg(feature = "bench-rule-group-lower")]
mod second_round_lowered {
    use super::*;

    fn exec(
        program: &Arc<Program>,
        data: &Value,
        input: &Value,
        mode: ExecutionMode,
        limit: usize,
    ) -> Result<Value, String> {
        let mut vm = RegoVM::new();
        vm.set_max_instructions(limit);
        vm.load_program(program.clone());
        vm.set_data(data.clone()).unwrap();
        vm.set_input(input.clone());
        vm.set_execution_mode(mode);
        vm.execute().map_err(|e| e.to_string())
    }

    /// For every instruction limit up to `max`: whenever the original
    /// program succeeds, the lowered one succeeds with the same result.
    fn limit_sweep(policy: &str, data: &Value, inputs: &[Value], max: usize) {
        let (off, on) = (compile(policy, false), compile(policy, true));
        assert!(is_grouped(&on.report), "{:#?}", on.report);
        let planned = [&off.program, &on.program].map(|program| with_decision_plans(program));
        for input in inputs {
            for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                for limit in 0..=max {
                    for (original, planned) in [&off.program, &on.program].iter().zip(&planned) {
                        assert_plans_agree(original, planned, data, input, mode, limit);
                    }
                    let r_off = exec(&off.program, data, input, mode, limit);
                    if r_off.is_ok() {
                        assert_eq!(
                            r_off,
                            exec(&on.program, data, input, mode, limit),
                            "limit={limit} {mode:?} input={input}"
                        );
                    }
                }
            }
        }
    }

    /// The plans of the lowered program, after checking that it has branches
    /// or loops and that the plan of the entry rule covers them.
    #[cfg(feature = "bench-fold-inline")]
    fn assert_lowered_is_planned(policy: &str, datas: &[Value], inputs: &[Value], max: usize) {
        use crate::rvm::Instruction;
        let on = compile(policy, true);
        assert!(is_grouped(&on.report), "{:#?}", on.report);
        assert!(on.program.instructions.iter().any(|instruction| matches!(
            instruction,
            Instruction::AnyOfNext { .. } | Instruction::LoopStart { .. }
        )));
        let plans = with_decision_plans(&on.program);
        let plans = plans.derived.decision_plans.iter().flatten().count();
        // Everything is inlined into the plan of the entry rule.
        assert_eq!(plans, 1, "{policy}");
        let stats = differential(policy, datas, inputs, true);
        assert!(stats.true_results > 0 && stats.true_results < stats.checked);
        for data in datas {
            limit_sweep(policy, data, inputs, max);
        }
    }

    #[cfg(feature = "bench-fold-inline")]
    const RELATION: &str = "package t\nimport rego.v1\ndefault allow := false\nin_entity(a, b) if a == b\nin_entity(a, b) if data.ancestors[a][b]\n";

    #[cfg(feature = "bench-fold-inline")]
    #[test]
    fn lowered_relations_have_plans() {
        let datas: Vec<Value> = [
            r#"{}"#,
            r#"{"ancestors": {"u": {"t2": true, "x": 1}, "v": {"t1": false}, "w": {"a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "h": 1, "i": 1, "j": 1, "k": 1, "t3": null}}}"#,
            r#"{"ancestors": {"u": ["t2"], "v": "t1", "t1": {}}}"#,
        ]
        .iter()
        .map(|text| Value::from_json_str(text).unwrap())
        .collect();
        let inputs = [
            r#"{"p": "t0"}"#,
            r#"{"p": "t3"}"#,
            r#"{"p": "u"}"#,
            r#"{"p": "v"}"#,
            r#"{"p": "w"}"#,
            r#"{"p": 1}"#,
            "{}",
        ]
        .map(|text| Value::from_json_str(text).unwrap());
        for count in [4, 10, 40] {
            let mut policy = RELATION.to_string();
            for index in 0..count {
                policy.push_str(&format!("allow if in_entity(input.p, \"t{index}\")\n"));
            }
            assert_lowered_is_planned(&policy, &datas, &inputs, 90);
        }
    }

    /// A row that raises an error fails the whole body in strict mode, even
    /// when a later row matches.
    #[cfg(feature = "bench-fold-inline")]
    #[test]
    fn errors_in_loop_rows_match_original() {
        use crate::rvm::Instruction;
        let mut policy = RELATION.to_string();
        for (index, group) in ["m0", "m1", "m2", "m0", "m1", "m2"].iter().enumerate() {
            policy.push_str(&format!(
                "allow if {{\n in_entity(input.p, \"{group}\")\n in_entity(input.r, \"f{}\")\n owner := data.entities[input.r].owner\n in_entity(owner, \"g{index}\")\n}}\n",
                index % 2
            ));
        }
        let data = Value::from_json_str(
            r#"{"ancestors": {"u": {"m2": true}, "v": {"m1": true}, "r": {"f1": true}, "o": {"g1": true, "g5": true}}, "entities": {"r": {"owner": "o"}, "f0": {"owner": "g2"}, "f1": {"owner": "a"}}}"#,
        )
        .unwrap();
        let inputs = gen_inputs(
            &[
                (
                    "p",
                    &[r#""u""#, r#""v""#, r#""a""#, r#""m2""#, "3", "9", "null"],
                ),
                ("r", &[r#""r""#, r#""f0""#, r#""f1""#, "MISSING"]),
            ],
            40,
            91,
        );
        assert_lowered_is_planned(&policy, core::slice::from_ref(&data), &inputs, 90);

        // Lowering leaves out comparisons that can raise errors, but other
        // programs may have them: `<`, with a number in some of the rows.
        let mut program = (*compile(&policy, true).program).clone();
        let mut edited = 0;
        for instruction in &mut program.instructions {
            if let Instruction::Eq { dest, left, right } = *instruction {
                *instruction = Instruction::Lt { dest, left, right };
                edited += 1;
            }
        }
        assert!(edited > 0);
        for literal in &mut program.literals {
            if matches!(*literal, Value::Array(_)) {
                let rows = literal.to_string().replace("\"m0\"", "3");
                *literal = Value::from_json_str(&rows).unwrap();
            }
        }
        assert!(program
            .instructions
            .iter()
            .any(|instruction| matches!(instruction, Instruction::LoopStart { .. })));
        let original = Arc::new(program);
        let planned = with_decision_plans(&original);
        assert!(planned.derived.decision_plans.iter().flatten().count() > 0);
        let mut results = Vec::new();
        for input in &inputs {
            for strict in [false, true] {
                let expected = run_modes(&original, &data, input, strict);
                assert_eq!(
                    run_modes(&planned, &data, input, strict),
                    expected,
                    "{input} {strict}"
                );
                results.push(expected);
            }
            for limit in 0..90 {
                let mode = ExecutionMode::RunToCompletion;
                assert_plans_agree(&original, &planned, &data, input, mode, limit);
            }
        }
        // Strict errors make a difference.
        assert!(results.chunks(2).any(|pair| pair[0] != pair[1]));
        let allowed = [Ok(Value::from(true)), Ok(Value::from(true))];
        assert!(results.contains(&allowed));
    }

    /// Bug B: lowering never needs more instructions than the original.
    #[test]
    fn instruction_limit_never_exceeded_by_lowering() {
        let mut policy = String::from(
            "package t\nimport rego.v1\ndefault allow := false\nin_entity(a, b) if a == b\nin_entity(a, b) if data.ancestors[a][b]\n",
        );
        for i in 0..4 {
            policy.push_str(&format!("allow if in_entity(input.p, \"t{i}\")\n"));
        }
        let empty = Value::new_object();
        let t0 = Value::from_json_str(r#"{"p": "t0"}"#).unwrap();
        let on = compile(&policy, true);
        assert_eq!(
            exec(&on.program, &empty, &t0, ExecutionMode::RunToCompletion, 24),
            Ok(Value::from(true))
        );
        let inputs: Vec<Value> = [
            r#"{"p": "t0"}"#,
            r#"{"p": "t3"}"#,
            r#"{"p": "u"}"#,
            r#"{"p": 1}"#,
            "{}",
        ]
        .iter()
        .map(|s| Value::from_json_str(s).unwrap())
        .collect();
        let anc = Value::from_json_str(r#"{"ancestors": {"u": {"t2": true}}}"#).unwrap();
        limit_sweep(&policy, &empty, &inputs, 80);
        limit_sweep(&policy, &anc, &inputs, 80);

        let hierarchy = hierarchy_policy(10);
        let data = Value::from_json_str(
            r#"{"entities": {"r0": {"owner": "o"}, "r1": {"owner": "g3"}}, "ancestors": {"o": {"g3": true, "x": true}, "u": {"p0": true}, "r0": {"f0": true}}}"#,
        )
        .unwrap();
        let inputs = gen_inputs(
            &[
                ("action", &[r#""read""#, r#""write""#]),
                ("p", &[r#""u""#, r#""p0""#, "MISSING"]),
                ("r", &[r#""r0""#, r#""r1""#, "MISSING"]),
            ],
            8,
            53,
        );
        limit_sweep(&hierarchy, &data, &inputs, 260);
    }

    fn assert_lowered(policy: &str, lowered: bool) {
        let modules = [parse(policy)];
        let (plans, report) = super::super::plan_lowering(&modules, &[]);
        assert_eq!(!plans.is_empty(), lowered, "{report:#?}");
    }

    /// Bug D: a conjunct after an expanded loop that may raise still raises
    /// (Suspendable) or is absorbed (RunToCompletion) inside a loop frame.
    #[test]
    fn trailing_loop_errors_are_raised_in_a_loop_frame() {
        let c = r#"C := [{"g":"a","k":1},{"g":"b","k":2},{"g":"c","k":3},{"g":"d","k":4}]"#;
        let head = format!("package t\nimport rego.v1\ndefault allow := false\n{c}\n");
        let inputs = gen_inputs(
            &[
                ("p", &[r#""a""#, r#""b""#, r#""zz""#, "MISSING"]),
                ("n", &[r#""x""#, "10", "1", "[1, 2]", "MISSING"]),
            ],
            30,
            54,
        );
        for (body, lowered) in [
            ("input.p == v.g\n  input.n + 1 > 5", true),
            ("input.p == v.g\n  input.n > 5", true),
            ("input.p == v.g\n  input.n > v.k", true),
            ("input.p == v.g\n  count(input.n) > 0", true),
            ("input.n + 1 > 5\n  input.p == v.g", false),
            ("count(input.n) > 0\n  input.p == v.g", false),
        ] {
            let policy = format!("{head}allow if {{\n  some v in C\n  {body}\n}}\n");
            assert_lowered(&policy, lowered);
            lowered_regressions_per_mode_equal(&policy, &empty_data(), &inputs);
        }
        let susp =
            format!("{head}allow if {{\n  some v in C\n  input.p == v.g\n  input.n + 1 > 5\n}}\n");
        let on = compile(&susp, true);
        let input = Value::from_json_str(r#"{"p": "a", "n": "x"}"#).unwrap();
        assert!(exec(
            &on.program,
            &Value::new_object(),
            &input,
            ExecutionMode::Suspendable,
            25_000
        )
        .is_err());
    }

    fn lowered_regressions_per_mode_equal(policy: &str, datas: &[Value], inputs: &[Value]) {
        let (off, on) = (compile(policy, false), compile(policy, true));
        for data in datas {
            for input in inputs {
                for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                    for strict in [false, true] {
                        let run_one = |program: &Arc<Program>| {
                            let mut vm = RegoVM::new();
                            vm.set_strict_builtin_errors(strict);
                            vm.load_program(program.clone());
                            vm.set_data(data.clone()).unwrap();
                            vm.set_input(input.clone());
                            vm.set_execution_mode(mode);
                            // Error positions differ between the programs.
                            vm.execute().map_err(|e| {
                                let e = e.to_string();
                                e.split(" (pc=").next().unwrap_or_default().to_string()
                            })
                        };
                        assert_eq!(
                            run_one(&off.program),
                            run_one(&on.program),
                            "{mode:?} strict={strict} input={input}\n{policy}"
                        );
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------ Rego v0

const ACL_V0: &str = r#"# rego-v0
package t
default allow = false
allow { input.p == "u0" }
allow { input.p == `u1` }
allow { input.p == 1 }
allow {
  input.p == "u\"3"
}
allow = true { input.p == 2.0 }
allow { input.q == "other" }
"#;

fn acl_inputs() -> Vec<Value> {
    gen_inputs(
        &[
            (
                "p",
                &[
                    r#""u0""#,
                    r#""u1""#,
                    r#""u\"3""#,
                    "1",
                    "1.0",
                    "2",
                    "2.0",
                    "3",
                    r#""x""#,
                    "null",
                    "[1]",
                    "MISSING",
                ],
            ),
            ("q", &[r#""other""#, "MISSING", "1"]),
        ],
        80,
        61,
    )
}

fn is_grouped_count(report: &[String]) -> usize {
    report
        .iter()
        .filter(|l| l.contains(": grouped ") || l.contains(": lowered "))
        .count()
}

/// v0 rules without `if`: grouped; the text path enables `if`/`in` on the
/// package line.
#[test]
fn v0_rules_without_if() {
    let text = rewritten(ACL_V0);
    assert!(
        text.contains("package t import future.keywords.if import future.keywords.in\n"),
        "{text}"
    );
    assert!(text.contains("input.p in {"), "{text}");
    let s = differential(ACL_V0, &empty_data(), &acl_inputs(), true);
    assert!(s.true_results > 0 && s.true_results < s.checked);
}

/// v0 modules that import future keywords (only the missing ones are added).
#[test]
fn v0_future_keyword_imports() {
    let rules = |kw_if: bool| {
        let mut p = String::new();
        for k in 0..4 {
            let head = if kw_if { "allow if" } else { "allow" };
            p.push_str(&format!(
                "{head} {{ input.a == \"k{k}\"; input.b == \"v{k}\" }}\n"
            ));
        }
        p
    };
    let cases = [
        (
            format!("{V0}package t\nimport future.keywords.if\nimport future.keywords.in\ndefault allow = false\n{}allow if {{ some c in [\"x\", \"y\"]; input.c == c }}\n", rules(true)),
            [false, false],
        ),
        (
            format!("{V0}package t\nimport future.keywords\ndefault allow := false\n{}", rules(true)),
            [false, false],
        ),
        (
            format!("{V0}package t\nimport future.keywords.every\ndefault allow = false\n{}", rules(false)),
            [true, false],
        ),
        (
            format!("{V0}package t\nimport future.keywords.in\ndefault allow = false\n{}allow {{ input.c in [\"x\", \"y\"] }}\n", rules(false)),
            [true, false],
        ),
    ];
    let inputs = gen_inputs(
        &[
            ("a", &[r#""k0""#, r#""k3""#, r#""k9""#, "0", "MISSING"]),
            ("b", &[r#""v0""#, r#""v3""#, r#""v1""#, "MISSING"]),
            ("c", &[r#""x""#, r#""z""#, "MISSING"]),
        ],
        60,
        62,
    );
    for (policy, [add_if, add_in]) in cases {
        let text = rewritten(&policy);
        let first = text.lines().nth(1).unwrap_or_default();
        assert_eq!(
            first.contains("import future.keywords.if"),
            add_if,
            "{text}"
        );
        assert_eq!(
            first.contains("import future.keywords.in"),
            add_in,
            "{text}"
        );
        differential(&policy, &empty_data(), &inputs, true);
    }
}

/// v0 partial set rules (`p[x] { }`, `p.q { }`) are never grouped and keep
/// their meaning next to a grouped complete rule.
#[test]
fn v0_partial_set_rules() {
    let mut policy = format!("{V0}package t\ndefault allow = false\n");
    for c in ["a", "b", "c", "d"] {
        policy.push_str(&format!(
            "deny[msg] {{ input.p == \"{c}\"; msg := \"{c}\" }}\n"
        ));
        policy.push_str(&format!("flags.{c} {{ input.p == \"{c}\" }}\n"));
        policy.push_str(&format!("allow {{ input.q == \"{c}\" }}\n"));
    }
    policy.push_str("allow { deny[\"b\"] }\nallow { flags[\"c\"] }\n");
    let inputs = gen_inputs(
        &[
            ("p", &[r#""a""#, r#""b""#, r#""c""#, r#""z""#, "MISSING"]),
            ("q", &[r#""a""#, r#""d""#, r#""z""#, "MISSING"]),
        ],
        40,
        63,
    );
    let on = compile(&policy, true);
    assert_eq!(is_grouped_count(&on.report), 1, "{:#?}", on.report);
    assert!(
        !on.report
            .iter()
            .any(|l| l.contains("data.t.deny") || l.contains("data.t.flags")),
        "{:#?}",
        on.report
    );
    let s = differential(&policy, &empty_data(), &inputs, true);
    assert!(s.true_results > 0);

    // `allow[x] { }` is a partial set in v0: left alone.
    let mut set = format!("{V0}package t\n");
    for c in ["a", "b", "c", "d"] {
        set.push_str(&format!(
            "allow[x] {{ input.p == \"{c}\"; x := \"{c}\" }}\n"
        ));
    }
    differential(&set, &empty_data(), &inputs, false);
}

/// A v0 module and a v1 module of one package are both grouped.
#[test]
fn v0_module_mixed_with_v1_module() {
    let mut a = format!("{V0}package t\ndefault allow = false\n");
    let mut b = String::from("package t\nimport rego.v1\n");
    for k in 0..4 {
        a.push_str(&format!("allow {{ input.a == \"x{k}\" }}\n"));
        b.push_str(&format!(
            "allow if {{ input.b == \"y{k}\"; input.c == {k} }}\n"
        ));
    }
    let policies = [("a.rego", a.as_str()), ("b.rego", b.as_str())];
    let off = compile_modules(&policies, false);
    let on = compile_modules(&policies, true);
    assert!(
        !on.report.iter().any(|l| l.contains("fall")),
        "{:#?}",
        on.report
    );
    assert_eq!(is_grouped_count(&on.report), 2, "{:#?}", on.report);
    let inputs = gen_inputs(
        &[
            ("a", &[r#""x0""#, r#""x3""#, r#""y1""#, "MISSING"]),
            ("b", &[r#""y0""#, r#""y2""#, r#""x1""#, "MISSING"]),
            ("c", &["0", "2", "2.0", r#""2""#, "MISSING"]),
        ],
        80,
        64,
    );
    let data = Value::new_object();
    let mut trues = 0;
    for input in &inputs {
        for strict in [false, true] {
            let r = run(&off.program, &data, input, strict);
            assert_eq!(r, run(&on.program, &data, input, strict), "input={input}");
            trues += usize::from(r == Ok(Value::from(true)));
        }
        assert_eq!(
            interp_modules(&policies, &data, input),
            run(&on.program, &data, input, false),
            "input={input}"
        );
    }
    assert!(trues > 0);
}

/// A v0 module that uses `in` as an identifier is not rewritten as text
/// (enabling the keyword could change how it parses); lowering is unaffected.
#[test]
fn v0_keyword_identifiers() {
    let mut policy = format!("{V0}package t\ndefault allow = false\n");
    for c in ["a", "b", "c", "d"] {
        policy.push_str(&format!("allow {{ input.in == \"{c}\" }}\n"));
    }
    assert_bails(&policy, "uses `in` as an identifier");
    let inputs = gen_inputs(
        &[("in", &[r#""a""#, r#""d""#, r#""z""#, "1", "MISSING"])],
        20,
        65,
    );
    differential(&policy, &empty_data(), &inputs, LOWER);
}

// ------------------------------------------------------ deep review round

/// Finding 1: definitions of `p` around one that calls a host-await builtin
/// keep their order, so no host request disappears.
#[test]
fn host_await_between_members_is_not_skipped() {
    let member = |c: &str| format!("p if input.id == \"{c}\"\n");
    let gate = "p if __builtin_host_await(input.id, \"first\")\n";
    let head = "package t\nimport rego.v1\ndefault allow := false\nallow if {\n  p\n  __builtin_host_await(input.id, \"second\")\n}\n";
    let split = format!(
        "{head}{}{gate}{}{}{}",
        member("a"),
        member("b"),
        member("c"),
        member("d")
    );
    let tail = format!(
        "{head}{}{gate}{}{}{}{}",
        member("a"),
        member("b"),
        member("c"),
        member("d"),
        member("e")
    );
    for (policy, grouped) in [(&split, false), (&tail, true)] {
        let (off, on) = (compile(policy, false), compile(policy, true));
        assert_eq!(is_grouped(&on.report), grouped, "{:#?}", on.report);
        for id in ["a", "b", "d", "zz"] {
            let input = Value::from_json_str(&format!(r#"{{"id": "{id}"}}"#)).unwrap();
            for (first, second) in [(false, true), (true, false), (true, true), (false, false)] {
                let eval = |program: &Arc<Program>| {
                    let mut vm = RegoVM::new();
                    vm.load_program(program.clone());
                    vm.set_data(Value::new_object()).unwrap();
                    vm.set_input(input.clone());
                    vm.set_execution_mode(ExecutionMode::Suspendable);
                    let mut result = vm.execute();
                    let mut requests = Vec::new();
                    while let Some(name) = vm.get_host_await_identifier().cloned() {
                        let answer = if name == Value::from("first") {
                            first
                        } else {
                            second
                        };
                        requests.push(name);
                        result = vm.resume(Some(Value::from(answer)));
                    }
                    (kind(result.map_err(|e| e.to_string())), requests)
                };
                assert_eq!(
                    eval(&off.program),
                    eval(&on.program),
                    "id={id} {first} {second}\n{policy}"
                );
            }
        }
    }
}

/// Finding 2: lowered lookup tables survive a JSON round trip (compared by
/// `differential`), whatever the types of their keys.
#[test]
fn typed_lookup_tables_survive_serialization() {
    let policy = |keys: [&str; 4], cols: [&str; 4]| {
        let mut p = String::from("package t\nimport rego.v1\ndefault allow := false\n");
        for (k, c) in keys.iter().zip(cols) {
            p.push_str(&format!("allow if {{ input.k == {k}; input.v == {c} }}\n"));
        }
        p
    };
    let strings = [r#""1""#, r#""2""#, r#""3""#, r#""4""#];
    let inputs = gen_inputs(
        &[
            (
                "k",
                &[
                    "1",
                    "1.0",
                    "2",
                    "3",
                    "1.5",
                    "false",
                    "true",
                    "null",
                    r#""1""#,
                    r#""2""#,
                    r#""4""#,
                    "170141183460469231731687303715884105728",
                    "MISSING",
                ],
            ),
            (
                "v",
                &["false", "true", "null", "1", "2", r#""1""#, "MISSING"],
            ),
        ],
        300,
        71,
    );
    let big = "170141183460469231731687303715884105728";
    for (keys, cols) in [
        (strings, ["false", "true", "null", "1"]),
        (["1", "2", "3", "4"], ["true", "false", "1", "2"]),
        (["false", "true", "1", "2"], ["1", "2", "1", "2"]),
        (["false", "true", "1", "2"], ["1", "1", "1", "1"]),
        // `1.0` and `1` are one key.
        (["1.0", "1", "1.5", big], ["1", "1", "2", "true"]),
        ([r#""1""#, "1", "null", big], ["1", "2", "true", "null"]),
    ] {
        let s = differential_opt(&policy(keys, cols), &empty_data(), &inputs, None);
        assert!(s.true_results > 0, "{keys:?} {cols:?}");
        let report = compile(&policy(keys, cols), true).report;
        assert!(is_grouped(&report), "{keys:?} {cols:?} {report:#?}");
    }
}

/// `large_context`: arithmetic runs before the discriminator, so the weakest
/// definition runs again if the group fails and raises the same errors.
#[test]
fn arithmetic_before_discriminator_falls_back_to_weakest_definition() {
    let policy = |varying: &str, n: usize| {
        let mut p = String::from("package t\nimport rego.v1\ndefault allow := false\n");
        for i in 0..n {
            let v = varying.replace("{i}", &i.to_string());
            // `input.a < {i}` is weakest for the last definition, like `b - i`.
            let b = match varying {
                "input.a < {i}" => format!("input.b - {i}"),
                _ => format!("input.b + {i}"),
            };
            p.push_str(&format!(
                "allow if {{\n  input.ok\n  {v}\n  input.s == \"s\"\n  input.m * 2 >= 0\n  {b} < 1000\n  input.n == {i}\n}}\n"
            ));
        }
        p
    };
    let inputs = gen_inputs(
        &[
            ("ok", &["true", "true", "true", "false"]),
            (
                "a",
                &[
                    "0", "0", "0", "90", "99", "101", "1e308", "-1e308", "1.5", r#""x""#, "MISSING",
                ],
            ),
            ("s", &[r#""s""#, r#""s""#, r#""s""#, r#""t""#]),
            ("m", &["1", "1", "1e308", "-1e308", "-1", "MISSING"]),
            ("b", &["1", "1", "1", "990", "1e308", "MISSING"]),
            ("n", &["0", "7", "23", "7.0", "24", r#""7""#, "MISSING"]),
        ],
        120,
        74,
    );
    for varying in [
        "input.a + {i} < 100",
        "{i} + input.a <= 100",
        "input.a - {i} > 80",
        "100 - {i} > input.a",
        "input.a < {i}",
        "{i} <= input.a",
    ] {
        let s = differential(&policy(varying, 24), &empty_data(), &inputs, true);
        assert!(s.errors > 0 && s.true_results > 0, "{varying}");
    }
    // No weakest definition, or too few to pay for the fallback.
    for (varying, n) in [
        ("input.a != {i}", 24),
        ("input.a <= {i}", 24), // first and last definition
        ("input.a * {i} < 100", 24),
        ("{i} - input.a + {i} < 100", 24),
        ("input.a + {i} < 100", 4),
    ] {
        differential(&policy(varying, n), &empty_data(), &inputs[..60], false);
    }
}

/// Finding 3: a fatal overflow before the discriminator is still raised.
#[test]
fn numeric_overflow_is_not_suppressed() {
    let overflow = Value::from_json_str(r#"{"n": 1e308, "k": "missing"}"#).unwrap();
    for (scale, grouped) in [("2", true), ("{i}", false)] {
        let mut policy = String::from("package t\nimport rego.v1\n");
        for (i, k) in ["a", "b", "c", "d"].iter().enumerate() {
            let scale = scale.replace("{i}", &(i + 2).to_string());
            policy.push_str(&format!(
                "allow if {{ input.n * {scale} > 0; input.k == \"{k}\" }}\n"
            ));
        }
        let s = differential(&policy, &empty_data(), &[overflow.clone()], grouped);
        assert_eq!(s.errors, s.checked);
    }
}

/// Finding 4: a relation call with an undefined argument fails, also when the
/// relation holds for everything or the call is inlined.
#[test]
fn undefined_relation_arguments_fail() {
    let mut policy = String::from(
        "package t\nimport rego.v1\ndefault allow := false\nrel(a, b) if a == b\nrel(a, b) if data.anc[a][b]\n",
    );
    for i in 0..4 {
        policy.push_str(&format!(
            "allow if {{\n  rel(input.a, input.b)\n  rel(data.none, input.b)\n  input.k == \"{i}\"\n}}\n"
        ));
    }
    let both = policy.replace("  rel(data.none, input.b)\n", "");
    let inputs = gen_inputs(
        &[
            ("a", &[r#""x""#, r#""y""#, "MISSING"]),
            ("b", &[r#""x""#, r#""y""#, "MISSING"]),
            ("k", &[r#""1""#, r#""3""#, r#""z""#]),
        ],
        60,
        72,
    );
    let data = [
        Value::from_json_str(r#"{"anc": {"x": {"y": true}}}"#).unwrap(),
        Value::from_json_str(r#"{"none": "x", "anc": {"y": {"x": true}}}"#).unwrap(),
    ];
    for p in [&policy, &both, &relation_policy("rel", &[""; 4])] {
        differential(p, &data, &inputs, true);
    }
    // Negated calls succeed for undefined arguments; whether they are grouped
    // does not matter here.
    let negated = both.replace("  rel(input.a", "  not rel(input.a");
    let grouped = is_grouped(&compile(&negated, true).report);
    differential(&negated, &data, &inputs, grouped);
}

/// Finding 5: grouping never needs deeper rule calls than the original.
#[test]
fn grouping_keeps_the_call_depth() {
    let mut table = String::from("package t\nimport rego.v1\ndefault allow := false\n");
    for i in 0..4 {
        table.push_str(&format!(
            "allow if {{ input.k == \"k{i}\"; input.v == \"v{i}\" }}\n"
        ));
    }
    let data = Value::from_json_str(
        r#"{"anc": {"u": {"g1": true}}, "entities": {"r": {"owner": "g3"}}, "ancestors": {"u": {"p0": true}}}"#,
    )
    .unwrap();
    let input =
        Value::from_json_str(r#"{"k": "k2", "v": "v2", "p": "u", "r": "r", "action": "read"}"#)
            .unwrap();
    for policy in [
        table,
        relation_policy("rel", &[""; 4]),
        owner_policy(),
        hierarchy_policy(10),
    ] {
        let (off, on) = (compile(&policy, false), compile(&policy, true));
        for depth in 1..=5 {
            let eval = |program: &Arc<Program>| {
                let mut vm = RegoVM::new();
                vm.set_max_native_rule_call_depth(depth);
                vm.load_program(program.clone());
                vm.set_data(data.clone()).unwrap();
                vm.set_input(input.clone());
                vm.execute()
            };
            let (a, b) = (eval(&off.program), eval(&on.program));
            match a {
                // Lowering has no helper calls, so it may need less depth.
                Err(crate::rvm::vm::VmError::RuleCallDepthExceeded { .. }) => {
                    let same = matches!(
                        b,
                        Err(crate::rvm::vm::VmError::RuleCallDepthExceeded { .. })
                    );
                    assert!(LOWER || same, "depth={depth}: {b:?}\n{policy}");
                }
                _ => assert_eq!(a, b, "depth={depth}\n{policy}"),
            }
        }
    }
}

/// Finding 13: the planning work and the literals of all groups of a policy
/// share one budget; groups beyond it are compiled normally.
#[test]
fn expansion_has_a_global_budget() {
    let mut policy = String::from("package t\nimport rego.v1\nC := [\n");
    for i in 0..1000 {
        policy.push_str(&format!(
            "  {{\"k\": \"k{i}\", \"v\": \"v{i}\", \"w\": \"w{i}\"}},\n"
        ));
    }
    policy.push_str("]\ndefault allow := false\n");
    for r in 0..40 {
        policy.push_str(&format!(
            "r{r} if {{ some c in C; input.k == c.k; input.v == c.v; input.w == c.w }}\n"
        ));
    }
    policy.push_str("allow if { r0; r39 }\n");
    let modules = [parse(&policy)];
    #[cfg(feature = "bench-rule-group-lower")]
    {
        let (plans, report) = super::plan_lowering(&modules, &[]);
        assert!(
            !plans.is_empty() && plans.len() < 40,
            "{} plans",
            plans.len()
        );
        assert!(report.iter().any(|l| l.contains("budget")), "{report:#?}");
    }
    let input = Value::from_json_str(r#"{"k": "k7", "v": "v7", "w": "w7"}"#).unwrap();
    let (off, on) = (compile(&policy, false), compile(&policy, true));
    let data = Value::new_object();
    assert_eq!(
        run(&on.program, &data, &input, false),
        Ok(Value::from(true))
    );
    assert_eq!(
        run(&off.program, &data, &input, false),
        Ok(Value::from(true))
    );
    let _ = rewrite(&modules);
}

/// Finding 16: introspection shows the policy as written.
#[test]
fn introspection_shows_the_original_policy() {
    let describe = |group: bool| {
        let mut engine = Engine::new();
        engine
            .add_policy("t.rego".to_string(), ACL.to_string())
            .unwrap();
        engine.set_rule_grouping(group);
        let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
        let sources: Vec<String> = compiled
            .get_modules()
            .iter()
            .map(|m| m.package.span.source.contents().to_string())
            .collect();
        let rules: Vec<(String, usize)> = compiled
            .get_rules()
            .iter()
            .map(|(path, rules)| (path.to_string(), rules.len()))
            .collect();
        (sources, rules)
    };
    assert_eq!(describe(false), describe(true));
}

#[cfg(feature = "bench-rule-group-lower")]
mod deep_review_lowered {
    use super::*;
    use crate::rvm::vm::VmError;

    const MODES: [ExecutionMode; 2] = [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable];

    /// For every instruction limit: the lowered program succeeds whenever the
    /// original does, and if it ends differently (it may need fewer
    /// instructions) the original exceeded the limit. Error kinds agree too,
    /// except that a group with a fallback may reach the limit just before the
    /// overflow that the original raises.
    fn two_way_sweep(policy: &str, data: &Value, inputs: &[Value], max: usize, grouped: bool) {
        let (off, on) = (compile(policy, false), compile(policy, true));
        assert_eq!(is_grouped(&on.report), grouped, "{:#?}", on.report);
        let planned = [&off.program, &on.program].map(|program| with_decision_plans(program));
        for input in inputs {
            for mode in MODES {
                for limit in 0..=max {
                    for (original, planned) in [&off.program, &on.program].iter().zip(&planned) {
                        assert_plans_agree(original, planned, data, input, mode, limit);
                    }
                    let eval = |program: &Arc<Program>| {
                        let mut vm = RegoVM::new();
                        vm.set_max_instructions(limit);
                        vm.load_program(program.clone());
                        vm.set_data(data.clone()).unwrap();
                        vm.set_input(input.clone());
                        vm.set_execution_mode(mode);
                        vm.execute()
                    };
                    let (a, b) = (eval(&off.program), eval(&on.program));
                    let limited = matches!(a, Err(VmError::InstructionLimitExceeded { .. }));
                    let same = match (&a, &b) {
                        (Ok(x), Ok(y)) => x == y,
                        (Err(x), Err(y)) => {
                            core::mem::discriminant(x) == core::mem::discriminant(y)
                        }
                        _ => false,
                    };
                    let overflow = matches!(a, Err(VmError::NumericOverflow { .. }))
                        && matches!(b, Err(VmError::InstructionLimitExceeded { .. }))
                        && on.report.iter().any(|l| l.contains("weakest"));
                    assert!(
                        same || (limited && grouped) || overflow,
                        "limit={limit} {mode:?} input={input} data={data}\noff={a:?}\non={b:?}\n{policy}"
                    );
                }
            }
        }
    }

    fn inputs(raw: &[&str]) -> Vec<Value> {
        raw.iter()
            .map(|s| Value::from_json_str(s).unwrap())
            .collect()
    }

    /// Findings 6, 9, 10, 14: whichever definition matches, lowering needs no
    /// more instructions than the original.
    #[test]
    fn lowering_costs_at_most_the_original() {
        let reflexive = "rel(a, b) if a == b\nrel(a, b) if data.anc[a][b]\n";
        let group = |helpers: &str, n: usize, body: &dyn Fn(usize) -> String| {
            let mut p = format!("package t\nimport rego.v1\ndefault allow := false\n{helpers}");
            for i in 0..n {
                p.push_str(&format!("allow if {{\n{}\n}}\n", body(i)));
            }
            p
        };
        let data = [
            Value::new_object(),
            Value::from_json_str(r#"{"anc": {"u": {"g0": true}, "w": {"g9": true, "g4": true}, "v": {"g1": false, "g3": true}}}"#).unwrap(),
        ];
        let probes = inputs(&[
            r#"{"p": "u", "a": "x", "c": "c0"}"#,
            r#"{"p": "w", "a": "x", "c": "c1"}"#,
            r#"{"p": "v", "a": "x", "c": "c1"}"#,
            r#"{"p": "g0", "a": "x", "c": "c0"}"#,
            r#"{"p": "g9", "a": "x", "c": "c1"}"#,
            r#"{"p": "g3", "a": "x", "c": "c1"}"#,
            r#"{"p": "nobody", "a": "x", "c": "c0"}"#,
            r#"{"p": 7}"#,
            "{}",
        ]);
        for n in [4, 10] {
            // Ascending and descending keys.
            for key in [|i: usize, _: usize| i, |i: usize, n: usize| n - 1 - i] {
                for policy in [
                    group(reflexive, n, &|i| {
                        format!("  rel(input.p, \"g{}\")", key(i, n))
                    }),
                    // Row columns.
                    group(reflexive, n, &|i| {
                        let k = key(i, n);
                        format!("  rel(input.p, \"g{k}\")\n  input.c == \"c{}\"", k % 2)
                    }),
                    // Duplicate conjuncts.
                    group(reflexive, n, &|i| {
                        format!(
                            "  input.a == \"x\"\n  rel(input.p, \"g{}\")\n  input.a == \"x\"",
                            key(i, n)
                        )
                    }),
                    group("", n, &|i| {
                        format!(
                            "  input.a == \"x\"\n  input.a == \"x\"\n  input.p == \"g{}\"",
                            key(i, n)
                        )
                    }),
                ] {
                    for d in &data {
                        two_way_sweep(&policy, d, &probes, 30 * n, true);
                    }
                }
                // Not reflexive: an early match is cheaper in the original.
                let policy = group("", n, &|i| {
                    format!("  data.anc[input.p][\"g{}\"]", key(i, n))
                });
                for d in &data {
                    two_way_sweep(&policy, d, &probes, 20 * n, false);
                }
            }
        }
    }

    /// `n` definitions as translated from a role policy with a group, a folder
    /// and an owner group each; only the owner groups are all different.
    fn owner_join_policy(prefix: &str, n: usize, owner_key: &dyn Fn(usize) -> usize) -> String {
        let mut p = String::from(
            "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.ancestors[c][p]\n",
        );
        for i in 0..n {
            p.push_str(&format!(
                "allow if {{\n{prefix}  within(input.p, \"p{}\")\n  within(input.r, \"f{}\")\n  data.entities[input.p].level >= 0\n  owner := data.entities[input.r].owner\n  data.entities[owner].level < 100\n  within(owner, \"g{}\")\n}}\n",
                i % 4,
                i % 3,
                owner_key(i)
            ));
        }
        p
    }

    /// The most selective relation is joined even if it is not the first
    /// varying conjunct, with the same results and errors in both modes and
    /// never more instructions than the original.
    #[test]
    fn selective_relation_after_other_varying_conjuncts() {
        let all: String = (0..24).map(|i| format!("\"g{i}\": true, ")).collect();
        let data = [
            // `o` is in every owner group: every row matches the join key.
            format!("{{{all} \"x\": true}}"),
            r#"{"g0": true}"#.to_string(),
            r#"{"g23": true, "g7": true}"#.to_string(),
            r#"{"g7": false}"#.to_string(),
            "5".to_string(),
        ]
        .map(|anc| {
            Value::from_json_str(&format!(
                r#"{{"entities": {{"u": {{"level": 1}}, "v": {{"level": "x"}}, "w": {{}}, "p0": {{"level": 0}},
                    "o": {{"level": 3}}, "g5": {{"level": 3}}, "q": {{"level": [1]}},
                    "r": {{"owner": "o"}}, "s": {{"owner": "g5"}}, "t": {{"owner": "q"}}, "n": {{}}}},
                  "ancestors": {{"u": {{"p0": true, "p3": true}}, "v": {{"p0": true}}, "w": {{"p1": true}},
                    "r": {{"f0": true, "f1": true, "f2": true}}, "s": {{"f2": true}}, "t": {{"f0": true}},
                    "n": {{"f0": true}}, "q": {{"g0": true}}, "o": {anc}}}}}"#
            ))
            .unwrap()
        });
        let mut probes = vec![Value::new_object()];
        for p in ["u", "v", "w", "p0", "nobody"] {
            for r in ["r", "s", "t", "n", "f0", "nothing"] {
                probes.extend(inputs(&[&format!(
                    r#"{{"p": "{p}", "r": "{r}", "a": "x"}}"#
                )]));
            }
        }
        probes.extend(inputs(&[
            r#"{"r": "r", "a": "x"}"#,
            r#"{"p": "u", "a": "x"}"#,
            r#"{"p": "u", "r": "r", "a": "y"}"#,
            r#"{"p": 1, "r": ["r"], "a": "x"}"#,
        ]));
        let keys: [&dyn Fn(usize) -> usize; 2] = [&|i| i, &|i| 23 - i];
        for key in keys {
            let policy = owner_join_policy("  input.a == \"x\"\n", 24, key);
            let (off, on) = (compile(&policy, false), compile(&policy, true));
            assert!(
                on.report
                    .iter()
                    .any(|l| l.contains("P4 `owner`") && l.contains("24 keys, 2 row columns")),
                "{:#?}",
                on.report
            );
            let stats = differential(&policy, &data, &probes, true);
            assert!(stats.true_results > 0);
            for d in &data {
                for input in &probes {
                    for mode in MODES {
                        let (a, b) = (
                            cost(&off.program, d, input, mode),
                            cost(&on.program, d, input, mode),
                        );
                        assert!(b <= a, "{a:?} -> {b:?} {mode:?} {input} {d}");
                    }
                }
            }
        }
    }

    /// Few definitions do not pay for computing the operands and the shared
    /// conjuncts first, so a less selective relation is joined, or none.
    #[test]
    fn late_join_needs_enough_definitions() {
        for n in 4..24 {
            for prefix in ["", "  input.a == \"x\"\n"] {
                let policy = owner_join_policy(prefix, n, &|i| i);
                let (off, on) = (compile(&policy, false), compile(&policy, true));
                for data in [
                    "{}",
                    r#"{"g3": true}"#,
                    r#"{"g0": true, "g1": true, "g2": true, "g3": true}"#,
                ] {
                    let data = Value::from_json_str(&format!(
                        r#"{{"entities": {{"u": {{"level": 1}}, "r": {{"owner": "o"}}, "o": {{"level": 1}}}},
                          "ancestors": {{"u": {{"p3": true}}, "r": {{"f0": true}}, "o": {data}}}}}"#
                    ))
                    .unwrap();
                    for input in inputs(&[
                        r#"{"p": "u", "r": "r", "a": "x"}"#,
                        r#"{"p": "z", "r": "r", "a": "x"}"#,
                        r#"{"r": "r", "a": "x"}"#,
                        r#"{"p": "u", "a": "x"}"#,
                        "{}",
                    ]) {
                        for mode in MODES {
                            let (a, b) = (
                                cost(&off.program, &data, &input, mode),
                                cost(&on.program, &data, &input, mode),
                            );
                            assert!(
                                b <= a,
                                "{n} {prefix:?}: {a:?} -> {b:?} {input} {data}\n{:#?}",
                                on.report
                            );
                        }
                    }
                }
            }
        }
    }
    /// Findings 9 and 10: conjuncts that would move before the relation join
    /// run even if no key is related, so costly ones prevent the lowering.
    #[test]
    fn costly_conjuncts_do_not_move_before_the_join() {
        let data = Value::from_json_str(r#"{"anc": {"u": {"g0": true, "g3": true}}}"#).unwrap();
        let probes = inputs(&[
            r#"{"p": "u", "a": "x", "c": "c0"}"#,
            r#"{"p": "u", "a": "x", "c": "c1"}"#,
            r#"{"p": "nobody", "a": "x", "c": "c0"}"#,
            r#"{"a": "x", "c": "c0"}"#,
        ]);
        for (costly, grouped) in [(1, true), (12, false)] {
            let mut policy = String::from("package t\nimport rego.v1\ndefault allow := false\nrel(a, b) if a == b\nrel(a, b) if data.anc[a][b]\n");
            for i in 0..4 {
                policy.push_str(&format!("allow if {{\n  rel(input.p, \"g{i}\")\n"));
                for j in 0..costly {
                    policy.push_str(&format!("  input.a != \"y{j}\"\n"));
                }
                policy.push_str(&format!("  input.c == \"c{}\"\n}}\n", i % 2));
            }
            two_way_sweep(&policy, &data, &probes, 160, grouped);
        }
    }
    /// The fallback to the weakest definition never makes evaluation exceed a
    /// limit that the original fits in.
    #[test]
    fn weakest_definition_fits_in_the_instruction_limit() {
        for first in [0_usize, 11] {
            let mut policy = String::from("package t\nimport rego.v1\ndefault allow := false\n");
            for k in 0..12_usize {
                let i = k.abs_diff(first);
                policy.push_str(&format!(
                    "allow if {{ input.ok; input.a + {i} < 20; input.m * 2 >= 0; input.n == {i} }}\n"
                ));
            }
            two_way_sweep(
                &policy,
                &Value::new_object(),
                &inputs(&[
                    r#"{"ok": true, "a": 1, "m": 1, "n": 0}"#,
                    r#"{"ok": true, "a": 1, "m": 1, "n": 11}"#,
                    r#"{"ok": true, "a": 15, "m": 1, "n": 11}"#,
                    r#"{"ok": true, "a": 1, "m": -1, "n": 0}"#,
                    r#"{"ok": true, "a": 1, "m": 1e308, "n": 99}"#,
                    r#"{"ok": true, "a": 50, "m": 1e308, "n": 0}"#,
                    r#"{"ok": false, "a": 1, "m": 1e308, "n": 0}"#,
                    "{}",
                ]),
                320,
                true,
            );
        }
    }

    /// Finding 6: duplicate conjuncts of a definition on its own are dropped,
    /// which only saves instructions; duplicate host calls are kept.
    #[test]
    fn single_definitions_drop_duplicate_conjuncts() {
        let policy = |call: &str| {
            format!("package t\nimport rego.v1\ndefault allow := false\nf(x) if x == 1\nallow if {{\n  x := input.a\n  {call}\n  x * 2 > 1\n  input.b == 2\n  {call}\n  x * 2 > 1\n  not input.c\n  not input.c\n}}\n")
        };
        for call in ["x == 1", "f(x)"] {
            let policy = policy(call);
            let (off, on) = (compile(&policy, false), compile(&policy, true));
            assert!(on.program.instructions.len() < off.program.instructions.len());
            two_way_sweep(
                &policy,
                &Value::new_object(),
                &inputs(&[
                    r#"{"a": 1, "b": 2}"#,
                    r#"{"a": 1, "b": 2, "c": true}"#,
                    r#"{"a": 1e308, "b": 2}"#,
                    r#"{"a": "x", "b": 2}"#,
                    "{}",
                ]),
                60,
                true,
            );
        }
        let mut engine = Engine::new();
        engine
            .add_policy("t.rego".to_string(), policy("f(x)"))
            .unwrap();
        engine.set_rule_grouping(true);
        let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
        for (host, lowered) in [(&[][..], true), (&[("f", 1)][..], false)] {
            let (program, report) =
                Compiler::compile_from_policy_with_rule_group_report(&compiled, &[ENTRY], host);
            assert!(program.is_ok());
            assert_eq!(is_grouped(&report), lowered, "{report:#?}");
        }
    }

    /// Finding 12: the report describes the plan that was used, which depends
    /// on the registered host-await builtins.
    #[test]
    fn report_matches_the_compiled_plan() {
        let mut engine = Engine::new();
        engine
            .add_policy("t.rego".to_string(), relation_policy("rel", &[""; 4]))
            .unwrap();
        engine.set_rule_grouping(true);
        let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY)).unwrap();
        assert!(engine.rule_grouping_report().is_empty());
        for (host, grouped) in [(&[][..], true), (&[("rel", 2)][..], false)] {
            let (program, report) =
                Compiler::compile_from_policy_with_rule_group_report(&compiled, &[ENTRY], host);
            assert!(program.is_ok());
            assert_eq!(is_grouped(&report), grouped, "{report:#?}");
        }
    }
}
