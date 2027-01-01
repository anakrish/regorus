// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Differential tests: decision plans vs the original instructions.

use crate::languages::rego::compiler::Compiler;
use crate::rvm::program::DeserializationResult;
use crate::rvm::vm::{ExecutionMode, RegoVM, VmError};
use crate::rvm::Program;
use crate::utils::limits::ExecutionTimerConfig;
use crate::{Engine, Value};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem;
use core::num::NonZeroU32;

const ENTRY: &str = "data.p.allow";

fn compile(policy: &str) -> Arc<Program> {
    let mut engine = Engine::new();
    engine
        .add_policy("p.rego".to_string(), policy.to_string())
        .expect("policy");
    let compiled = engine
        .compile_with_entrypoint(&ENTRY.into())
        .expect("compile");
    Compiler::compile_from_policy(&compiled, &[ENTRY]).expect("rvm compile")
}

fn interpret(policy: &str, data: &Value, input: &Value) -> Option<Value> {
    let mut engine = Engine::new();
    engine
        .add_policy("p.rego".to_string(), policy.to_string())
        .expect("policy");
    engine.add_data(data.clone()).expect("data");
    engine.set_input(input.clone());
    engine.eval_rule(ENTRY.to_string()).ok()
}

fn without_plans(program: &Program) -> Arc<Program> {
    let mut program = program.clone();
    program.derived.decision_plans.clear();
    Arc::new(program)
}

fn plan_count(program: &Program) -> usize {
    program.derived.decision_plans.iter().flatten().count()
}

fn json(text: &str) -> Value {
    Value::from_json_str(text).expect("json")
}

#[derive(Clone, Copy)]
struct Setup {
    strict: bool,
    mode: ExecutionMode,
    limit: usize,
    depth: usize,
}

impl Setup {
    const fn new(strict: bool, mode: ExecutionMode) -> Self {
        Self {
            strict,
            mode,
            limit: 100_000,
            depth: 17,
        }
    }

    fn vm(self, program: &Arc<Program>, data: &Value) -> RegoVM {
        let mut vm = RegoVM::new();
        vm.set_strict_builtin_errors(self.strict);
        vm.set_max_instructions(self.limit);
        vm.set_max_native_rule_call_depth(self.depth);
        vm.load_program(program.clone());
        #[cfg(all(feature = "bench-entry-fast", not(feature = "allocator-memory-limits")))]
        {
            // Measure decision plans against dispatch, not fused-entry accounting.
            vm.entry_plan = None;
        }
        vm.set_data(data.clone()).expect("data");
        vm.set_execution_mode(self.mode);
        vm
    }

    fn run(self, program: &Arc<Program>, data: &Value, input: &Value) -> Outcome {
        let mut vm = self.vm(program, data);
        vm.set_input(input.clone());
        let result = vm.execute();
        let outcome = Outcome {
            result,
            executed: vm.executed_instructions,
            state: visible_state(&vm),
        };
        let by_name = vm.execute_entry_point_by_name(ENTRY);
        assert_eq!(by_name, outcome.result, "by name, input {input}");
        assert_eq!(vm.executed_instructions, outcome.executed);
        #[cfg(feature = "bench-prepared-input")]
        {
            let prepared = vm.prepare_input(input.clone());
            assert_eq!(prepared.as_value(), input);
            vm.set_prepared_input(&prepared);
            assert_eq!(vm.execute(), outcome.result, "prepared, input {input}");
            assert_eq!(vm.executed_instructions, outcome.executed);
            assert_eq!(visible_state(&vm), outcome.state);
            // Leaves the state to compare below.
            let by_name = vm.execute_entry_point_by_name(ENTRY);
            assert_eq!(by_name, outcome.result, "prepared, input {input}");
        }
        Outcome {
            state: [outcome.state, visible_state(&vm)].concat(),
            ..outcome
        }
    }
}

/// What callers can read from the VM after an execution.
fn visible_state(vm: &RegoVM) -> String {
    format!(
        "{} {:?} {:?} {} {} {}",
        vm.get_pc(),
        vm.get_registers(),
        vm.execution_state(),
        vm.get_call_stack().len(),
        vm.get_loop_stack().len(),
        vm.get_cache_hits(),
    )
}

#[derive(Debug)]
struct Outcome {
    result: Result<Value, VmError>,
    executed: usize,
    state: String,
}

const SETUPS: [Setup; 4] = [
    Setup::new(false, ExecutionMode::RunToCompletion),
    Setup::new(true, ExecutionMode::RunToCompletion),
    Setup::new(false, ExecutionMode::Suspendable),
    Setup::new(true, ExecutionMode::Suspendable),
];

/// Asserts that plans change nothing but the instruction count, which must not
/// grow. With `limits`, also runs every smaller instruction limit: an execution
/// that would exceed it can get further with plans, to an outcome that the
/// original instructions have with a higher limit.
fn compare(
    planned: &Arc<Program>,
    original: &Arc<Program>,
    data: &Value,
    input: &Value,
    limits: bool,
) -> Value {
    let mut value = Value::Undefined;
    for setup in SETUPS {
        let expected = setup.run(original, data, input);
        let actual = setup.run(planned, data, input);
        assert_eq!(actual.result, expected.result, "input {input}");
        assert_eq!(actual.state, expected.state, "input {input}");
        assert!(
            actual.executed <= expected.executed,
            "{} instructions, originally {}; input {input}",
            actual.executed,
            expected.executed
        );
        value = actual.result.unwrap_or(Value::Undefined);
        if !limits {
            continue;
        }
        for limit in 0..=expected.executed {
            let limited = Setup { limit, ..setup };
            let original_result = limited.run(original, data, input).result;
            let is_limit =
                |error: &VmError| matches!(*error, VmError::InstructionLimitExceeded { .. });
            if original_result.as_ref().err().is_some_and(is_limit) {
                let result = limited.run(planned, data, input).result;
                if !result.as_ref().err().is_some_and(is_limit) {
                    assert_eq!(result, expected.result, "limit {limit}");
                }
                continue;
            }
            match limited.run(planned, data, input).result {
                Ok(result) => {
                    assert_eq!(Ok(&result), expected.result.as_ref(), "limit {limit}");
                }
                // The limit can be reached at a later instruction.
                Err(error) => assert_eq!(
                    Some(mem::discriminant(&error)),
                    original_result.err().as_ref().map(mem::discriminant),
                    "limit {limit}"
                ),
            }
        }
    }
    value
}

/// Runs `policy` on all inputs, comparing with the original instructions and,
/// without strict errors, the interpreter. Returns the last setup's results.
fn check(policy: &str, data: &str, inputs: &[&str]) -> Vec<Value> {
    let planned = compile(policy);
    assert!(plan_count(&planned) > 0, "expected a plan");
    let original = without_plans(&planned);
    let data = json(data);
    inputs
        .iter()
        .map(|input| {
            let input = json(input);
            compare(&planned, &original, &data, &input, true);
            let result = SETUPS[0].run(&planned, &data, &input);
            if let (Some(expected), Ok(actual)) = (interpret(policy, &data, &input), &result.result)
            {
                assert_eq!(*actual, expected, "interpreter, input {input}");
            }
            result.result.unwrap_or(Value::Undefined)
        })
        .collect()
}

const TRUE: Value = Value::Bool(true);
const FALSE: Value = Value::Bool(false);

const DOCUMENTS: &str = r#"
package p
import rego.v1
default allow := false
allow if { permit; not forbid }
in_entity(a, b) if a == b
in_entity(a, b) if data.ancestors[a][b]
read_actions := {"view", "list"}
write_actions := {"edit", "delete"}
is_document if input.resource.type == "document"
permit if { is_document; input.action in read_actions; in_entity(input.user, "viewers") }
permit if { is_document; input.action in write_actions; in_entity(input.user, input.resource.editors) }
permit if { input.action == "list"; in_entity(input.user, "admins") }
permit if { in_entity(input.user, "admins"); data.entities[input.user].level == 3 }
forbid if { data.entities[input.user].suspended }
forbid if { input.action in write_actions; data.entities[input.user].level < 2 }
forbid if { input.action == "delete"; not in_entity(input.user, "admins") }
"#;

#[test]
fn inlined_helpers_match_original() {
    let data = r#"{
        "entities": {"ann": {"level": 3}, "bob": {"level": 1}, "eve": {"level": 2, "suspended": true}, "odd": {"level": "x"}},
        "ancestors": {"ann": {"admins": true, "viewers": true}, "bob": {"viewers": true, "team": true}, "odd": {"team": true, "viewers": false}}
    }"#;
    let mut inputs = Vec::new();
    for user in [
        "\"ann\"",
        "\"bob\"",
        "\"eve\"",
        "\"odd\"",
        "\"viewers\"",
        "7",
    ] {
        for action in [
            "\"view\"",
            "\"list\"",
            "\"edit\"",
            "\"delete\"",
            "\"other\"",
            "3",
        ] {
            inputs.push(format!(
                r#"{{"user": {user}, "action": {action}, "resource": {{"type": "document", "editors": "team"}}}}"#
            ));
        }
        inputs.push(format!(r#"{{"user": {user}}}"#));
    }
    inputs.push("{}".to_string());
    inputs.push(r#""text""#.to_string());
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let results = check(DOCUMENTS, data, &inputs);
    assert!(results.contains(&TRUE) && results.contains(&FALSE));

    // The root rule runs as one plan: entry instructions plus entered bodies.
    let program = compile(DOCUMENTS);
    assert_eq!(plan_count(&program), 1);
    let run = |program: &Arc<Program>| {
        let input = json(inputs[2]);
        SETUPS[0].run(program, &json(data), &input).executed
    };
    assert!(run(&program).saturating_mul(4) < run(&without_plans(&program)));
}

#[test]
fn undefined_arguments_make_the_call_undefined() {
    let policy = r#"
package p
import rego.v1
constant(_) := 1
both(a, b) if { a == b }
both(_, b) if { b == "any" }
allow := "constant" if constant(input.missing)
else := "not" if not constant(input.x)
else := "both" if both(input.x, input.y)
else := "last" if constant(input.x) == 1
"#;
    let results = check(
        policy,
        "{}",
        &[
            "{}",
            r#"{"x": 1}"#,
            r#"{"x": 1, "y": "any"}"#,
            r#"{"y": "any"}"#,
            r#"{"missing": false}"#,
            r#"{"missing": null, "x": 2}"#,
        ],
    );
    let expected = ["not", "last", "both", "not", "constant", "constant"];
    assert_eq!(results, expected.map(Value::from));
}

/// Calls that are only tested are replaced by the guards of the function if an
/// undefined argument fails all of them.
#[test]
fn tested_calls_keep_their_meaning() {
    // Definitions of `f`, and whether the call is replaced.
    let functions = [
        ("f(a, b) if a == b\nf(a, b) if data.up[a][b]", true),
        ("f(a, b) if a == b\nf(a, b) if a != 2", false),
        ("f(a, b) if a == b\nf(a, b) if not data.up[a][b]", false),
        ("f(a, b) if a == b\nf(a, b) := 7 if data.up[a][b]", false),
        (
            "f(a, b) if a == b\nf(a, b) := false if data.up[a][b]",
            false,
        ),
        ("f(a, b) := false if a == b", false),
        ("f(a, b) if a < b\nf(a, b) if a == b", false),
        ("default f(_, _) := false\nf(a, b) if a == b", true),
        ("default f(_, _) := 1\nf(a, b) if a == b", true),
        ("f(a, b) if { a == b; a != 2 }", false),
        ("f(a, b) if data.up[a][b]\nf(a, b) if a == b", false),
        ("f(a, b) if g(a, b)\ng(a, b) if a == b", true),
    ];
    let inputs = [
        "{}",
        r#"{"x": "ann"}"#,
        r#"{"y": "ann"}"#,
        r#"{"x": "ann", "y": "ann"}"#,
        r#"{"x": "ann", "y": "team"}"#,
        r#"{"x": "ann", "y": "off"}"#,
        r#"{"x": 1, "y": 2}"#,
        r#"{"x": 2, "y": 2}"#,
        r#"{"x": 2, "y": "ann"}"#,
    ];
    let data = r#"{"up": {"ann": {"team": true, "off": false}}}"#;
    for (function, is_replaced) in functions {
        for test in ["f(input.x, input.y)", "not f(input.x, input.y)"] {
            let policy = format!(
                "package p\nimport rego.v1\n{function}\ndefault allow := false\nallow if {test}\n"
            );
            let planned = compile(&policy);
            let original = without_plans(&planned);
            for input in inputs {
                compare(&planned, &original, &json(data), &json(input), true);
            }
            // Unlike the interpreter, instructions ignore default functions.
            if !function.starts_with("default") {
                check(&policy, data, &inputs);
            }
            // Two instructions of the entry point and the definition of `allow`.
            let input = json(inputs[2]);
            let executed = SETUPS[0].run(&compile(&policy), &json(data), &input);
            assert_eq!(executed.executed, 3, "{policy}");
            let input = json(inputs[5]);
            let executed = SETUPS[0].run(&compile(&policy), &json(data), &input);
            assert_eq!(executed.executed == 3, is_replaced, "{policy}");
        }
    }
}

/// Objects made by the host can have an undefined key. A function does not run
/// for an undefined argument, but other lookups find the entry.
#[test]
fn undefined_keys_are_found_only_by_lookups_outside_calls() {
    let table: crate::value::Object = [(Value::Undefined, TRUE), ("a".into(), FALSE)]
        .into_iter()
        .collect();
    let large = (0..40).map(|index| (format!("k{index}").into(), TRUE));
    let large: crate::value::Object = large.chain([(Value::Undefined, TRUE)]).collect();
    let with_tables = |extra: Option<(&str, &str)>| {
        let tables = [
            ("table".into(), table.clone().into_value()),
            ("large".into(), large.clone().into_value()),
        ];
        let extra = extra.map(|(key, value)| (key.into(), value.into()));
        let object: crate::value::Object = tables.into_iter().chain(extra).collect();
        object.into_value()
    };
    let inputs = [None, Some(("key", "a")), Some(("key", "k1"))].map(with_tables);
    for test in [
        "f(input.key)",
        "not f(input.key)",
        "input.table[input.key]",
        "not data.large[input.key]",
    ] {
        for table in ["input.table", "data.table", "data.large"] {
            let policy = format!(
                "package p\nimport rego.v1\nf(x) if {table}[x]\ndefault allow := \"missing\"\nallow := \"matched\" if {test}\n"
            );
            let planned = compile(&policy);
            assert!(plan_count(&planned) > 0);
            let original = without_plans(&planned);
            let results = inputs
                .each_ref()
                .map(|input| compare(&planned, &original, &with_tables(None), input, true));
            match test {
                "f(input.key)" => assert_eq!(results[0], "missing".into()),
                "not f(input.key)" => assert_eq!(results[0], "matched".into()),
                _ => {}
            }
        }
    }
}

/// Definitions with the same constant value need not all run, also if a later
/// one would fail, exceed the limit or be an `else` body.
#[test]
fn definitions_after_a_settled_result_are_not_observable() {
    let functions = [
        "f(x) := true if x == 1\nf(x) := true if x < \"a\"",
        "f(x) := true if x < \"a\"\nf(x) := true if x == 1",
        "f(x) := 7 if x == 1\nf(x) := 7 if x < \"a\"\nelse := 7 if x > 0",
        "f(x) := 7 if x == 1\nf(x) := 7 if { x != 2; x < \"a\" }\nf(x) := 8 if x == 3",
        "f(x) := 7 if x == 1\nf(x) := 8 if x < 3",
    ];
    let inputs = [
        "{}",
        r#"{"x": 1}"#,
        r#"{"x": 2}"#,
        r#"{"x": 3}"#,
        r#"{"x": "a"}"#,
        r#"{"x": "A"}"#,
    ];
    for function in functions {
        // As a function, which has no early exit in the bytecode, and as rules.
        let rules = function.replace("f(x)", "f").replace("x ", "input.x ");
        for (definitions, call) in [(function, "f(input.x)"), (&rules, "f")] {
            let policy = format!(
                "package p\nimport rego.v1\n{definitions}\nallow := [{call}] if {call}\nelse := \"none\" if not {call}\n"
            );
            let planned = compile(&policy);
            let original = without_plans(&planned);
            for input in inputs {
                compare(&planned, &original, &json("{}"), &json(input), true);
            }
            let policy = format!(
                "package p\nimport rego.v1\n{definitions}\ndefault allow := false\nallow if {call}\n"
            );
            check(&policy, "{}", &inputs);
        }
    }
}

/// The guard that replaces a call is searched once, not for every use.
#[test]
fn plan_building_examines_called_definitions_once() {
    const COUNT: usize = 300;
    let mut policy = "package p\nimport rego.v1\ndefault allow := false\n".to_string();
    for index in 0..COUNT {
        policy += &format!("f(x) if data.t{index}[x]\n");
        policy += &format!("allow if {{ f(input.x); input.k{index} == {index} }}\n");
    }
    let program = compile(&policy);
    let rule = program
        .rule_infos
        .iter()
        .position(|info| info.name == ENTRY)
        .expect("rule");
    let mut decoded = 0;
    let mut builder = super::Builder::new(&program, &mut decoded).expect("builder");
    builder
        .call(u16::try_from(rule).expect("rule"), None)
        .expect("term");
    builder.simplify();
    let uses = builder.nodes.last().expect("node").definitions.len();
    assert_eq!(uses, COUNT);
    // The function and the rule itself.
    assert!(builder.guard_searches <= 2, "{}", builder.guard_searches);
}

/// The order of guards and of definitions with equal values is not observable.
#[test]
fn reordered_guards_keep_the_result() {
    let policy = r#"
package p
import rego.v1
slow(x) if { x.a; x.b }
slow(x) if { x.c < 3; x.a }
r if { slow(input); input.c < 2; input.kind == "k" }
r if { input.c < input.b; slow(input) }
r if { not slow(input); input.b }
s := 1 if { input.b < 1; input.kind == "k" }
s := 2 if { input.c < 1; input.kind == "k" }
allow := [1, 2][s] if { r; s }
else := "r" if r
else := "s" if s
"#;
    let mut inputs = Vec::new();
    for a in ["", r#""a": true, "#] {
        for b in ["", r#""b": true, "#, r#""b": 0, "#] {
            for c in ["", r#""c": "x", "#, r#""c": 0, "#] {
                for kind in ["k", "other"] {
                    inputs.push(format!(r#"{{{a}{b}{c}"kind": "{kind}"}}"#));
                }
            }
        }
    }
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let results = check(policy, "{}", &inputs);
    for expected in [Value::from("r"), Value::from("s"), Value::Undefined] {
        assert!(results.contains(&expected), "{expected}: {results:?}");
    }
}

#[test]
fn conflicts_are_undefined_without_the_default() {
    for prefix in ["", "default f(_) := 9\n", "default r := 9\n"] {
        let policy = format!(
            r#"
package p
import rego.v1
{prefix}
f(x) := 1 if x.a
f(x) := 2 if x.b
f(x) := 1 if x.c
r := 1 if input.a
r := 2 if input.b
r := 1 if input.c
allow := "f and r" if {{ f(input); r }}
else := "f" if f(input)
else := "r" if r
else := "none"
"#
        );
        // A default function may be unsupported; the results still match.
        let program = compile(&policy);
        let original = without_plans(&program);
        for bits in 0..8_u8 {
            let mut input = Value::new_object();
            for (bit, name) in ["a", "b", "c"].into_iter().enumerate() {
                if bits & (1 << bit) != 0 {
                    input
                        .as_object_mut()
                        .expect("object")
                        .insert(name.into(), TRUE);
                }
            }
            let result = compare(&program, &original, &Value::new_object(), &input, true);
            if bits & 3 == 3 {
                assert_eq!(result, Value::from("none"), "{prefix} {bits}");
            }
        }
    }
}

#[test]
fn defaults_and_else_chains_match_original() {
    let policy = r#"
package p
import rego.v1
default on := true
on := false if input.off
default off := false
off if input.off == true
default level := 0
level := 2 if input.level == "high"
else := 1 if input.level == "low"
level := 2 if input.level == "max"
only_default := true
pick(x) := "a" if x == "x"
else := "b" if x != "y"
allow := [1] if { off; level == 2 }
allow := [1] if { on; level == 1; only_default }
"#;
    // Array results are not supported, so only the helpers are planned.
    let results = check(
        &policy.replace("[1]", "\"yes\""),
        "{}",
        &[
            "{}",
            r#"{"off": true, "level": "high"}"#,
            r#"{"off": true, "level": "low"}"#,
            r#"{"off": false, "level": "low"}"#,
            r#"{"off": 1, "level": "max"}"#,
            r#"{"level": "low"}"#,
        ],
    );
    assert!(results.contains(&Value::from("yes")));
    check(
        policy,
        "{}",
        &[
            "{}",
            r#"{"off": true, "level": "max"}"#,
            r#"{"level": "low"}"#,
        ],
    );
}

#[test]
fn strict_comparison_errors_fail_the_same_body() {
    let policy = r#"
package p
import rego.v1
f(x) if x
f(_) if false
g(x) := x
low(x) if x < 10
allow := "a" if not f(input.x < 1)
else := "b" if { y := input.x > 5; input.skip }
else := "c" if not low(input.x)
else := "d" if g(input.x <= "m") == false
else := "e"
"#;
    check(
        policy,
        "{}",
        &[
            "{}",
            r#"{"x": 0}"#,
            r#"{"x": 7, "skip": true}"#,
            r#"{"x": 7}"#,
            r#"{"x": 70}"#,
            r#"{"x": "a"}"#,
            r#"{"x": "z", "skip": true}"#,
            r#"{"x": null}"#,
            r#"{"x": false}"#,
        ],
    );
}

#[test]
fn index_keeps_order_and_other_types() {
    let policy = r#"
package p
import rego.v1
is_read if input.action in {"get", "list"}
is_read if input.action == "head"
is_mixed if input.action in {"get", 4}
named if input.action in ["get", "put"]
allow := "x" if { is_read; input.n == 1 }
allow := "x" if { named; input.n == 2 }
allow := "y" if { input.action == "put"; input.n == 2; input.conflict }
allow := "x" if { is_mixed; input.n == 3 }
allow := "x" if { "get" == input.action; input.action == "put" }
allow := "x" if { not is_read; input.n == 4 }
allow := "x" if { input.action != "get"; input.n == 5 }
"#;
    let mut inputs = Vec::new();
    for action in [
        "\"get\"",
        "\"list\"",
        "\"head\"",
        "\"put\"",
        "\"no\"",
        "4",
        "null",
        "[\"get\"]",
    ] {
        for n in 1..6 {
            inputs.push(format!(r#"{{"action": {action}, "n": {n}}}"#));
        }
        inputs.push(format!(r#"{{"action": {action}, "n": 2, "conflict": 1}}"#));
    }
    inputs.push(r#"{"n": 4}"#.to_string());
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    check(policy, "{}", &inputs);
}

#[test]
fn constant_values_keep_their_representation() {
    let policy = r#"
package p
import rego.v1
one := 1
one_float := 1.0
table := {"a", "b"}
allow := one if input.n == 1
allow := one_float if input.n == 2
allow := table if input.n == 3
allow := "folded" if { input.n == 4; one == one_float; "a" in table; not "c" in table }
"#;
    let program = compile(policy);
    let original = without_plans(&program);
    for n in 1..5 {
        let input = json(&format!(r#"{{"n": {n}}}"#));
        let run = |program| {
            let result = SETUPS[0].run(program, &Value::Undefined, &input).result;
            result.expect("result").to_json_str().expect("json")
        };
        assert_eq!(run(&program), run(&original), "n = {n}");
    }
}

#[test]
fn call_depth_limits_match_original() {
    let mut policy =
        "package p\nimport rego.v1\nallow if { input.a; r1 }\nallow if r3\n".to_string();
    for level in 1..6 {
        policy.push_str(&format!("r{level} if r{}\n", level + 1));
    }
    policy.push_str("r6 if input.b\n");
    let program = compile(&policy);
    assert!(plan_count(&program) > 0);
    let original = without_plans(&program);
    for input in ["{}", r#"{"a": 1}"#, r#"{"a": 1, "b": 1}"#, r#"{"b": 1}"#] {
        for depth in 0..18 {
            for setup in SETUPS {
                let setup = Setup { depth, ..setup };
                let input = json(input);
                assert_eq!(
                    setup.run(&program, &Value::Undefined, &input).result,
                    setup.run(&original, &Value::Undefined, &input).result,
                    "depth {depth}"
                );
            }
        }
    }
}

#[test]
fn plans_mix_with_unsupported_rules() {
    let policy = r#"
package p
import rego.v1
trusted if input.org in {"one", "two"}
trusted if data.trusted[input.org]
member(u, g) if u == g
member(u, g) if data.groups[g][u]
allow if { trusted; some g in input.groups; member(input.user, g); count(input.groups) < 4 }
allow if { every g in input.groups { member(input.user, g) }; trusted }
"#;
    let data = r#"{"trusted": {"three": true}, "groups": {"g1": {"u": true}, "g2": {"v": true}}}"#;
    let results = check(
        policy,
        data,
        &[
            r#"{"org": "one", "user": "u", "groups": ["g2", "g1"]}"#,
            r#"{"org": "three", "user": "u", "groups": ["g1", "u"]}"#,
            r#"{"org": "four", "user": "u", "groups": ["g1"]}"#,
            r#"{"org": "two", "user": "w", "groups": ["g1", "g2"]}"#,
            r#"{"org": "two", "groups": []}"#,
            "{}",
        ],
    );
    assert_eq!(results[0], TRUE);
}

/// The code of two rules overlaps, so a call belongs to both of them.
#[test]
fn overlapping_recursive_rules_have_no_plans() {
    use crate::rvm::program::{RuleInfo, RuleType};
    use crate::rvm::Instruction;
    let rule = |name: &str, entry: u32| {
        let definitions = crate::Rc::new(Vec::from([Vec::from([entry])]));
        RuleInfo::new(name.to_string(), RuleType::Complete, definitions, 0, 2)
    };
    let init = Instruction::RuleInit {
        result_reg: 0,
        rule_index: 0,
    };
    let call = |rule_index| Instruction::CallRule {
        dest: 1,
        rule_index,
    };

    // Rule 0 calls itself; rule 1 starts at that call.
    let mut program = (*compile("package p\nallow := 1\n")).clone();
    program.instructions = Vec::from([init.clone(), call(0), Instruction::RuleReturn {}]);
    program.rule_infos = Vec::from([rule("data.p.a", 0), rule("data.p.b", 1)]);
    program.initialize_derived_plans();
    assert_eq!(plan_count(&program), 0);

    // Each rule calls the next one. Another rule starts at every call, which
    // hides the chain from a search that assigns each instruction to one rule.
    let count = 2_000_u16;
    let mut program = (*compile("package p\nallow := 1\n")).clone();
    program.instructions.clear();
    program.rule_infos.clear();
    for index in 0..count {
        let start = u32::from(index) * 3;
        program
            .rule_infos
            .push(rule(&format!("data.p.a{index}"), start));
        program.instructions.extend([
            init.clone(),
            call((index + 1).min(count - 1)),
            Instruction::RuleReturn {},
        ]);
    }
    for index in 0..count {
        let start = u32::from(index) * 3 + 1;
        program
            .rule_infos
            .push(rule(&format!("data.p.b{index}"), start));
    }
    program.initialize_derived_plans();
    assert_eq!(plan_count(&program), 0);
}

/// A failed guard skips the rest of a block, including an instruction that
/// restores a register. The next row or the code after the block sees that.
#[test]
fn registers_restored_after_a_guard_are_not_carried_over() {
    use crate::rvm::instructions::{GuardMode, LoopMode, LoopStartParams};
    use crate::rvm::Instruction;
    let base = compile("package p\nallow := input.flag\n");
    let is_init =
        |instruction: &&Instruction| matches!(**instruction, Instruction::RuleInit { .. });
    let init = base.instructions.iter().find(is_init).expect("rule");
    let Instruction::RuleInit { result_reg, .. } = *init else {
        unreachable!()
    };
    let index = |position: usize| u16::try_from(position).expect("index");
    let (input, saved, flag, previous, rows, row, found) = (10, 11, 12, 13, 14, 15, 16);
    let build = |restore: bool, in_loop: bool| {
        let mut program = (*base).clone();
        program.rule_infos[0].num_registers = 20;
        let key = index(program.add_literal("flag".into()));
        let array = index(program.add_literal(json("[1, 2]")));
        let start = program.instructions.len() + 1;
        let load = |dest| Instruction::IndexLiteral {
            dest,
            container: input,
            literal_idx: key,
        };
        let mut code = Vec::from([
            Instruction::LoadInput { dest: input },
            load(saved),
            load(flag),
            Instruction::Load {
                dest: rows,
                literal_idx: array,
            },
        ]);
        let head = code.len();
        let mut block = Vec::from([
            Instruction::Move {
                dest: previous,
                src: flag,
            },
            Instruction::LoadTrue { dest: flag },
            Instruction::Guard {
                register: previous,
                mode: GuardMode::Condition,
            },
        ]);
        if restore {
            block.push(Instruction::Move {
                dest: flag,
                src: saved,
            });
        }
        let body_start = start + head + 1;
        let loop_end = body_start + block.len() + 1;
        let params_index = program.add_loop_params(LoopStartParams {
            mode: LoopMode::Any,
            collection: rows,
            key_reg: row,
            value_reg: row,
            result_reg: found,
            body_start: index(body_start),
            loop_end: index(loop_end),
        });
        code.push(Instruction::LoopStart { params_index });
        code.append(&mut block);
        code.push(Instruction::LoopNext {
            body_start: index(body_start),
            loop_end: index(loop_end),
        });
        code.extend([
            Instruction::Move {
                dest: result_reg,
                src: if in_loop { found } else { flag },
            },
            Instruction::RuleReturn {},
        ]);
        let entry = u32::try_from(program.instructions.len()).expect("pc");
        program.instructions.push(init.clone());
        program.instructions.append(&mut code);
        program.rule_infos[0].definitions = crate::Rc::new(Vec::from([Vec::from([entry])]));
        program.initialize_derived_plans();
        Arc::new(program)
    };
    for (restore, in_loop) in [(true, true), (true, false), (false, true), (false, false)] {
        let program = build(restore, in_loop);
        let original = without_plans(&program);
        // The second row passes the guard and restores the flag.
        let unset = Value::from(in_loop || !restore);
        for (input, expected) in [(r#"{"flag": false}"#, unset), (r#"{"flag": true}"#, TRUE)] {
            let value = compare(&program, &original, &json("{}"), &json(input), true);
            assert_eq!(value, expected, "restore {restore}, in loop {in_loop}");
        }
    }
}

/// Plans only run in the run-to-completion mode, where responses are queued.
#[test]
fn queued_host_await_responses_are_used_in_the_same_order() {
    let program = compile(HOST_AWAIT);
    assert!(plan_count(&program) > 0);
    let original = without_plans(&program);
    let run = |program: &Arc<Program>, setup: Setup, input: &str, queue: &[(&str, &[&str])]| {
        let mut vm = setup.vm(program, &Value::new_object());
        let responses = queue.iter().map(|&(name, values)| {
            let values: Vec<Value> = values.iter().map(|value| json(value)).collect();
            (Value::from(name), values)
        });
        vm.set_host_await_responses(responses);
        vm.set_input(json(input));
        let result = vm.execute();
        (result, vm.executed_instructions, vm.host_await_responses)
    };
    let queues: [&[(&str, &[&str])]; 6] = [
        &[],
        &[("first", &[r#"{"status": "ok"}"#])],
        &[("second", &[r#"{"status": "ok"}"#])],
        &[
            ("first", &[r#"{"status": "ok"}"#, "1"]),
            ("second", &[r#"{"status": "fine"}"#, "2"]),
        ],
        &[
            ("first", &[r#"{"status": "bad"}"#]),
            ("second", &[r#"{"status": "fine"}"#]),
        ],
        &[("first", &[r#"{"status": "ok"}"#]), ("second", &["{}"])],
    ];
    let (mut fewer, mut later_errors, mut allowed) = (0, 0, 0);
    for setup in [SETUPS[0], SETUPS[1]] {
        for input in [r#"{"ready": 1, "kind": "a"}"#, r#"{"ready": 1}"#, "{}"] {
            for queue in queues {
                let expected = run(&original, setup, input, queue);
                let actual = run(&program, setup, input, queue);
                assert_eq!(actual.0, expected.0, "{input} {queue:?}");
                assert_eq!(actual.2, expected.2, "{input} {queue:?}");
                assert!(actual.1 <= expected.1);
                fewer += usize::from(actual.1 < expected.1);
                allowed += usize::from(expected.0 == Ok(TRUE));
                for limit in 0..=expected.1 {
                    let setup = Setup { limit, ..setup };
                    let original = run(&original, setup, input, queue);
                    let planned = run(&program, setup, input, queue);
                    match (&planned.0, &original.0) {
                        (
                            Err(VmError::InstructionLimitExceeded { .. }),
                            Err(VmError::InstructionLimitExceeded { .. }),
                        ) => {}
                        // Further than the original, to the outcome it has
                        // without the limit.
                        (_, Err(VmError::InstructionLimitExceeded { .. })) => {
                            later_errors += usize::from(planned.0.is_err());
                            assert_eq!(planned.0, expected.0, "limit {limit}");
                            assert_eq!(planned.2, expected.2, "limit {limit}");
                        }
                        _ => {
                            assert_eq!(planned.0, original.0, "limit {limit}");
                            assert_eq!(planned.2, original.2, "limit {limit}");
                        }
                    }
                }
            }
        }
    }
    assert!(fewer > 0 && later_errors > 0 && allowed > 0);
}

const HOST_AWAIT: &str = r#"
package p
import rego.v1
kind := "account" if input.kind == "a"
else := "other"
known(x) if x in {"ok", "fine"}
allow if {
    input.ready
    first := __builtin_host_await({"kind": kind}, "first")
    known(first.status)
    second := __builtin_host_await(first, "second")
    known(second.status)
}
"#;

/// Plans never run in the suspendable mode; having them must not matter.
#[test]
fn suspended_host_await_sequence_is_unchanged() {
    let program = compile(HOST_AWAIT);
    assert!(plan_count(&program) > 0);
    let original = without_plans(&program);
    let trace = |program: &Arc<Program>, input: &str, replies: [&str; 2]| {
        let mut vm = SETUPS[2].vm(program, &Value::new_object());
        vm.set_input(json(input));
        let mut trace = Vec::from([format!("{:?}", vm.execute())]);
        for reply in replies {
            trace.push(format!("{:?}", vm.execution_state()));
            trace.push(format!("{:?}", vm.resume(Some(json(reply)))));
        }
        trace
    };
    for input in [r#"{"ready": 1, "kind": "a"}"#, r#"{"ready": 1}"#, "{}"] {
        for replies in [
            [r#"{"status": "ok"}"#, r#"{"status": "fine"}"#],
            [r#"{"status": "bad"}"#, r#"{"status": "fine"}"#],
            [r#"{"status": "ok"}"#, "{}"],
        ] {
            assert_eq!(
                trace(&program, input, replies),
                trace(&original, input, replies)
            );
        }
    }
}

#[test]
fn lookups_find_keys_in_objects_of_any_size() {
    let policy = "package p\nimport rego.v1\nallow := data.table[input.key]\n";
    let program = compile(policy);
    assert!(plan_count(&program) > 0);
    let original = without_plans(&program);
    for size in [0, 1, 15, 16, 17, 40] {
        let mut table = Value::new_object();
        let entries = table.as_object_mut().expect("object");
        for index in 0..size {
            entries.insert(format!("key{index}").into(), Value::from(index));
            if index % 3 == 2 {
                entries.insert(Value::from(index), TRUE);
                entries.insert(Value::Null, FALSE);
            }
        }
        // `into_value` stores the entries as a sorted slice.
        let entries = mem::take(entries);
        let mut data = Value::new_object();
        data.as_object_mut()
            .expect("object")
            .insert("table".into(), entries.into_value());
        let mut keys: Vec<Value> = (0..=size).map(|i| format!("key{i}").into()).collect();
        keys.extend([
            Value::from(2),
            Value::from(3),
            Value::Null,
            TRUE,
            "".into(),
            "kez".into(),
        ]);
        for key in keys {
            let mut input = Value::new_object();
            input
                .as_object_mut()
                .expect("object")
                .insert("key".into(), key);
            compare(&program, &original, &data, &input, false);
        }
    }
}

/// Constant paths are resolved when data is set, whatever they lead to.
#[test]
fn computed_keys_work_below_any_constant_path() {
    let policy = r#"
package p
import rego.v1
default allow := "none"
allow := data.a["b"][1][input.key]
"#;
    assert_eq!(compile(policy).derived.data_paths.len(), 1);
    let inputs = [
        r#"{"key": "x"}"#,
        r#"{"key": 0}"#,
        r#"{"key": [1]}"#,
        r#"{"key": null}"#,
        "{}",
    ];
    for (data, expected) in [
        (r#"{"a": {"b": [0, {"x": 5}]}}"#, ["5", "none"]),
        (r#"{"a": {"b": [0, ["x"]]}}"#, ["none", "x"]),
        (r#"{"a": {"b": {"x": 5}}}"#, ["none", "none"]),
        (r#"{"a": {"b": [0, "x"]}}"#, ["none", "none"]),
        (r#"{"a": {"b": [0]}}"#, ["none", "none"]),
        (r#"{"a": null}"#, ["none", "none"]),
        ("{}", ["none", "none"]),
    ] {
        let results = check(policy, data, &inputs);
        for (result, expected) in results.iter().zip(expected) {
            assert_eq!(result.to_string().trim_matches('"'), expected, "{data}");
        }
    }
}

/// Executions with and without the normal setup can follow each other.
#[test]
fn planned_entry_points_leave_no_state_behind() {
    let policy = "package p\nallow := input.a\n";
    let program = compile(policy);
    let original = without_plans(&program);
    let inputs = ["{\"a\": 1}", "{}", "{\"a\": [2]}"].map(json);
    let traces = [&program, &original].map(|program| {
        let mut vm = SETUPS[0].vm(program, &json("{}"));
        let mut trace = Vec::new();
        for round in 0..420 {
            vm.set_input(inputs.get(round % 3).expect("input").clone());
            vm.set_step_mode(round % 4 == 1);
            vm.set_execution_mode(match round % 5 {
                2 => ExecutionMode::Suspendable,
                _ => ExecutionMode::RunToCompletion,
            });
            vm.set_max_instructions(if round % 7 == 3 { 2 } else { 1000 });
            let timer = (round % 6 == 5).then(|| ExecutionTimerConfig {
                limit: core::time::Duration::from_secs(3600),
                check_interval: NonZeroU32::MIN,
            });
            vm.set_execution_timer_config(timer);
            if round % 11 == 4 {
                vm.set_base_register_count(8 + round % 3);
            }
            let result = match round % 2 {
                0 => vm.execute(),
                _ => vm.execute_entry_point_by_name(ENTRY),
            };
            // The limit can be reached at a later instruction.
            trace.push(match result {
                Err(VmError::InstructionLimitExceeded { .. }) => "limit".to_string(),
                _ => format!("{result:?} {}", visible_state(&vm)),
            });
        }
        trace
    });
    assert_eq!(traces[0], traces[1]);
}

/// What a planned execution depends on can change before every execution.
#[test]
fn planned_entry_points_follow_data_inputs_and_strictness() {
    let policy = r#"
package p
import rego.v1
f(x) if data.t[x] < 3
f(x) if data.t[x] == "on"
f(x) if data.t[x] == input.word
g(x) := data.t[x]
allow := g(input.k) if f(input.k)
else := "owner" if input.k == data.owner
else := "none" if not g(input.k)
else := "rest"
"#;
    let program = compile(policy);
    let original = without_plans(&program);
    let entry = program.get_entry_point(ENTRY).expect("entry point");
    let Some(&crate::rvm::Instruction::CallRule { rule_index, .. }) =
        program.instructions.get(entry)
    else {
        panic!("expected a call");
    };
    let plan = program.derived.decision_plans.get(usize::from(rule_index));
    assert!(
        plan.is_some_and(Option::is_some),
        "the entry rule is planned"
    );

    let inputs = [
        r#"{"k": "a", "word": "red"}"#,
        r#"{"k": "b", "word": "blue"}"#,
        r#"{"k": "c", "word": "red"}"#,
        r#"{"k": "b"}"#,
        "{}",
    ]
    .map(json);
    // Large enough for tables, in which the same keys have other positions.
    let large = |fillers: usize, entries: &str| {
        let fillers: String = (0..fillers)
            .map(|index| format!("\"a{index}\": {index}, "))
            .collect();
        json(&format!(
            "{{\"t\": {{{fillers}{entries}}}, \"owner\": \"b\"}}"
        ))
    };
    let data = [
        large(20, r#""a": 1, "b": "on""#),
        large(25, r#""a": null, "c": 2"#),
        large(30, r#""b": [], "c": "red""#),
        json(r#"{"t": {"a": "red", "b": "blue", "c": "blue"}, "owner": "c"}"#),
        json("{}"),
    ];
    let traces = [&program, &original].map(|program| {
        let is_planned = plan_count(program) > 0;
        let mut vm = SETUPS[0].vm(program, &data[0]);
        assert!(vm.data_tables.iter().any(Option::is_some));
        #[cfg(feature = "bench-prepared-input")]
        assert_eq!(vm.address_tables.iter().any(Option::is_some), is_planned);
        let mut trace = Vec::new();
        let mut rng = Lcg(7);
        for _ in 0..1000 {
            if rng.below(3) == 0 {
                let data = data.get(rng.below(data.len())).expect("data").clone();
                vm.set_data(data).expect("data");
            }
            if rng.below(3) == 0 {
                vm.set_strict_builtin_errors(rng.below(2) == 0);
            }
            let input = inputs.get(rng.below(inputs.len())).expect("input");
            match rng.below(3) {
                // Keeps the input, which can be one prepared for other data.
                0 => {}
                #[cfg(feature = "bench-prepared-input")]
                1 => {
                    let prepared = vm.prepare_input(input.clone());
                    vm.set_prepared_input(&prepared);
                    assert_eq!(vm.input_is_prepared, is_planned);
                }
                _ => vm.set_input(input.clone()),
            }
            let result = vm.execute();
            // The original instructions reset this.
            assert_eq!(vm.planned_register.is_some(), is_planned);
            trace.push(format!("{result:?} {}", visible_state(&vm)));
        }
        trace
    });
    for (round, (planned, original)) in traces[0].iter().zip(&traces[1]).enumerate() {
        assert_eq!(planned, original, "round {round}");
    }
    // Comparing null with a number makes the definition fail only if errors are
    // strict: "a" then gives "rest" instead of null.
    for result in [
        "1",
        "2",
        "null",
        "\"on\"",
        "\"red\"",
        "\"blue\"",
        "\"owner\"",
        "\"none\"",
        "\"rest\"",
    ] {
        let result = format!("{:?} ", Ok::<_, VmError>(json(result)));
        assert!(
            traces[0].iter().any(|entry| entry.starts_with(&result)),
            "{result}"
        );
    }
}

/// Entry points that leave their result in different registers.
#[test]
fn planned_entry_points_clear_the_previous_result() {
    use crate::rvm::Instruction;
    const OTHER: &str = "data.p.other";
    let mut engine = Engine::new();
    let policy = "package p\nallow := input.a\nother := input.a if input.a\n".to_string();
    engine
        .add_policy("p.rego".to_string(), policy)
        .expect("policy");
    let compiled = engine
        .compile_with_entrypoint(&ENTRY.into())
        .expect("compile");
    let program = Compiler::compile_from_policy(&compiled, &[ENTRY, OTHER]).expect("rvm compile");
    let mut program = (*program).clone();
    let pc = program.get_entry_point(OTHER).expect("entry point");
    let Some(
        &mut [Instruction::CallRule { ref mut dest, .. }, Instruction::Return { ref mut value }],
    ) = program.instructions.get_mut(pc..pc + 2)
    else {
        panic!("expected a call");
    };
    (*dest, *value) = (*dest + 1, *value + 1);
    program.initialize_derived_plans();
    assert_eq!(plan_count(&program), 2);
    let program = Arc::new(program);
    let traces = [program.clone(), without_plans(&program)].map(|program| {
        let mut vm = SETUPS[0].vm(&program, &json("{}"));
        let mut trace = Vec::new();
        for (round, name) in [ENTRY, OTHER, OTHER, ENTRY, ENTRY].iter().enumerate() {
            vm.set_input(json(&format!("{{\"a\": {round}}}")));
            let result = vm.execute_entry_point_by_name(name);
            trace.push(format!("{result:?} {}", visible_state(&vm)));
        }
        trace
    });
    assert_eq!(traces[0], traces[1]);
}

/// The tables over large objects follow the data and the program.
#[test]
fn replaced_data_and_programs_use_new_tables() {
    let data = |first: usize, count: usize| {
        let entries = (first..first + count).map(|i| (format!("k{i}").into(), Value::from(i)));
        let table = entries.collect::<crate::value::Object>().into_value();
        let data: crate::value::Object = [("t".into(), table.clone()), ("u".into(), table)]
            .into_iter()
            .collect();
        data.into_value()
    };
    let policy = |name: &str| format!("package p\nallow := data.{name}[input.k]\n");
    let program = compile(&policy("t"));
    assert_eq!(program.derived.data_paths, [Vec::from(["t".into()])]);
    let other = compile("package p\nallow := data.other[input.k]\n");
    let mut vm = SETUPS[0].vm(&program, &data(0, 50));
    let get = |vm: &mut RegoVM, key: &str| {
        vm.set_input(json(&format!("{{\"k\": \"{key}\"}}")));
        vm.execute().expect("result")
    };
    assert_eq!(get(&mut vm, "k49"), Value::from(49));
    assert_eq!(get(&mut vm, "k50"), Value::Undefined);
    for (first, count) in [(10, 50), (10, 20), (55, 3), (0, 400)] {
        vm.set_data(data(first, count)).expect("data");
        for index in [0, 10, 29, 30, 49, 55, 57, 59, 399] {
            let expected = match (first..first + count).contains(&index) {
                true => Value::from(index),
                false => Value::Undefined,
            };
            assert_eq!(get(&mut vm, &format!("k{index}")), expected);
        }
    }
    vm.load_program(other);
    assert_eq!(get(&mut vm, "k49"), Value::Undefined);
    vm.load_program(compile(&policy("u")));
    assert_eq!(get(&mut vm, "k49"), Value::from(49));
}

#[test]
fn reused_vm_sees_new_input_and_data() {
    let program = compile(DOCUMENTS);
    let mut vm = SETUPS[0].vm(&program, &Value::new_object());
    for (level, action, expected) in [
        (3, "view", TRUE),
        (1, "view", FALSE),
        (3, "other", TRUE),
        (2, "delete", FALSE),
    ] {
        vm.set_data(json(&format!(
            r#"{{"entities": {{"ann": {{"level": {level}}}}}, "ancestors": {{"ann": {{"admins": true}}}}}}"#
        )))
        .expect("data");
        vm.set_input(json(&format!(r#"{{"user": "ann", "action": "{action}"}}"#)));
        assert_eq!(vm.execute(), Ok(expected), "{level} {action}");
    }
}

#[test]
fn plans_are_rebuilt_after_loading_and_ignored_when_stale() {
    let program = compile(DOCUMENTS);
    let bytes = program.serialize_binary().expect("serialize");
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&bytes).expect("deserialize")
    else {
        panic!("incomplete program");
    };
    let text = program.serialize_json().expect("serialize");
    let from_json = Program::deserialize_json(&text).expect("deserialize");
    for restored in [binary, from_json] {
        assert_eq!(plan_count(&restored), plan_count(&program));
    }

    let mut edited = (*program).clone();
    let position = edited
        .literals
        .iter()
        .position(|literal| *literal == Value::from("list"))
        .expect("literal");
    edited.literals[position] = Value::from("browse");
    let mut with_loop = (*program).clone();
    with_loop
        .instruction_data
        .add_loop_params(crate::rvm::instructions::LoopStartParams {
            mode: crate::rvm::instructions::LoopMode::Any,
            collection: 0,
            key_reg: 0,
            value_reg: 0,
            result_reg: 0,
            body_start: 0,
            loop_end: 0,
        });
    for (program, is_current) in [(&*program, true), (&edited, false), (&with_loop, false)] {
        assert_eq!(program.derived.is_current(program), is_current);
    }
    let edited = Arc::new(edited);
    let data = json(r#"{"ancestors": {"ann": {"admins": true}}}"#);
    for (action, expected) in [("list", FALSE), ("browse", TRUE)] {
        let input = json(&format!(r#"{{"user": "ann", "action": "{action}"}}"#));
        assert_eq!(SETUPS[0].run(&edited, &data, &input).result, Ok(expected));
    }
}

#[test]
fn undefined_folded_values_fall_to_the_next_body_or_default() {
    for (tail, expected) in [
        ("else := k.foo", FALSE),
        ("else := k.foo if true\nelse := 5", Value::from(5)),
        ("else := k.a.b", FALSE),
        ("else := k.a", Value::from(7)),
        ("else := f(k.foo)", FALSE),
    ] {
        let policy = format!(
            "package p\nimport rego.v1\nk := {{\"a\": 7}}\nf(x) := x\ndefault allow := false\nallow := 1 if false\n{tail}\n"
        );
        let results = check(&policy, "{}", &["{}"]);
        assert_eq!(results, [expected], "{tail}");
    }
    let empty = "package p\nimport rego.v1\nk := {}\ndefault allow := false\nallow := 1 if false\nelse := k.foo\n";
    assert_eq!(check(empty, "{}", &["{}"]), [FALSE]);
}

#[test]
fn parameters_are_checked_once_per_definition() {
    let mut policy = String::from(
        "package p\nimport rego.v1\ndefault allow := false\nallow if f(input.x)\nf(1) := 0 if input.first\n",
    );
    for value in 1..10 {
        policy.push_str(&format!("else := {value} if input.a\n"));
    }
    policy.push_str("else := 10\n");
    let results = check(
        &policy,
        "{}",
        &[
            r#"{"x": 2}"#,
            r#"{"x": 1}"#,
            r#"{"x": 1, "first": true}"#,
            r#"{"x": 1, "a": true}"#,
            "{}",
        ],
    );
    assert_eq!(results, [FALSE, TRUE, TRUE, TRUE, FALSE]);
    let program = compile(&policy);
    let limited = Setup {
        limit: 13,
        ..SETUPS[0]
    };
    let result = limited.run(&program, &json("{}"), &json(r#"{"x": 2}"#));
    assert_eq!(result.result, Ok(FALSE));
}

#[test]
fn else_bodies_see_parameters() {
    let policy = r#"
package p
import rego.v1
f(a, b, "k") := a if a == input.want
else := b if b == input.want
else := "both" if { a == 1; b == 2 }
f(a, _, "other") := a
allow := f(input.a, input.b, input.name)
"#;
    let results = check(
        policy,
        "{}",
        &[
            r#"{"a": 1, "b": 2, "name": "k", "want": 1}"#,
            r#"{"a": 1, "b": 2, "name": "k", "want": 2}"#,
            r#"{"a": 1, "b": 2, "name": "k"}"#,
            r#"{"a": 1, "b": 3, "name": "k"}"#,
            r#"{"a": 1, "b": 2, "name": "other"}"#,
            r#"{"a": 1, "b": 2, "name": "none"}"#,
            r#"{"a": 1, "name": "other"}"#,
        ],
    );
    let expected = [
        Value::from(1),
        Value::from(2),
        "both".into(),
        Value::Undefined,
        Value::from(1),
        Value::Undefined,
        Value::Undefined,
    ];
    assert_eq!(results, expected);
}

#[test]
fn plans_are_stale_after_changing_the_representation_of_a_number() {
    let big = 9_007_199_254_740_992_u64;
    let float = Value::from(9_007_199_254_740_992.0_f64);
    let nest = |number: &Value| {
        let mut object = Value::new_object();
        object
            .as_object_mut()
            .expect("object")
            .insert("n".into(), Value::from(Vec::from([number.clone()])));
        object
    };
    for (rule, before, after) in [
        ("k := 9007199254740992", Value::from(big), float.clone()),
        (
            "o := {\"n\": [9007199254740992]}\nk := o.n[0]",
            nest(&Value::from(big)),
            nest(&float),
        ),
    ] {
        let policy = format!("package p\nimport rego.v1\n{rule}\nallow := k + input.x\n");
        let program = compile(&policy);
        assert!(plan_count(&program) > 0, "{rule}");
        let mut edited = (*program).clone();
        let position = edited
            .literals
            .iter()
            .position(|literal| *literal == before)
            .expect("literal");
        edited.literals[position] = after;
        let original = without_plans(&edited);
        let edited = Arc::new(edited);
        let run = |program| {
            let result = SETUPS[0].run(program, &Value::Undefined, &json(r#"{"x": 1}"#));
            result.result.expect("result").to_json_str().expect("json")
        };
        assert_ne!(run(&program), run(&edited), "{rule}");
        assert_eq!(run(&edited), run(&original), "{rule}");
    }
}

/// Deterministic pseudo-random generator.
struct Lcg(u64);

impl Lcg {
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn below(&mut self, count: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).expect("index") % count
    }
}

const VALUES: [&str; 8] = ["\"a\"", "\"b\"", "\"c\"", "1", "2", "true", "false", "null"];
const PATHS: [&str; 8] = [
    "c.a",
    "c.b",
    "c.none",
    "input.k",
    "input.x",
    "input.y.z",
    "data.d[input.k]",
    "data.d.a.b",
];

/// An expression over `variables`, calling rules and functions of lower levels.
fn expression(rng: &mut Lcg, level: usize, variables: &[&str], nesting: usize) -> String {
    match rng.below(if nesting == 0 { 3 } else { 9 }) {
        0 => rng.pick(&VALUES).to_string(),
        1 if !variables.is_empty() => rng.pick(variables).to_string(),
        1 | 2 | 3 => rng.pick(&PATHS).to_string(),
        4 if level > 0 => format!("r{}", rng.below(level)),
        4 | 5 if level > 0 => {
            let first = expression(rng, level, variables, 0);
            let second = expression(rng, level, variables, 0);
            format!("f{}({first}, {second})", rng.below(level))
        }
        4 | 5 | 6 => {
            let operator = rng.pick(&["<", "<=", ">", ">="]);
            let left = expression(rng, level, variables, 0);
            format!(
                "({left} {operator} {})",
                expression(rng, level, variables, 0)
            )
        }
        7 => {
            let set = rng.pick(&[
                "{\"a\", \"b\"}",
                "[\"b\", \"c\"]",
                "{\"a\", 1}",
                "data.list",
            ]);
            format!("({} in {set})", expression(rng, level, variables, 0))
        }
        _ => {
            let operator = rng.pick(&["==", "!="]);
            let left = expression(rng, level, variables, 0);
            format!(
                "({left} {operator} {})",
                expression(rng, level, variables, 0)
            )
        }
    }
}

fn body(rng: &mut Lcg, level: usize, variables: &[&str]) -> String {
    let mut statements = Vec::new();
    for _ in 0..=rng.below(3) {
        let statement = match rng.below(6) {
            0 | 1 => format!("input.k == {}", rng.pick(&VALUES)),
            2 => format!("input.k in {}", rng.pick(&["{\"a\", \"b\"}", "{\"b\", 2}"])),
            3 => format!("not {}", expression(rng, level, variables, 2)),
            _ => expression(rng, level, variables, 2),
        };
        statements.push(statement);
    }
    statements.join("; ")
}

/// Parameter patterns of the functions and their variables.
const PARAMETERS: [(&str, &[&str]); 6] = [
    ("(p, q)", &["p", "q"]),
    ("(p, q)", &["p", "q"]),
    ("(p, \"a\")", &["p"]),
    ("(1, q)", &["q"]),
    ("(\"b\", \"a\")", &[]),
    ("(true, _)", &[]),
];

fn definitions(rng: &mut Lcg, level: usize, name: &str, is_function: bool) -> String {
    let mut text = String::new();
    if !is_function && rng.below(3) == 0 {
        text.push_str(&format!("default {name} := {}\n", rng.pick(&VALUES)));
    }
    let same = rng.pick(&VALUES);
    for _ in 0..=rng.below(4) {
        let (parameters, variables) = if is_function {
            PARAMETERS[rng.below(PARAMETERS.len())]
        } else {
            ("", &[][..])
        };
        let value = match rng.below(6) {
            0 => rng.pick(&VALUES).to_string(),
            1 => expression(rng, level, variables, 0),
            _ => same.to_string(),
        };
        let condition = body(rng, level, variables);
        text.push_str(&format!(
            "{name}{parameters} := {value} if {{ {condition} }}\n"
        ));
        let bodies = rng.below(10);
        for _ in 6..bodies {
            let condition = body(rng, level, variables);
            let value = expression(rng, level, variables, 0);
            text.push_str(&format!("else := {value} if {{ {condition} }}\n"));
        }
        if bodies > 7 {
            text.push_str(&format!("else := {}\n", rng.pick(&PATHS)));
        }
    }
    text
}

#[test]
fn random_policies_match_original() {
    let count = if cfg!(miri) { 2 } else { 150 };
    let mut rng = Lcg(20_240_607);
    let datas = [
        json(r#"{"d": {"a": {"b": "a"}, "b": 1, "c": true}, "list": ["a", 1, null]}"#),
        json("{}"),
    ];
    let (mut planned, mut cheaper, mut values) = (0_usize, 0_usize, Vec::new());
    for _ in 0..count {
        let mut policy = "package p\nimport rego.v1\nc := {\"a\": \"a\", \"b\": 1}\n".to_string();
        for level in 0..3 {
            policy.push_str(&definitions(&mut rng, level, &format!("r{level}"), false));
            policy.push_str(&definitions(&mut rng, level, &format!("f{level}"), true));
        }
        policy.push_str(&definitions(&mut rng, 3, "allow", false));
        let mut engine = Engine::new();
        // Some combinations are rejected, e.g. constant conflicts.
        if engine
            .add_policy("p.rego".to_string(), policy.clone())
            .is_err()
            || engine.compile_with_entrypoint(&ENTRY.into()).is_err()
        {
            continue;
        }
        let program = compile(&policy);
        let original = without_plans(&program);
        planned += usize::from(plan_count(&program) > 0);
        for round in 0..8 {
            let mut input = String::from("{");
            for name in ["k", "x"] {
                if rng.below(6) != 0 {
                    input.push_str(&format!("\"{name}\": {}, ", rng.pick(&VALUES)));
                }
            }
            input.push_str(&format!("\"y\": {{\"z\": {}}}}}", rng.pick(&VALUES)));
            let input = json(&input);
            let data = &datas[usize::from(round == 7)];
            let run = |program: &Arc<Program>| SETUPS[0].run(program, data, &input);
            let (on, off) = (run(&program), run(&original));
            assert_eq!(on.result, off.result, "input {input}\n{policy}");
            cheaper += usize::from(on.executed < off.executed);
            let value = compare(&program, &original, data, &input, round == 0);
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }
    if !cfg!(miri) {
        assert!(planned > 120, "{planned} policies with plans");
        assert!(cheaper > 750, "{cheaper} cheaper runs");
        assert!(values.len() > 7, "{values:?}");
    }
}

#[cfg(feature = "bench-prepared-input")]
mod prepared_input {
    use super::*;
    use crate::value::{Object, Set};
    use crate::Rc;

    fn run(vm: &mut RegoVM, input: &crate::rvm::vm::PreparedInput) -> Value {
        vm.set_prepared_input(input);
        vm.execute().expect("result")
    }

    fn text(value: &Value) -> &Rc<str> {
        let Value::String(ref text) = *value else {
            unreachable!("{value}")
        };
        text
    }

    #[test]
    fn prepared_values_are_equal_and_share_strings() {
        let program = compile("package p\nallow := data.t[input.k]\n");
        let vm = SETUPS[0].vm(&program, &json(r#"{"t": {"known": 1}, "list": ["known"]}"#));
        let set: Set = ["known".into(), "b".into(), Value::from(1), json("[\"b\"]")]
            .into_iter()
            .collect();
        let input: Object = [
            (
                "known".into(),
                json(r#"["known", "only here", "only here", ""]"#),
            ),
            (
                Value::from(1.5),
                json(r#"[9007199254740992, 9007199254740992.0, 1e2, 1]"#),
            ),
            (json(r#"{"known": null}"#), set.into_value()),
            (Value::Null, TRUE),
        ]
        .into_iter()
        .collect();
        let input = input.into_value();
        let prepared = vm.prepare_input(input.clone());
        assert_eq!(*prepared.as_value(), input);
        // Includes the order and the representation of numbers.
        let value = prepared.into_value();
        assert_eq!(format!("{value:?}"), format!("{input:?}"));
        assert_eq!(value.to_json_str().ok(), input.to_json_str().ok());

        let list = &value["known"];
        let object = value.as_object().expect("object");
        let key = object.keys().find(|key| **key == "known".into());
        assert!(Rc::ptr_eq(text(key.expect("key")), text(&list[0])));
        assert!(Rc::ptr_eq(text(&vm.data["list"][0]), text(&list[0])));
        assert!(Rc::ptr_eq(text(&list[1]), text(&list[2])));
    }

    /// Strings of an input prepared for other data are other allocations.
    #[test]
    fn inputs_prepared_for_another_domain_are_ordinary_inputs() {
        let policy = "package p\nimport rego.v1\ndefault allow := false\nallow if { input.a == data.b; input.c in {\"x\", \"y\"}; data.t[input.a] }\n";
        let data = || json(r#"{"b": "same", "t": {"same": true}}"#);
        let (program, other) = (compile(policy), compile(policy));
        let mut vm = SETUPS[0].vm(&program, &data());
        let prepared = vm.prepare_input(json(r#"{"a": "same", "c": "x"}"#));
        assert_eq!(run(&mut vm, &prepared), TRUE);
        assert!(vm.input_is_prepared);

        vm.set_data(data()).expect("data");
        assert!(!vm.input_is_prepared);
        assert_eq!(vm.execute(), Ok(TRUE));
        assert_eq!(run(&mut vm, &prepared), TRUE);
        let prepared = vm.prepare_input(prepared.into_value());
        assert_eq!(run(&mut vm, &prepared), TRUE);
        vm.load_program(other.clone());
        assert_eq!(vm.execute(), Ok(TRUE));
        assert_eq!(run(&mut vm, &prepared), TRUE);

        let mut other_vm = SETUPS[0].vm(&other, &data());
        assert_eq!(run(&mut other_vm, &prepared), TRUE);
        assert!(!other_vm.input_is_prepared);
        let unused = other_vm.prepare_input(json("{}"));
        other_vm.set_prepared_input(&unused);
        other_vm.set_input(prepared.into_value());
        assert_eq!(other_vm.execute(), Ok(TRUE));
    }

    /// Code without a plan passes strings it has made to functions with one.
    #[test]
    fn strings_made_at_run_time_are_compared_by_text() {
        let policy = r#"
package p
import rego.v1
name := concat("", ["a", input.suffix])
is_input(x) if x == input.name
is_data(x) if data.names[x]
is_rule(x) if x == name
allow := [is_input(name), is_data(name), is_rule("ab"), name == input.name] if name
"#;
        let data = r#"{"names": {"ab": true}}"#;
        let input = r#"{"name": "ab", "suffix": "b"}"#;
        let results = check(policy, data, &[input]);
        assert_eq!(results, [json("[true, true, true, true]")]);
    }

    #[test]
    fn documents_over_the_limits_are_not_rewritten() {
        let deep = (0..70).fold(json("\"end\""), |value, _| Value::from(Vec::from([value])));
        let document = |key: &str| {
            let object: Object = [(key.into(), "same".into()), ("deep".into(), deep.clone())]
                .into_iter()
                .collect();
            object.into_value()
        };
        let program = compile("package p\nallow := input.a == data.b\n");
        let (deep_data, data) = (document("b"), json(r#"{"b": "same"}"#));
        for (data, is_shared) in [(deep_data, false), (data, true)] {
            let mut vm = SETUPS[0].vm(&program, &data);
            let input = vm.prepare_input(document("a"));
            assert_eq!(run(&mut vm, &input), TRUE);
            assert!(!vm.input_is_prepared);
            let input = vm.prepare_input(json(r#"{"a": "same"}"#));
            assert_eq!(run(&mut vm, &input), TRUE);
            assert_eq!(vm.input_is_prepared, is_shared);
        }
    }
}
