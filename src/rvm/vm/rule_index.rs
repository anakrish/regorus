// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in definition index for complete rules (`bench-rule-index`).
//!
//! A definition qualifies when its body begins with a pure prefix that ends in
//! `input.<literal path> == "<string literal>"` followed by a condition guard.
//! Such a body fails at that guard, without writing its result or doing any
//! other observable work, unless the input value at the path is exactly that
//! string. At rule entry the VM reads the path once and runs only the
//! definitions whose guard can pass plus every non-qualifying definition, in
//! original order. Each selected body still runs in full, including its guard.

use crate::rvm::instructions::{GuardMode, Instruction, LiteralOrRegister};
use crate::rvm::program::{Program, RuleType};
use crate::value::Value;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Smallest number of qualifying definitions for which a plan is built.
const MIN_INDEXED_DEFINITIONS: usize = 4;
/// Longest qualifying prefix, in instructions after `RuleInit`.
const MAX_PREFIX_INSTRUCTIONS: usize = 16;

#[derive(Debug)]
pub struct RulePlan {
    /// Literal keys from `input` to the discriminating value.
    path: Box<[Value]>,
    /// Indexed definition ordinals per key string, ascending.
    buckets: BTreeMap<String, Box<[u32]>>,
    /// Ordinals of definitions that always run, ascending.
    always: Box<[u32]>,
    /// `skip_cost_prefix[i]` is the instruction count a full scan spends on the
    /// indexed definitions before ordinal `i` when they all fail at their guard.
    skip_cost_prefix: Box<[usize]>,
}

impl RulePlan {
    pub fn schedule<'a>(&'a self, input: &Value) -> Schedule<'a> {
        let mut value = input;
        for key in self.path.iter() {
            value = &value[key];
        }
        let keyed = match *value {
            Value::String(ref s) => self.buckets.get(&**s).map_or(&[][..], |b| &b[..]),
            _ => &[][..],
        };
        Schedule {
            plan: self,
            keyed,
            keyed_pos: 0,
            always_pos: 0,
            next_ordinal: 0,
        }
    }

    fn skip_cost(&self, from: usize, to: usize) -> usize {
        match (
            self.skip_cost_prefix.get(from),
            self.skip_cost_prefix.get(to),
        ) {
            (Some(&a), Some(&b)) => b.saturating_sub(a),
            _ => 0,
        }
    }

    fn definition_count(&self) -> usize {
        self.skip_cost_prefix.len().saturating_sub(1)
    }
}

/// Walks the definitions to run in original order. Skipped definitions are
/// charged to the instruction counter as a full scan would have spent them;
/// one that would exceed the limit is returned to run normally, so the limit
/// error is raised exactly as in a full scan.
pub struct Schedule<'a> {
    plan: &'a RulePlan,
    keyed: &'a [u32],
    keyed_pos: usize,
    always_pos: usize,
    next_ordinal: usize,
}

impl Schedule<'_> {
    pub fn next(&mut self, executed: &mut usize, limit: usize) -> Option<usize> {
        let keyed = self
            .keyed
            .get(self.keyed_pos)
            .and_then(|&o| usize::try_from(o).ok());
        let always = self
            .plan
            .always
            .get(self.always_pos)
            .and_then(|&o| usize::try_from(o).ok());
        let target = match (keyed, always) {
            (Some(k), Some(a)) => k.min(a),
            (Some(k), None) => k,
            (None, Some(a)) => a,
            (None, None) => self.plan.definition_count(),
        };

        let gap = self.plan.skip_cost(self.next_ordinal, target);
        if executed.saturating_add(gap) <= limit {
            *executed = executed.saturating_add(gap);
            self.next_ordinal = target;
        } else {
            while self.next_ordinal < target {
                let ordinal = self.next_ordinal;
                let cost = self.plan.skip_cost(ordinal, ordinal.saturating_add(1));
                self.next_ordinal = ordinal.saturating_add(1);
                if executed.saturating_add(cost) > limit {
                    return Some(ordinal);
                }
                *executed = executed.saturating_add(cost);
            }
        }

        if keyed == Some(target) {
            self.keyed_pos = self.keyed_pos.saturating_add(1);
        } else if always == Some(target) {
            self.always_pos = self.always_pos.saturating_add(1);
        } else {
            return None;
        }
        self.next_ordinal = target.saturating_add(1);
        Some(target)
    }
}

enum Provenance {
    InputPath(Vec<u16>),
    StringLiteral(u16),
}

impl Provenance {
    const fn input_path(&self) -> Option<&Vec<u16>> {
        match *self {
            Self::InputPath(ref path) => Some(path),
            Self::StringLiteral(_) => None,
        }
    }
}

/// Returns the input path, string literal and instruction count through the
/// guard of a qualifying body. The prefix must leave `result_reg` untouched.
fn guard_of(program: &Program, entry: u32, result_reg: u8) -> Option<(Vec<Value>, String, usize)> {
    let entry = usize::try_from(entry).ok()?;
    let mut pc = entry;
    match *program.instructions.get(pc)? {
        Instruction::RuleInit {
            result_reg: init, ..
        } if init == result_reg => {}
        _ => return None,
    }
    let mut registers: BTreeMap<u8, Provenance> = BTreeMap::new();
    let mut comparison: Option<(u8, Vec<u16>, u16)> = None;

    for _ in 0..MAX_PREFIX_INSTRUCTIONS {
        pc = pc.checked_add(1)?;
        let instruction = program.instructions.get(pc)?;
        if writes_register(program, instruction) == Some(result_reg) {
            return None;
        }
        let (path, literal) = match *instruction {
            Instruction::LoadInput { dest } => {
                registers.insert(dest, Provenance::InputPath(Vec::new()));
                comparison = comparison.filter(|c| c.0 != dest);
                continue;
            }
            Instruction::IndexLiteral {
                dest,
                container,
                literal_idx,
            } => {
                let mut path = registers.get(&container)?.input_path()?.clone();
                path.push(literal_idx);
                registers.insert(dest, Provenance::InputPath(path));
                comparison = comparison.filter(|c| c.0 != dest);
                continue;
            }
            Instruction::ChainedIndex { params_index } => {
                let params = program
                    .instruction_data
                    .get_chained_index_params(params_index)?;
                let mut path = registers.get(&params.root)?.input_path()?.clone();
                for component in &params.path_components {
                    match *component {
                        LiteralOrRegister::Literal(idx) => path.push(idx),
                        LiteralOrRegister::Register(_) => return None,
                    }
                }
                let dest = params.dest;
                registers.insert(dest, Provenance::InputPath(path));
                comparison = comparison.filter(|c| c.0 != dest);
                continue;
            }
            Instruction::Load { dest, literal_idx } => {
                if !matches!(
                    program.literals.get(usize::from(literal_idx))?,
                    Value::String(_)
                ) {
                    return None;
                }
                registers.insert(dest, Provenance::StringLiteral(literal_idx));
                comparison = comparison.filter(|c| c.0 != dest);
                continue;
            }
            Instruction::Eq { dest, left, right } => {
                let (path, literal) = string_comparison(&registers, left, right)?;
                registers.remove(&dest);
                comparison = Some((dest, path, literal));
                continue;
            }
            Instruction::Guard {
                register,
                mode: GuardMode::Condition,
            } => match comparison {
                Some((dest, ref path, literal)) if dest == register => (path.clone(), literal),
                _ => return None,
            },
            Instruction::AssertEq { left, right } => string_comparison(&registers, left, right)?,
            _ => return None,
        };
        let path = path
            .iter()
            .map(|&idx| program.literals.get(usize::from(idx)).cloned())
            .collect::<Option<Vec<_>>>()?;
        let Value::String(ref s) = *program.literals.get(usize::from(literal))? else {
            return None;
        };
        let cost = pc.checked_sub(entry)?.checked_add(1)?;
        return Some((path, String::from(&**s), cost));
    }
    None
}

/// Register written by a prefix instruction the planner accepts.
fn writes_register(program: &Program, instruction: &Instruction) -> Option<u8> {
    match *instruction {
        Instruction::LoadInput { dest }
        | Instruction::IndexLiteral { dest, .. }
        | Instruction::Load { dest, .. }
        | Instruction::Eq { dest, .. } => Some(dest),
        Instruction::ChainedIndex { params_index } => program
            .instruction_data
            .get_chained_index_params(params_index)
            .map(|params| params.dest),
        _ => None,
    }
}

fn string_comparison(
    registers: &BTreeMap<u8, Provenance>,
    left: u8,
    right: u8,
) -> Option<(Vec<u16>, u16)> {
    match (registers.get(&left)?, registers.get(&right)?) {
        (&Provenance::InputPath(ref path), &Provenance::StringLiteral(literal))
        | (&Provenance::StringLiteral(literal), &Provenance::InputPath(ref path)) => {
            Some((path.clone(), literal))
        }
        _ => None,
    }
}

fn plan_rule(program: &Program, rule_index: usize) -> Option<RulePlan> {
    let info = program.rule_infos.get(rule_index)?;
    if !matches!(info.rule_type, RuleType::Complete) || info.function_info.is_some() {
        return None;
    }
    let definitions = &*info.definitions;
    if definitions.len() < MIN_INDEXED_DEFINITIONS {
        return None;
    }

    let mut guards: Vec<Option<(Vec<Value>, String, usize)>> =
        Vec::with_capacity(definitions.len());
    for (def_idx, bodies) in definitions.iter().enumerate() {
        let simple = bodies.len() == 1
            && info
                .destructuring_blocks
                .get(def_idx)
                .is_none_or(|block| block.is_none())
            && info
                .else_bodies
                .get(def_idx)
                .is_none_or(|flags| flags.iter().all(|&is_else| !is_else));
        guards.push(if simple {
            bodies
                .first()
                .and_then(|&entry| guard_of(program, entry, info.result_reg))
        } else {
            None
        });
    }

    // Index on the path shared by the most qualifying definitions.
    let mut by_path: BTreeMap<&[Value], usize> = BTreeMap::new();
    for guard in guards.iter().flatten() {
        let count = by_path.entry(guard.0.as_slice()).or_default();
        *count = count.saturating_add(1);
    }
    let (path, count) = by_path.into_iter().max_by_key(|&(_, count)| count)?;
    if count < MIN_INDEXED_DEFINITIONS {
        return None;
    }
    let path: Box<[Value]> = path.into();

    let mut always = Vec::new();
    let mut keyed: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut skip_cost_prefix = Vec::with_capacity(guards.len().saturating_add(1));
    let mut total = 0_usize;
    skip_cost_prefix.push(total);
    for (def_idx, guard) in guards.into_iter().enumerate() {
        let ordinal = u32::try_from(def_idx).ok()?;
        match guard {
            Some((guard_path, key, cost)) if *guard_path == *path => {
                keyed.entry(key).or_default().push(ordinal);
                total = total.checked_add(cost)?;
            }
            _ => always.push(ordinal),
        }
        skip_cost_prefix.push(total);
    }

    Some(RulePlan {
        path,
        buckets: keyed
            .into_iter()
            .map(|(key, ordinals)| (key, ordinals.into_boxed_slice()))
            .collect(),
        always: always.into_boxed_slice(),
        skip_cost_prefix: skip_cost_prefix.into_boxed_slice(),
    })
}

/// Builds a plan for every eligible rule of `program`.
pub fn build_plans(program: &Program) -> Vec<Option<crate::Rc<RulePlan>>> {
    (0..program.rule_infos.len())
        .map(|rule_index| plan_rule(program, rule_index).map(crate::Rc::new))
        .collect()
}

// Builds with enforced allocator limits have no derived plans.
#[cfg(all(test, not(all(feature = "allocator-memory-limits", not(miri)))))]
mod tests {
    use crate::rvm::{Program, RegoVM};
    use crate::{Engine, Value};
    use alloc::string::ToString;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    fn compile(policy: &str) -> Arc<Program> {
        let mut engine = Engine::new();
        engine
            .add_policy("p.rego".to_string(), policy.to_string())
            .expect("policy");
        let compiled = engine
            .compile_with_entrypoint(&"data.p.allow".into())
            .expect("compile");
        let program = crate::languages::rego::compiler::Compiler::compile_from_policy(
            &compiled,
            &["data.p.allow"],
        )
        .expect("rvm compile");
        #[cfg(feature = "bench-fold-inline")]
        {
            // These tests exercise the rule index, not decision-plan dispatch.
            let mut program = program;
            Arc::make_mut(&mut program).derived.decision_plans.clear();
            program
        }
        #[cfg(not(feature = "bench-fold-inline"))]
        program
    }

    fn run(program: &Arc<Program>, input: &str, indexed: bool) -> Value {
        let program = if indexed {
            program.clone()
        } else {
            let mut unindexed = (**program).clone();
            unindexed.derived.rule_index_plans.clear();
            Arc::new(unindexed)
        };
        let mut vm = RegoVM::new();
        vm.load_program(program);
        vm.set_input(Value::from_json_str(input).expect("input"));
        vm.execute().expect("execute")
    }

    #[test]
    fn indexed_rule_matches_full_scan() {
        let mut policy = "package p\nimport rego.v1\n".to_string();
        for i in 0..6 {
            policy.push_str(&alloc::format!("allow if input.user.id == \"u{i}\"\n"));
        }
        policy.push_str("allow if \"u4\" == input.user.id\n");
        // Non-qualifying definitions stay candidates in every bucket.
        policy.push_str("allow if input.admin\n");
        policy.push_str("allow := false if input.user.id == \"u3\"\n");
        let program = compile(&policy);
        assert!(
            program.derived.rule_index_plans.iter().any(Option::is_some),
            "expected a plan"
        );

        let inputs = [
            r#"{"user": {"id": "u0"}}"#,
            r#"{"user": {"id": "u5"}}"#,
            r#"{"user": {"id": "u4"}}"#,
            r#"{"user": {"id": "u3"}}"#,
            r#"{"user": {"id": "nobody"}}"#,
            r#"{"user": {"id": 5}}"#,
            r#"{"user": "u0"}"#,
            r#"{"admin": true}"#,
            r#"{"admin": true, "user": {"id": "u3"}}"#,
            r#"{"admin": true, "user": {"id": "u1"}}"#,
            r#"{}"#,
        ];
        let mut results = Vec::new();
        for input in inputs {
            let indexed = run(&program, input, true);
            assert_eq!(indexed, run(&program, input, false), "input {input}");
            results.push(indexed);
        }
        assert_eq!(results[0], Value::from(true));
        assert_eq!(results[3], Value::Undefined, "conflicting values");
        assert_eq!(results[4], Value::Undefined);

        let bytes = program.serialize_binary().expect("serialize");
        let restored = match Program::deserialize_binary(&bytes).expect("deserialize") {
            crate::rvm::program::DeserializationResult::Complete(p) => p,
            crate::rvm::program::DeserializationResult::Partial(_) => panic!("partial"),
        };
        assert_eq!(
            restored.derived.rule_index_plans.iter().flatten().count(),
            program.derived.rule_index_plans.iter().flatten().count(),
            "index rebuilt after deserialization"
        );
    }

    #[test]
    fn instruction_limit_matches_full_scan() {
        let mut policy = "package p\nimport rego.v1\n".to_string();
        for i in 0..6 {
            policy.push_str(&alloc::format!("allow if input.id == \"k{i}\"\n"));
        }
        policy.push_str("allow if input.admin\n");
        let program = compile(&policy);
        let mut unindexed = (*program).clone();
        unindexed.derived.rule_index_plans.clear();
        let unindexed = Arc::new(unindexed);

        for input in [
            r#"{"id": "k5"}"#,
            r#"{"id": "k0"}"#,
            r#"{"id": "none"}"#,
            "{}",
        ] {
            for limit in 0..80 {
                let run = |program: &Arc<Program>| {
                    let mut vm = RegoVM::new();
                    vm.set_max_instructions(limit);
                    vm.load_program(program.clone());
                    #[cfg(all(
                        feature = "bench-entry-fast",
                        not(feature = "allocator-memory-limits")
                    ))]
                    {
                        vm.entry_plan = None;
                    }
                    vm.set_input(Value::from_json_str(input).expect("input"));
                    let result = vm.execute();
                    (result, vm.executed_instructions)
                };
                assert_eq!(
                    run(&program),
                    run(&unindexed),
                    "input {input}, limit {limit}"
                );
            }
        }
    }

    #[test]
    fn stale_plans_are_ignored_after_program_edit() {
        let mut policy = "package p\nimport rego.v1\n".to_string();
        for i in 0..6 {
            policy.push_str(&alloc::format!("allow if input.id == \"k{i}\"\n"));
        }
        let program = compile(&policy);
        assert!(program.derived.rule_index_plans.iter().any(Option::is_some));

        // Rewrite the "k2" guard literal after the plans were built; the stale
        // plan would still bucket definition 2 under "k2".
        let mut edited = (*program).clone();
        let idx = edited
            .literals
            .iter()
            .position(|v| *v == Value::from("k2"))
            .expect("literal");
        edited.literals[idx] = Value::from("changed");
        let mut rebuilt = edited.clone();
        rebuilt.initialize_derived_plans();
        let (edited, rebuilt) = (Arc::new(edited), Arc::new(rebuilt));

        for input in [r#"{"id": "k2"}"#, r#"{"id": "changed"}"#, r#"{"id": "k1"}"#] {
            let expected = run(&rebuilt, input, true);
            assert_eq!(run(&edited, input, true), expected, "input {input}");
            assert_eq!(run(&rebuilt, input, false), expected, "input {input}");
        }
        assert_eq!(
            run(&edited, r#"{"id": "changed"}"#, true),
            Value::from(true)
        );
    }
}
