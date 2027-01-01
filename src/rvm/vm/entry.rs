// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::rvm::instructions::{GuardMode, Instruction};
use crate::rvm::program::{Program, RuleType};
use crate::Value;
use alloc::vec::Vec;
use core::mem;

use super::errors::Result;
use super::machine::RegoVM;
use super::rules::MAX_SUPPORTED_NATIVE_RULE_DEPTH;

/// Verified against the actual program on load. The program is shared and
/// cannot be edited while installed in the VM.
#[derive(Clone, Debug)]
pub(super) struct EntryPlan {
    call: EntryCall,
    input_checks: Option<InputChecks>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct EntryCall {
    dest: u8,
    default_literal: Option<u16>,
    body: Option<Body>,
}

#[derive(Clone, Copy, Debug)]
struct Body {
    init_pc: u32,
    start_pc: u32,
    result: u8,
    registers: u8,
}

#[derive(Clone, Debug)]
struct InputChecks {
    tests: Vec<(u16, InputTest)>,
}

#[derive(Clone, Copy, Debug)]
enum InputTest {
    EqualsString(u16),
    InSet(u16),
}

impl InputChecks {
    fn build(program: &Program, body: &[Instruction], result: u8, registers: u8) -> Option<Self> {
        use Instruction::*;

        let (&LoadInput { dest: input }, rest) = body.split_first()? else {
            return None;
        };
        let (
            prefix,
            &[LoadBool {
                dest: answer,
                value: true,
            }, Guard {
                register: tail_guard,
                mode: GuardMode::NotUndefined,
            }, Move {
                dest: tail_result,
                src: tail_source,
            }, RuleReturn {}],
        ) = rest.split_last_chunk::<4>()?
        else {
            return None;
        };
        if input >= registers
            || input == result
            || answer >= registers
            || tail_guard != answer
            || tail_source != answer
            || tail_result != result
        {
            return None;
        }

        let (groups, remainder) = prefix.as_chunks::<4>();
        if groups.is_empty() || !remainder.is_empty() {
            return None;
        }
        let mut tests = Vec::with_capacity(groups.len());
        for group in groups {
            let &[IndexLiteral {
                dest: leaf,
                container,
                literal_idx: key,
            }, Load {
                dest: literal,
                literal_idx: operand,
            }, compare, Guard {
                register: condition,
                mode: GuardMode::Condition,
            }] = group
            else {
                return None;
            };
            let operand_value = program.literals.get(usize::from(operand))?;
            let (test_reg, test) = match compare {
                Eq { dest, left, right }
                    if left == leaf
                        && right == literal
                        && matches!(*operand_value, Value::String(_)) =>
                {
                    (dest, InputTest::EqualsString(operand))
                }
                Contains {
                    dest,
                    collection,
                    value,
                } if collection == literal
                    && value == leaf
                    && matches!(*operand_value, Value::Set(_)) =>
                {
                    (dest, InputTest::InSet(operand))
                }
                _ => return None,
            };
            // Only the input register is live across checks. A failed check
            // must leave the rule's result Undefined.
            if container != input
                || literal == leaf
                || condition != test_reg
                || [leaf, literal, test_reg]
                    .iter()
                    .any(|&reg| reg >= registers || reg == input || reg == result)
                || !matches!(
                    program.literals.get(usize::from(key)),
                    Some(&Value::String(_))
                )
            {
                return None;
            }
            tests.push((key, test));
        }
        Some(Self { tests })
    }

    fn evaluate(&self, program: &Program, input: &Value, limit: usize) -> Option<(Value, usize)> {
        // CallRule, RuleInit, LoadInput, Return; four instructions per comparison
        // and four more for the true-result tail. For a tight budget use the
        // regular dispatcher, which reports the precise failing PC.
        let full_cost = self.tests.len().saturating_mul(4).saturating_add(8);
        if full_cost > limit {
            return None;
        }
        let mut cost = 4_usize;
        for &(key, test) in &self.tests {
            let key = program.literals.get(usize::from(key))?;
            let leaf = &input[key];
            let passed = match test {
                InputTest::EqualsString(idx) => {
                    let Value::String(ref expected) = *program.literals.get(usize::from(idx))?
                    else {
                        return None;
                    };
                    matches!(*leaf, Value::String(ref actual) if actual.as_ref() == expected.as_ref())
                }
                InputTest::InSet(idx) => {
                    let Value::Set(ref set) = *program.literals.get(usize::from(idx))? else {
                        return None;
                    };
                    !matches!(*leaf, Value::Undefined) && set.contains(leaf)
                }
            };
            cost = cost.saturating_add(4);
            if !passed {
                return Some((Value::Undefined, cost));
            }
        }
        Some((Value::Bool(true), full_cost))
    }
}

impl EntryPlan {
    pub(super) fn build(program: &Program) -> Option<Self> {
        use Instruction::*;

        if cfg!(feature = "bench-opcode-profile") || program.entry_points.len() > 1 {
            return None;
        }
        let CallRule { dest, rule_index } = *program.instructions.first()? else {
            return None;
        };
        if !matches!(program.instructions.get(1), Some(&Return { value }) if value == dest) {
            return None;
        }
        let rule = program.rule_infos.get(usize::from(rule_index))?;
        if rule.rule_type != RuleType::Complete || rule.function_info.is_some() {
            return None;
        }

        let (body, input_checks) = match rule.definitions.len() {
            0 => (None, None),
            1 if rule
                .destructuring_blocks
                .first()
                .is_none_or(Option::is_none) =>
            {
                let &[init_pc] = rule.definitions.first()?.as_slice() else {
                    return None;
                };
                if rule.result_reg >= rule.num_registers || init_pc < 2 {
                    return None;
                }
                let start_pc = init_pc.checked_add(1)?;
                if !matches!(
                    program.instructions.get(usize::try_from(init_pc).ok()?),
                    Some(&RuleInit { result_reg, .. }) if result_reg == rule.result_reg
                ) {
                    return None;
                }
                let instructions = program
                    .instructions
                    .get(usize::try_from(start_pc).ok()?..)?;
                let end = instructions.iter().position(|&op| !straight_line(op))?;
                if !matches!(instructions.get(end), Some(&RuleReturn {})) {
                    return None;
                }
                let input_checks = InputChecks::build(
                    program,
                    instructions.get(..=end)?,
                    rule.result_reg,
                    rule.num_registers,
                );
                (
                    Some(Body {
                        init_pc,
                        start_pc,
                        result: rule.result_reg,
                        registers: rule.num_registers,
                    }),
                    input_checks,
                )
            }
            _ => return None,
        };
        Some(Self {
            call: EntryCall {
                dest,
                default_literal: rule.default_literal_index,
                body,
            },
            input_checks,
        })
    }
}

// No opcode here may call another rule, alter the register window, suspend, or
// branch (a failing guard can only end this body, as there are no loops).
const fn straight_line(op: Instruction) -> bool {
    use Instruction::*;
    matches!(
        op,
        Load { .. }
            | LoadTrue { .. }
            | LoadFalse { .. }
            | LoadNull { .. }
            | LoadBool { .. }
            | LoadData { .. }
            | LoadInput { .. }
            | LoadContext { .. }
            | Move { .. }
            | Add { .. }
            | Sub { .. }
            | Mul { .. }
            | Div { .. }
            | Mod { .. }
            | Eq { .. }
            | Ne { .. }
            | Lt { .. }
            | Le { .. }
            | Gt { .. }
            | Ge { .. }
            | And { .. }
            | Or { .. }
            | Not { .. }
            | Index { .. }
            | IndexLiteral { .. }
            | ChainedIndex { .. }
            | Contains { .. }
            | Count { .. }
            | AssertEq { .. }
            | Guard { .. }
    )
}

impl RegoVM {
    pub(super) fn usable_entry_plan(&self) -> Option<EntryCall> {
        let plan = self.entry_plan.as_ref()?.call;
        if self.execution_timer.config().is_some()
            || self.step_mode
            || !self.breakpoints.is_empty()
            || usize::from(plan.dest) >= self.registers.len()
            || (plan.body.is_some()
                && !(1..=MAX_SUPPORTED_NATIVE_RULE_DEPTH)
                    .contains(&self.max_native_rule_call_depth))
        {
            return None;
        }

        #[cfg(feature = "explanations")]
        if self.explain_enabled() || self.pe.is_some() {
            return None;
        }
        Some(plan)
    }

    pub(super) fn execute_fast_entry(&mut self, plan: EntryCall) -> Result<Value> {
        if let Some((value, cost)) = self
            .entry_plan
            .as_ref()
            .and_then(|entry| entry.input_checks.as_ref())
            .and_then(|checks| checks.evaluate(&self.program, &self.input, self.max_instructions))
        {
            self.executed_instructions = cost;
            #[cfg(test)]
            {
                self.memory_check_count = self.memory_check_count.saturating_add(cost);
            }
            let value = self.entry_value(plan, value);
            self.set_register(plan.dest, value.clone())?;
            self.pc = 1;
            return Ok(value);
        }
        self.charge_instruction()?; // CallRule at pc 0
        let value = if let Some(body) = plan.body {
            let mut window = self.new_register_window();
            window.resize(usize::from(body.registers), Value::Undefined);
            let caller = mem::replace(&mut self.registers, window);
            let result = self.execute_fast_entry_body(body);
            let used_window = mem::replace(&mut self.registers, caller);
            self.return_register_window(used_window);
            result?
        } else {
            Value::Undefined
        };

        self.pc = 0;
        let value = self.entry_value(plan, value);
        self.set_register(plan.dest, value.clone())?;
        self.pc = 1;
        self.charge_instruction()?; // Return
        Ok(value)
    }

    fn entry_value(&self, plan: EntryCall, value: Value) -> Value {
        if matches!(value, Value::Undefined) {
            plan.default_literal
                .and_then(|idx| self.program.literals.get(usize::from(idx)))
                .cloned()
                .unwrap_or(Value::Undefined)
        } else {
            value
        }
    }

    fn execute_fast_entry_body(&mut self, body: Body) -> Result<Value> {
        self.pc = self.convert_pc(body.init_pc, "jump target")?;
        self.charge_instruction()?; // RuleInit: the fresh window is already Undefined.
        match self.jump_to(body.start_pc) {
            Err(err) if self.is_fatal_vm_error(&err) => Err(err),
            // Even a failing body can leave a result in its result register.
            // RuleReturn without a call context breaks rather than asserting
            // on Undefined; either way the caller reads this register.
            _ => self.take_register(body.result),
        }
    }
}

#[cfg(all(test, feature = "std", not(feature = "bench-opcode-profile")))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Program, RegoVM};
    use crate::rvm::vm::ExecutionMode;
    use crate::{languages::rego::compiler::Compiler, Engine, Value};
    use alloc::{format, sync::Arc};

    fn compile(rules: &str, entries: &[&str]) -> Arc<Program> {
        let mut engine = Engine::new();
        engine
            .add_policy(
                "test.rego".into(),
                format!("package p\nimport rego.v1\n{rules}"),
            )
            .unwrap();
        let entry = (*entries.first().unwrap()).into();
        let policy = engine.compile_with_entrypoint(&entry).unwrap();
        Compiler::compile_from_policy(&policy, entries).unwrap()
    }

    fn pair(program: Arc<Program>, optimized: bool) -> (RegoVM, RegoVM) {
        let mut fast = RegoVM::new();
        let mut plain = RegoVM::new();
        fast.load_program(program.clone());
        plain.load_program(program);
        assert_eq!(fast.entry_plan.is_some(), optimized);
        plain.entry_plan = None;
        (fast, plain)
    }

    fn compare(fast: &mut RegoVM, plain: &mut RegoVM, input: Value) -> Option<Value> {
        fast.set_input(input.clone());
        plain.set_input(input);
        let result = fast.execute();
        assert_eq!(format!("{result:?}"), format!("{:?}", plain.execute()));
        assert_eq!(fast.executed_instructions, plain.executed_instructions);
        assert_eq!(fast.memory_check_count, plain.memory_check_count);
        assert_eq!(fast.get_pc(), plain.get_pc());
        assert_eq!(fast.get_registers(), plain.get_registers());
        result.ok()
    }

    #[test]
    fn reused_entry_matches_dispatch_at_every_instruction_boundary() {
        let (mut fast, mut plain) = pair(
            compile(
                "default allow := false\nallow if { input.action == \"read\"; input.enabled == \"yes\" }",
                &["data.p.allow"],
            ),
            true,
        );
        assert!(fast.entry_plan.as_ref().unwrap().input_checks.is_some());
        for (json, expected) in [
            (r#"{"action":"read","enabled":"yes"}"#, true),
            (r#"{"action":"read","enabled":true}"#, false),
            (r#"{"action":"write","enabled":"yes"}"#, false),
            ("null", false),
        ] {
            let input = Value::from_json_str(json).unwrap();
            fast.set_max_instructions(usize::MAX);
            plain.set_max_instructions(usize::MAX);
            assert_eq!(
                compare(&mut fast, &mut plain, input.clone()),
                Some(Value::Bool(expected))
            );
            let exact_limit = plain.executed_instructions;
            for limit in 0..=exact_limit {
                fast.set_max_instructions(limit);
                plain.set_max_instructions(limit);
                assert_eq!(
                    compare(&mut fast, &mut plain, input.clone()),
                    (limit == exact_limit).then_some(Value::Bool(expected))
                );
            }
        }
    }

    #[test]
    fn default_only_works_with_no_call_depth() {
        let (mut fast, mut plain) = pair(compile("default allow := true", &["data.p.allow"]), true);
        fast.set_max_native_rule_call_depth(0);
        plain.set_max_native_rule_call_depth(0);
        for limit in 0..=2 {
            fast.set_max_instructions(limit);
            plain.set_max_instructions(limit);
            assert_eq!(
                compare(&mut fast, &mut plain, Value::Null),
                (limit == 2).then_some(Value::Bool(true))
            );
        }
    }

    #[test]
    fn fused_set_membership_preserves_missing_and_typed_values() {
        let (mut fast, mut plain) = pair(
            compile(
                "default allow := false\nallow if input.key in {\"read\", 7}",
                &["data.p.allow"],
            ),
            true,
        );
        assert!(fast.entry_plan.as_ref().unwrap().input_checks.is_some());
        for (json, expected) in [
            (r#"{"key":"read"}"#, true),
            (r#"{"key":7}"#, true),
            (r#"{"key":"7"}"#, false),
            ("{}", false),
        ] {
            let input = Value::from_json_str(json).unwrap();
            assert_eq!(
                compare(&mut fast, &mut plain, input),
                Some(Value::Bool(expected))
            );
        }
    }

    #[test]
    fn unsupported_entries_use_normal_rule_semantics() {
        for (rules, expected) in [
            (
                "allow := 1 if input.x else := 2 if input.y else := 3",
                Value::from(1),
            ),
            (
                "default allow := true\nallow := 1 if input.x\nallow := 2 if input.y",
                Value::Undefined,
            ),
            (
                "default allow := false\nallow if split(input.x, \",\")",
                Value::Bool(false),
            ),
        ] {
            let (mut fast, mut plain) = pair(compile(rules, &["data.p.allow"]), false);
            fast.set_strict_builtin_errors(true);
            plain.set_strict_builtin_errors(true);
            let input = Value::from_json_str(r#"{"x":true,"y":true}"#).unwrap();
            assert_eq!(compare(&mut fast, &mut plain, input), Some(expected));
        }
    }

    #[test]
    fn depth_and_suspendable_modes_use_ordinary_execution() {
        let (mut fast, mut plain) = pair(compile("allow := 42", &["data.p.allow"]), true);
        for vm in [&mut fast, &mut plain] {
            vm.set_max_native_rule_call_depth(0);
        }
        assert_eq!(compare(&mut fast, &mut plain, Value::Null), None);

        for vm in [&mut fast, &mut plain] {
            vm.set_execution_mode(ExecutionMode::Suspendable);
        }
        assert_eq!(
            compare(&mut fast, &mut plain, Value::Null),
            Some(Value::from(42))
        );
    }

    #[test]
    fn multiple_entry_points_use_ordinary_dispatch() {
        let (mut vm, _) = pair(
            compile(
                "allow := input.x\nother := allow",
                &["data.p.allow", "data.p.other"],
            ),
            false,
        );
        for (entry, json, expected) in [
            ("data.p.other", r#"{"x":1}"#, 1),
            ("data.p.allow", r#"{"x":2}"#, 2),
            ("data.p.other", r#"{"x":3}"#, 3),
        ] {
            vm.set_input(Value::from_json_str(json).unwrap());
            assert_eq!(
                vm.execute_entry_point_by_name(entry).unwrap(),
                Value::from(expected)
            );
        }
    }
}
