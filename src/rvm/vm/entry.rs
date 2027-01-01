// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::rvm::instructions::{GuardMode, Instruction};
use crate::rvm::program::{Program, RuleType};
use crate::value::Set;
use crate::{Rc, Value};
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::mem;

use super::errors::Result;
use super::execution_model::ExecutionState;
use super::machine::RegoVM;
use super::rules::MAX_SUPPORTED_NATIVE_RULE_DEPTH;

mod fields;
mod paths;
use fields::Field;
use paths::PathChecks;

const MAX_ENTRY_PLAN_INSTRUCTIONS: usize = 4096;

pub(super) enum RepeatEntry {
    Ineligible,
    Declined,
    Finished(Result<Value>),
}

/// Verified against the actual program on load. The program is shared and
/// cannot be edited while installed in the VM.
#[derive(Clone, Debug)]
pub(super) struct EntryPlan {
    call: EntryCall,
    input_checks: Option<InputChecks>,
    extended: Option<Box<ExtendedPlan>>,
    #[cfg(feature = "bench-fold-inline")]
    prefer_decision_plan: bool,
}

#[derive(Clone, Debug)]
struct ExtendedPlan {
    checks: Option<Checks>,
    remaining: Vec<Definition>,
    early_exit: bool,
}

#[derive(Clone, Debug)]
struct Definition {
    body: Body,
    checks: Option<Checks>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct EntryCall {
    dest: u8,
    default_literal: Option<u16>,
    body: Option<Body>,
    multiple: bool,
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
    tests: Vec<(Field, InputTest)>,
}

#[derive(Clone, Debug)]
enum InputTest {
    EqualsString(Rc<str>),
    InSet(Rc<Set>),
}

#[derive(Clone, Debug)]
enum Checks {
    Input(InputChecks),
    Paths(PathChecks),
}

impl Checks {
    #[cfg(feature = "bench-fold-inline")]
    fn reads_data(&self) -> bool {
        matches!(*self, Self::Paths(ref checks) if checks.reads_data())
    }

    fn bind_data(&mut self, data: &Value) {
        if let Self::Paths(ref mut checks) = *self {
            checks.bind_data(data);
        }
    }

    fn evaluate(&self, vm: &RegoVM, limit: usize) -> Option<(bool, usize)> {
        match *self {
            Self::Input(ref checks) => checks.evaluate::<0>(&vm.input, limit),
            Self::Paths(ref checks) => checks.evaluate(vm, limit),
        }
    }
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

        if prefix.is_empty() {
            return None;
        }
        let mut tests = Vec::with_capacity(prefix.len().checked_div(4)?);
        let mut remaining = prefix;
        while !remaining.is_empty() {
            let (group, next_group) = remaining.split_first_chunk::<4>()?;
            remaining = next_group;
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
                Eq { dest, left, right } if left == leaf && right == literal => {
                    let Value::String(ref expected) = *operand_value else {
                        return None;
                    };
                    (dest, InputTest::EqualsString(expected.clone()))
                }
                Contains {
                    dest,
                    collection,
                    value,
                } if collection == literal && value == leaf => {
                    let Value::Set(ref set) = *operand_value else {
                        return None;
                    };
                    (dest, InputTest::InSet(set.clone()))
                }
                _ => return None,
            };
            let key_value = program.literals.get(usize::from(key))?;
            // Only the input register is live across checks. A failed check
            // must leave the rule's result Undefined.
            if container != input
                || literal == leaf
                || condition != test_reg
                || [leaf, literal, test_reg]
                    .iter()
                    .any(|&reg| reg >= registers || reg == input || reg == result)
                || !matches!(*key_value, Value::String(_))
            {
                return None;
            }
            tests.push((Field::new(key_value.clone()), test));
        }
        Some(Self { tests })
    }

    fn evaluate<const ENTRY_COST: usize>(
        &self,
        input: &Value,
        limit: usize,
    ) -> Option<(bool, usize)> {
        // RuleInit and LoadInput; four instructions per comparison
        // and four more for the true-result tail. For a tight budget use the
        // regular dispatcher, which reports the precise failing PC.
        let start_cost = 2_usize.saturating_add(ENTRY_COST);
        let full_cost = self
            .tests
            .len()
            .saturating_mul(4)
            .saturating_add(start_cost)
            .saturating_add(4);
        if full_cost > limit {
            return None;
        }
        let mut cost = start_cost;
        for test in &self.tests {
            let leaf = test.0.read(input);
            let passed = match test.1 {
                InputTest::EqualsString(ref expected) => {
                    matches!(*leaf, Value::String(ref actual) if actual.as_ref() == expected.as_ref())
                }
                InputTest::InSet(ref set) => {
                    !matches!(*leaf, Value::Undefined) && set.contains(leaf)
                }
            };
            cost = cost.saturating_add(4);
            if !passed {
                return Some((false, cost));
            }
        }
        Some((true, full_cost))
    }
}

impl EntryPlan {
    #[cfg(feature = "bench-fold-inline")]
    pub(super) fn prefer_fusion(&self) -> bool {
        !self.prefer_decision_plan
            && (self.input_checks.is_some()
                || self
                    .extended
                    .as_ref()
                    .is_some_and(|plan| plan.checks.is_some()))
    }

    pub(super) fn bind_data(&mut self, data: &Value) {
        if let Some(ref mut extended) = self.extended {
            if let Some(ref mut checks) = extended.checks {
                checks.bind_data(data);
            }
            for definition in &mut extended.remaining {
                if let Some(ref mut checks) = definition.checks {
                    checks.bind_data(data);
                }
            }
        }
    }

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

        // Indexed dispatch can skip definitions and account for them differently.
        #[cfg(feature = "bench-rule-index")]
        if program
            .derived
            .rule_index_plans
            .get(usize::from(rule_index))
            .is_some_and(Option::is_some)
        {
            return None;
        }
        let mut plan = Self {
            call: EntryCall {
                dest,
                default_literal: rule.default_literal_index,
                body: None,
                multiple: rule.definitions.len() > 1,
            },
            input_checks: None,
            extended: None,
            #[cfg(feature = "bench-fold-inline")]
            prefer_decision_plan: false,
        };
        let mut extended = ExtendedPlan {
            checks: None,
            remaining: Vec::new(),
            early_exit: rule.early_exit_on_first_success,
        };
        // Public programs can point several definitions at the same body.
        // Reject those rather than scanning or retaining the same plan twice.
        let mut seen = BTreeSet::new();
        let mut budget = MAX_ENTRY_PLAN_INSTRUCTIONS;
        let mut can_fuse = true;
        for (index, definition) in rule.definitions.iter().enumerate() {
            let &[init_pc] = definition.as_slice() else {
                return None;
            };
            if rule.result_reg >= rule.num_registers
                || init_pc < 2
                || !seen.insert(init_pc)
                || rule
                    .destructuring_blocks
                    .get(index)
                    .is_some_and(Option::is_some)
            {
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
            budget = budget.checked_sub(1)?; // RuleInit
            let end = instructions
                .iter()
                .take(budget)
                .position(|&op| !straight_line(op))?;
            if !matches!(instructions.get(end), Some(&RuleReturn {})) {
                return None;
            }
            let instructions = instructions.get(..=end)?;
            budget = budget.checked_sub(instructions.len())?;
            let checks = if can_fuse {
                InputChecks::build(program, instructions, rule.result_reg, rule.num_registers)
                    .map(Checks::Input)
                    .or_else(|| {
                        PathChecks::build(
                            program,
                            instructions,
                            rule.result_reg,
                            rule.num_registers,
                        )
                        .map(Checks::Paths)
                    })
            } else {
                None
            };
            if can_fuse && checks.is_none() {
                can_fuse = false;
                extended.checks = None;
                for planned in &mut extended.remaining {
                    planned.checks = None;
                }
            }
            let body = Body {
                init_pc,
                start_pc,
                result: rule.result_reg,
                registers: rule.num_registers,
            };
            if index == 0 {
                plan.call.body = Some(body);
                match (plan.call.multiple, checks) {
                    (false, Some(Checks::Input(input_checks))) => {
                        plan.input_checks = Some(input_checks);
                    }
                    (_, checks) => extended.checks = checks,
                }
            } else {
                extended.remaining.push(Definition { body, checks });
            }
        }
        #[cfg(feature = "bench-fold-inline")]
        {
            // Plans can index alternatives and share their data lookups. Keep
            // fusion for single bodies and for input-only alternatives.
            plan.prefer_decision_plan = plan.call.multiple
                && program
                    .derived
                    .decision_plans
                    .get(usize::from(rule_index))
                    .is_some_and(Option::is_some)
                && (extended.checks.as_ref().is_some_and(Checks::reads_data)
                    || extended.remaining.iter().any(|definition| {
                        definition.checks.as_ref().is_some_and(Checks::reads_data)
                    }));
        }
        if plan.call.multiple || extended.checks.is_some() {
            plan.extended = Some(Box::new(extended));
        }
        Some(plan)
    }
}

impl ExtendedPlan {
    fn evaluate(&self, vm: &RegoVM) -> Option<(bool, usize)> {
        // Reserve the entry CallRule and Return budget before running each body.
        let limit = vm.max_instructions.checked_sub(2)?;
        let (mut succeeded, mut cost) = self.checks.as_ref()?.evaluate(vm, limit)?;
        if !(self.early_exit && succeeded) {
            for definition in &self.remaining {
                let (answer, charged) = definition
                    .checks
                    .as_ref()?
                    .evaluate(vm, limit.checked_sub(cost)?)?;
                cost = cost.saturating_add(charged);
                // Fused bodies can produce only true or Undefined, so no
                // inconsistency is possible and a failed body cannot replace true.
                if answer {
                    succeeded = true;
                    if self.early_exit {
                        break;
                    }
                }
            }
        }
        Some((succeeded, cost.saturating_add(2)))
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

    fn fused_entry_result(&self) -> Option<(bool, usize)> {
        self.entry_plan.as_ref().and_then(|entry| {
            if let Some(ref checks) = entry.input_checks {
                checks.evaluate::<2>(&self.input, self.max_instructions)
            } else {
                entry.extended.as_deref()?.evaluate(self)
            }
        })
    }

    pub(super) fn try_repeat_fused_entry(&mut self) -> RepeatEntry {
        let Some(plan) = self.usable_entry_plan() else {
            return RepeatEntry::Ineligible;
        };
        if self.effective_execution_timer_config().is_some() {
            return RepeatEntry::Ineligible;
        }
        let Some((succeeded, cost)) = self.fused_entry_result() else {
            return RepeatEntry::Declined;
        };

        // A fused run only writes its dispatch result; its stacks and caches
        // are still clean. Other execution paths invalidate this state.
        #[cfg(feature = "explanations")]
        self.explain_reset_identity();
        RepeatEntry::Finished(
            self.finish_fused_entry(plan, succeeded, cost)
                .inspect(|value| {
                    self.execution_state = ExecutionState::Completed {
                        result: value.clone(),
                    };
                })
                .map_err(|error| self.fail_run_to_completion(error)),
        )
    }

    fn finish_fused_entry(
        &mut self,
        plan: EntryCall,
        succeeded: bool,
        cost: usize,
    ) -> Result<Value> {
        self.executed_instructions = cost;
        #[cfg(test)]
        {
            self.memory_check_count = self.memory_check_count.saturating_add(cost);
        }
        let value = if succeeded {
            Value::Bool(true)
        } else {
            self.entry_value(plan, Value::Undefined)
        };
        self.set_register(plan.dest, value.clone())?;
        self.pc = 1;
        #[cfg(feature = "bench-fold-inline")]
        {
            self.repeat_fused_entry = self
                .entry_plan
                .as_ref()
                .is_some_and(EntryPlan::prefer_fusion);
        }
        #[cfg(not(feature = "bench-fold-inline"))]
        {
            self.repeat_fused_entry = true;
        }
        Ok(value)
    }

    pub(super) fn execute_fast_entry(
        &mut self,
        plan: EntryCall,
        try_fusion: bool,
    ) -> Result<Value> {
        if try_fusion {
            if let Some((succeeded, cost)) = self.fused_entry_result() {
                return self.finish_fused_entry(plan, succeeded, cost);
            }
        }
        self.charge_instruction()?; // CallRule at pc 0
        let value = if let Some(body) = plan.body {
            let mut window = self.new_register_window();
            window.resize(usize::from(body.registers), Value::Undefined);
            let caller = mem::replace(&mut self.registers, window);
            let result = if plan.multiple {
                self.execute_fast_entry_definitions(body)
            } else {
                self.execute_fast_entry_body(body)
                    .map(|(_, value)| Some(value))
            };
            let used_window = mem::replace(&mut self.registers, caller);
            self.return_register_window(used_window);
            result?
        } else {
            Some(Value::Undefined)
        };

        self.pc = 0;
        let value = value.map_or(Value::Undefined, |value| self.entry_value(plan, value));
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

    fn execute_fast_entry_definitions(&mut self, first: Body) -> Result<Option<Value>> {
        let mut successful = None;
        let mut body = first;
        let mut position = 0_usize;
        loop {
            let (succeeded, value) = self.execute_fast_entry_body(body)?;
            let extended = self
                .entry_plan
                .as_ref()
                .and_then(|plan| plan.extended.as_deref());
            if succeeded && !matches!(value, Value::Undefined) {
                if let Some(ref previous) = successful {
                    if *previous != value {
                        // An inconsistent rule returns Undefined, not the default.
                        return Ok(None);
                    }
                } else if extended.is_some_and(|plan| plan.early_exit) {
                    return Ok(Some(value));
                } else {
                    successful = Some(value.clone());
                }
            }
            let Some(next) = extended.and_then(|plan| plan.remaining.get(position)) else {
                return Ok(Some(successful.unwrap_or(value)));
            };
            position = position.saturating_add(1);
            body = next.body;
            self.registers.fill(Value::Undefined);
        }
    }

    fn execute_fast_entry_body(&mut self, body: Body) -> Result<(bool, Value)> {
        self.pc = self.convert_pc(body.init_pc, "jump target")?;
        self.charge_instruction()?; // RuleInit: the fresh window is already Undefined.
        match self.jump_to(body.start_pc) {
            Err(err) if self.is_fatal_vm_error(&err) => Err(err),
            // Even a failing body can leave a result in its result register.
            // RuleReturn without a call context breaks rather than asserting
            // on Undefined; either way the caller reads this register.
            result => Ok((result.is_ok(), self.take_register(body.result)?)),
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
        let program = compile_with_decision_plans(rules, entries);
        #[cfg(feature = "bench-fold-inline")]
        {
            // These tests compare entry-fast with dispatch, not decision plans.
            let mut program = program;
            Arc::make_mut(&mut program).derived.decision_plans.clear();
            program
        }
        #[cfg(not(feature = "bench-fold-inline"))]
        program
    }

    fn compile_with_decision_plans(rules: &str, entries: &[&str]) -> Arc<Program> {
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

    #[cfg(feature = "bench-prepared-input")]
    #[test]
    fn fused_entry_wins_over_a_plan_with_ordinary_and_prepared_inputs() {
        let rules = "default allow := false\nallow if data.ancestors[input.who].admin";
        let program = compile_with_decision_plans(rules, &["data.p.allow"]);
        assert!(program.derived.decision_plans.iter().any(Option::is_some));
        let from_json = |json| Value::from_json_str(json).unwrap();
        let data = from_json(r#"{"ancestors":{"member":{"admin":true}}}"#);
        let mut vm = RegoVM::new();
        vm.load_program(program);
        vm.set_data(data.clone()).unwrap();
        let mut entry_only = RegoVM::new();
        entry_only.load_program(compile(rules, &["data.p.allow"]));
        entry_only.set_data(data).unwrap();

        let input = vm.prepare_input(from_json(r#"{"who":"member"}"#));
        assert_eq!(
            compare(&mut vm, &mut entry_only, input.as_value().clone()),
            Some(Value::Bool(true))
        );
        assert!(vm.repeat_fused_entry);
        vm.set_prepared_input(&input);
        assert!(vm.input_is_prepared);
        assert_eq!(vm.execute().unwrap(), Value::Bool(true));
        assert!(vm.repeat_fused_entry);

        #[cfg(feature = "bench-fixed-cost")]
        {
            // Named execution uses the decision plan, even for a fused main
            // entry. Its reduced state cannot be reused by the fused path.
            assert_eq!(
                vm.execute_entry_point_by_name("data.p.allow").unwrap(),
                Value::Bool(true)
            );
            assert!(!vm.repeat_fused_entry);
            assert!(vm.planned_register.is_some());
            assert_eq!(vm.execute().unwrap(), Value::Bool(true));
            assert!(vm.repeat_fused_entry);
            assert!(vm.planned_register.is_none());
        }

        let shifted = vm.prepare_input(from_json(r#"{"a":"member","who":"guest"}"#));
        vm.set_prepared_input(&shifted);
        assert_eq!(vm.execute().unwrap(), Value::Bool(false));
        assert!(vm.repeat_fused_entry);

        for machine in [&mut vm, &mut entry_only] {
            machine.set_max_instructions(2);
            machine.memory_check_count = 0;
        }
        assert_eq!(
            compare(&mut vm, &mut entry_only, input.as_value().clone()),
            None
        );
        assert!(!vm.repeat_fused_entry);
        vm.set_max_instructions(usize::MAX);

        vm.set_data(from_json(r#"{"ancestors":{"member":{"admin":false}}}"#))
            .unwrap();
        vm.set_prepared_input(&input);
        assert!(!vm.input_is_prepared);
        assert_eq!(vm.execute().unwrap(), Value::Bool(false));
        assert!(vm.repeat_fused_entry);
    }

    #[cfg(feature = "bench-fold-inline")]
    #[test]
    fn multiple_fused_definitions_with_data_use_the_decision_plan() {
        let program = compile_with_decision_plans(
            r#"default allow := false
allow if { input.action == "read"; input.who == "admin" }
allow if { input.action == "read"; data.ancestors[input.who].admin }"#,
            &["data.p.allow"],
        );
        let mut vm = RegoVM::new();
        vm.load_program(program);
        assert!(vm.entry_plan.is_some());
        vm.set_data(Value::from_json_str(r#"{"ancestors":{"member":{"admin":true}}}"#).unwrap())
            .unwrap();
        for (input, expected) in [
            (r#"{"action":"read","who":"member"}"#, true),
            (r#"{"action":"write","who":"admin"}"#, false),
            (r#"{"action":"read","who":"admin"}"#, true),
        ] {
            vm.set_input(Value::from_json_str(input).unwrap());
            assert_eq!(vm.execute().unwrap(), Value::Bool(expected));
            assert!(vm.planned_register.is_some());
            assert!(!vm.repeat_fused_entry);
        }
    }

    #[cfg(feature = "bench-fold-inline")]
    #[test]
    fn helper_calls_still_use_the_direct_decision_plan() {
        let program = compile_with_decision_plans(
            "matches(x) if x == 3\ndefault allow := false\nallow if matches(input.n)",
            &["data.p.allow"],
        );
        let mut vm = RegoVM::new();
        vm.load_program(program);
        vm.set_input(Value::from_json_str(r#"{"n":3}"#).unwrap());
        assert_eq!(vm.execute().unwrap(), Value::Bool(true));
        assert!(vm.rule_cache.is_empty());
        assert!(!vm.repeat_fused_entry);

        vm.set_max_instructions(vm.executed_instructions.saturating_sub(1));
        assert!(matches!(
            vm.execute(),
            Err(crate::rvm::vm::VmError::InstructionLimitExceeded { pc: 1, .. })
        ));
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
        assert_eq!(fast.execution_state, plain.execution_state);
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
    fn repeat_entry_does_not_reuse_state_after_timed_or_named_execution() {
        use crate::utils::limits::{
            acquire_limits_test_lock, fallback_execution_timer_config,
            set_fallback_execution_timer_config, ExecutionTimerConfig,
        };
        use core::{num::NonZeroU32, time::Duration};

        let _lock = acquire_limits_test_lock();
        let (mut fast, mut plain) = pair(
            compile(
                "default allow := false\nallow if input.action == \"read\"",
                &["data.p.allow"],
            ),
            true,
        );
        let input = Value::from_json_str(r#"{"action":"read"}"#).unwrap();
        for _ in 0..3 {
            assert_eq!(
                compare(&mut fast, &mut plain, input.clone()),
                Some(Value::Bool(true))
            );
            assert!(fast.repeat_fused_entry);
        }

        let timer = ExecutionTimerConfig {
            limit: Duration::from_secs(60),
            check_interval: NonZeroU32::MIN,
        };
        let original = fallback_execution_timer_config();
        set_fallback_execution_timer_config(Some(timer));
        let timed = (fast.execute(), plain.execute());
        set_fallback_execution_timer_config(original);
        assert_eq!(timed.0.unwrap(), timed.1.unwrap());
        assert!(!fast.repeat_fused_entry);
        for vm in [&mut fast, &mut plain] {
            vm.set_execution_timer_config(Some(timer));
        }
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(!fast.repeat_fused_entry);
        for vm in [&mut fast, &mut plain] {
            vm.set_execution_timer_config(None);
        }
        assert_eq!(
            compare(&mut fast, &mut plain, input),
            Some(Value::Bool(true))
        );
        assert!(fast.repeat_fused_entry);
        assert_eq!(
            fast.execute_entry_point_by_name("data.p.allow").unwrap(),
            plain.execute_entry_point_by_name("data.p.allow").unwrap()
        );
        assert!(!fast.repeat_fused_entry);
        assert_eq!(
            compare(&mut fast, &mut plain, Value::Null),
            Some(Value::Bool(false))
        );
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
    fn frozen_field_hint_checks_the_current_key_and_value() {
        let (mut fast, mut plain) = pair(
            compile(
                "default allow := false\nallow if input.action == \"read\"",
                &["data.p.allow"],
            ),
            true,
        );
        for (json, expected) in [
            (r#"{"action":"read","z":1}"#, true),
            (r#"{"a":"read","action":"write"}"#, false),
            (r#"{"a":1,"action":"read"}"#, true),
            (r#"{"b":"read","c":"read"}"#, false),
            (r#"{"a":1,"action":"write"}"#, false),
            (r#"{"action":"read","z":1}"#, true),
        ] {
            assert_eq!(
                compare(&mut fast, &mut plain, Value::from_json_str(json).unwrap()),
                Some(Value::Bool(expected))
            );
        }
        let mut input = Value::new_object();
        input
            .as_object_mut()
            .unwrap()
            .insert(Value::from("action"), Value::from("read"));
        check_limits(&mut fast, &mut plain, input, Value::Bool(true));
    }

    #[test]
    fn unsupported_entries_use_normal_rule_semantics() {
        for (rules, expected) in [
            (
                "allow := 1 if input.x else := 2 if input.y else := 3",
                Value::from(1),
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

    fn check_limits(fast: &mut RegoVM, plain: &mut RegoVM, input: Value, expected: Value) {
        fast.set_max_instructions(usize::MAX);
        plain.set_max_instructions(usize::MAX);
        assert_eq!(compare(fast, plain, input.clone()), Some(expected.clone()));
        let exact = plain.executed_instructions;
        for limit in 0..=exact {
            fast.set_max_instructions(limit);
            plain.set_max_instructions(limit);
            assert_eq!(
                compare(fast, plain, input.clone()),
                (limit == exact).then(|| expected.clone())
            );
        }
    }

    #[test]
    fn multiple_fused_definitions_preserve_order_and_early_exit() {
        let program = compile(
            r#"default allow := false
allow if { input.action == "read"; input.group == "admin" }
allow if { input.action == "read"; data.ancestors[input.group].admin }"#,
            &["data.p.allow"],
        );
        assert!(
            program
                .rule_infos
                .first()
                .unwrap()
                .early_exit_on_first_success
        );
        for early_exit in [true, false] {
            let mut program = (*program).clone();
            program
                .rule_infos
                .first_mut()
                .unwrap()
                .early_exit_on_first_success = early_exit;
            let (mut fast, mut plain) = pair(Arc::new(program), true);
            let extended = fast.entry_plan.as_ref().unwrap().extended.as_ref().unwrap();
            assert!(extended.checks.is_some());
            assert!(extended.remaining.first().unwrap().checks.is_some());
            let data = Value::from_json_str(
                r#"{"ancestors":{"member":{"admin":true},"guest":{"admin":false}}}"#,
            )
            .unwrap();
            for vm in [&mut fast, &mut plain] {
                vm.set_data(data.clone()).unwrap();
            }
            for (json, expected) in [
                (r#"{"action":"read","group":"admin"}"#, true),
                (r#"{"action":"read","group":"member"}"#, true),
                (r#"{"action":"read","group":"guest"}"#, false),
                (r#"{"action":"write","group":"member"}"#, false),
                (r#"{"action":"read"}"#, false),
            ] {
                check_limits(
                    &mut fast,
                    &mut plain,
                    Value::from_json_str(json).unwrap(),
                    Value::Bool(expected),
                );
            }
        }
    }

    #[test]
    fn multiple_definitions_keep_conflicts_and_prior_successes() {
        let (mut fast, mut plain) = pair(
            compile(
                "default allow := 9\nallow := 1 if input.x\nallow := 2 if input.y",
                &["data.p.allow"],
            ),
            true,
        );
        for (json, expected) in [
            (r#"{"x":true,"y":true}"#, Value::Undefined),
            (r#"{"x":true}"#, Value::from(1)),
            (r#"{"y":true}"#, Value::from(2)),
            ("{}", Value::from(9)),
        ] {
            check_limits(
                &mut fast,
                &mut plain,
                Value::from_json_str(json).unwrap(),
                expected,
            );
        }
    }

    #[test]
    fn entry_planning_declines_duplicates_and_caps_total_body_size() {
        use super::{Instruction, MAX_ENTRY_PLAN_INSTRUCTIONS};

        let program = compile("allow if input.action == \"read\"", &["data.p.allow"]);
        let mut repeated = (*program).clone();
        let definitions =
            crate::Rc::make_mut(&mut repeated.rule_infos.first_mut().unwrap().definitions);
        definitions.push(definitions.first().unwrap().clone());
        let (mut fast, mut plain) = pair(Arc::new(repeated), false);
        let input = Value::from_json_str(r#"{"action":"read"}"#).unwrap();
        check_limits(&mut fast, &mut plain, input.clone(), Value::Bool(true));

        let mut oversized = (*program).clone();
        // Leave the first definition intact and append a distinct second body.
        let pc = u32::try_from(oversized.instructions.len()).unwrap();
        let rule = oversized.rule_infos.first_mut().unwrap();
        crate::Rc::make_mut(&mut rule.definitions).push(alloc::vec![pc]);
        oversized.instructions.push(Instruction::RuleInit {
            result_reg: rule.result_reg,
            rule_index: 0,
        });
        oversized.instructions.resize(
            MAX_ENTRY_PLAN_INSTRUCTIONS.saturating_add(2),
            Instruction::LoadBool {
                dest: rule.result_reg,
                value: true,
            },
        );
        oversized.instructions.push(Instruction::RuleReturn {});
        let (mut fast, mut plain) = pair(Arc::new(oversized), false);
        assert_eq!(
            compare(&mut fast, &mut plain, input),
            Some(Value::Bool(true))
        );
    }

    #[test]
    fn mixed_definitions_discard_all_fusion_checks() {
        let (mut fast, mut plain) = pair(
                compile(
                    "allow if data.flags.first\nallow if { x := input.n < 1 }\nallow if data.flags.last",
                    &["data.p.allow"],
                ),
                true,
            );
        let extended = fast.entry_plan.as_ref().unwrap().extended.as_ref().unwrap();
        assert!(extended.checks.is_none());
        assert!(extended.remaining.iter().all(|body| body.checks.is_none()));
        let input = Value::from_json_str(r#"{"n":"invalid"}"#).unwrap();
        for vm in [&mut fast, &mut plain] {
            vm.set_strict_builtin_errors(true);
            vm.set_data(Value::from_json_str(r#"{"flags":{"last":true}}"#).unwrap())
                .unwrap();
        }
        check_limits(&mut fast, &mut plain, input, Value::Bool(true));
    }

    #[test]
    fn strict_comparison_in_later_definition_preserves_earlier_success() {
        let program = compile("allow if input.ok\nallow if input.n < 1", &["data.p.allow"]);
        let input = Value::from_json_str(r#"{"ok":true,"n":"invalid"}"#).unwrap();
        let mut costs = alloc::vec![];
        for early_exit in [true, false] {
            let mut program = (*program).clone();
            program
                .rule_infos
                .first_mut()
                .unwrap()
                .early_exit_on_first_success = early_exit;
            let (mut fast, mut plain) = pair(Arc::new(program), true);
            // Warm the repeat path before the mixed-type comparison.
            let numeric = Value::from_json_str(r#"{"ok":true,"n":0}"#).unwrap();
            for vm in [&mut fast, &mut plain] {
                vm.set_strict_builtin_errors(true);
            }
            assert_eq!(
                compare(&mut fast, &mut plain, numeric),
                Some(Value::Bool(true))
            );
            assert!(fast.repeat_fused_entry);
            assert_eq!(
                compare(&mut fast, &mut plain, input.clone()),
                Some(Value::Bool(true))
            );
            assert_eq!(fast.repeat_fused_entry, early_exit);
            costs.push(fast.executed_instructions);
            check_limits(&mut fast, &mut plain, input.clone(), Value::Bool(true));
        }
        assert!(costs.first().unwrap() < costs.last().unwrap());
    }

    #[test]
    fn unused_comparison_is_not_fused_in_strict_mode() {
        let (mut fast, mut plain) = pair(
            compile("allow if { x := input.n < 1 }", &["data.p.allow"]),
            true,
        );
        let plan = fast.entry_plan.as_ref().unwrap();
        assert!(plan.input_checks.is_none() && plan.extended.is_none());
        for vm in [&mut fast, &mut plain] {
            vm.set_strict_builtin_errors(true);
        }
        check_limits(
            &mut fast,
            &mut plain,
            Value::from_json_str(r#"{"n":"invalid"}"#).unwrap(),
            Value::Undefined,
        );
    }

    #[test]
    fn path_comparisons_and_array_index_without_default_match_limits() {
        let program = compile(
            "allow if { input.n > 1; input.n <= 3; data.list[0] == 7 }",
            &["data.p.allow"],
        );
        let (mut fast, mut plain) = pair(program.clone(), true);
        assert!(
            matches!(
                fast.entry_plan
                    .as_ref()
                    .unwrap()
                    .extended
                    .as_ref()
                    .and_then(|plan| plan.checks.as_ref()),
                Some(&super::Checks::Paths(_))
            ),
            "{:?}",
            program.instructions
        );
        for (data, input, expected) in [
            (r#"{"list":[7]}"#, r#"{"n":2}"#, Value::Bool(true)),
            (r#"{"list":[7]}"#, r#"{"n":1}"#, Value::Undefined),
            (r#"{"list":[7]}"#, r#"{"n":4}"#, Value::Undefined),
            (r#"{"list":[8]}"#, r#"{"n":2}"#, Value::Undefined),
            (r#"{"list":[]}"#, r#"{"n":2}"#, Value::Undefined),
        ] {
            let data = Value::from_json_str(data).unwrap();
            for vm in [&mut fast, &mut plain] {
                vm.set_data(data.clone()).unwrap();
            }
            check_limits(
                &mut fast,
                &mut plain,
                Value::from_json_str(input).unwrap(),
                expected,
            );
        }
    }
    #[test]
    fn fused_paths_preserve_typed_comparisons_and_strict_errors() {
        let (mut fast, mut plain) = pair(
            compile(
                r#"default allow := false
allow if { data.entities[input.principal].age >= 18; input.context.count < 100 }"#,
                &["data.p.allow"],
            ),
            true,
        );
        assert!(matches!(
            fast.entry_plan
                .as_ref()
                .unwrap()
                .extended
                .as_ref()
                .unwrap()
                .checks,
            Some(super::Checks::Paths(_))
        ));
        let data = Value::from_json_str(
            r#"{"entities":{"adult":{"age":18},"minor":{"age":17},"wrong":{"age":"18"}}}"#,
        )
        .unwrap();
        for strict in [false, true] {
            for vm in [&mut fast, &mut plain] {
                vm.set_data(data.clone()).unwrap();
                vm.set_strict_builtin_errors(strict);
            }
            for (json, expected) in [
                (r#"{"principal":"adult","context":{"count":8}}"#, true),
                (r#"{"principal":"adult","context":{"count":100}}"#, false),
                (r#"{"principal":"adult","context":{"count":null}}"#, !strict),
                (r#"{"principal":"minor","context":{"count":8}}"#, false),
                (r#"{"principal":"wrong","context":{"count":8}}"#, !strict),
                (r#"{"principal":"missing","context":{"count":8}}"#, false),
            ] {
                check_limits(
                    &mut fast,
                    &mut plain,
                    Value::from_json_str(json).unwrap(),
                    Value::Bool(expected),
                );
            }
        }
    }

    #[test]
    fn fused_data_prefix_tracks_the_successful_data_and_program_updates() {
        let ancestors = compile(
            "default allow := false\nallow if data.ancestors[input.who].admin",
            &["data.p.allow"],
        );
        let other = compile(
            "default allow := false\nallow if data.others[input.who].admin",
            &["data.p.allow"],
        );
        let (mut fast, mut plain) = pair(ancestors, true);
        let input = Value::from_json_str(r#"{"who":"member"}"#).unwrap();
        for (json, expected) in [
            (r#"{"ancestors":{"member":{"admin":true}}}"#, true),
            (r#"{"ancestors":{"member":{"admin":false}}}"#, false),
            (r#"{"others":{"member":{"admin":true}}}"#, false),
        ] {
            let data = Value::from_json_str(json).unwrap();
            for vm in [&mut fast, &mut plain] {
                vm.set_data(data.clone()).unwrap();
            }
            check_limits(&mut fast, &mut plain, input.clone(), Value::Bool(expected));
            let conflicting = Value::from_json_str(r#"{"p":{"allow":true}}"#).unwrap();
            for vm in [&mut fast, &mut plain] {
                assert!(vm.set_data(conflicting.clone()).is_err());
            }
            assert_eq!(
                compare(&mut fast, &mut plain, input.clone()),
                Some(Value::Bool(expected))
            );
        }
        fast.load_program(other.clone());
        plain.load_program(other);
        plain.entry_plan = None;
        check_limits(&mut fast, &mut plain, input, Value::Bool(true));
    }

    #[test]
    fn warmed_entry_falls_back_on_mode_depth_and_program_changes() {
        let (mut fast, mut plain) = pair(compile("allow if input.ok", &["data.p.allow"]), true);
        let input = Value::from_json_str(r#"{"ok":true}"#).unwrap();
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(fast.repeat_fused_entry);
        for vm in [&mut fast, &mut plain] {
            vm.set_execution_mode(ExecutionMode::Suspendable);
        }
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(!fast.repeat_fused_entry);
        for vm in [&mut fast, &mut plain] {
            vm.set_execution_mode(ExecutionMode::RunToCompletion);
        }
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(fast.repeat_fused_entry);
        let depth = fast.max_native_rule_call_depth();
        for vm in [&mut fast, &mut plain] {
            vm.set_max_native_rule_call_depth(0);
        }
        assert_eq!(compare(&mut fast, &mut plain, input.clone()), None);
        assert!(!fast.repeat_fused_entry);
        for vm in [&mut fast, &mut plain] {
            vm.set_max_native_rule_call_depth(depth);
        }
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(fast.repeat_fused_entry);
        let unsupported = compile("allow := 1 if input.ok else := 2", &["data.p.allow"]);
        fast.load_program(unsupported.clone());
        plain.load_program(unsupported);
        assert!(fast.entry_plan.is_none());
        assert!(!fast.repeat_fused_entry);
        assert_eq!(compare(&mut fast, &mut plain, input), Some(Value::from(1)));
    }

    #[cfg(feature = "explanations")]
    #[test]
    fn enabling_explanations_after_a_fused_run_restores_call_events() {
        use crate::explain::{CallStartEvent, ExplanationRecorder, HookContext};
        use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        struct Recorder(Arc<AtomicUsize>);
        impl ExplanationRecorder for Recorder {
            fn call_start(&mut self, _: &HookContext, _: &CallStartEvent) {
                self.0.fetch_add(1, Relaxed);
            }
        }

        let (mut fast, mut plain) = pair(compile("allow if input.ok", &["data.p.allow"]), true);
        let input = Value::from_json_str(r#"{"ok":true}"#).unwrap();
        assert_eq!(
            compare(&mut fast, &mut plain, input.clone()),
            Some(Value::Bool(true))
        );
        assert!(fast.repeat_fused_entry);
        let fast_calls = Arc::new(AtomicUsize::new(0));
        let plain_calls = Arc::new(AtomicUsize::new(0));
        fast.set_explanation_recorder(alloc::boxed::Box::new(Recorder(fast_calls.clone())));
        plain.set_explanation_recorder(alloc::boxed::Box::new(Recorder(plain_calls.clone())));
        assert_eq!(
            compare(&mut fast, &mut plain, input),
            Some(Value::Bool(true))
        );
        assert!(!fast.repeat_fused_entry);
        assert_eq!(fast_calls.load(Relaxed), 1);
        assert_eq!(fast_calls.load(Relaxed), plain_calls.load(Relaxed));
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
